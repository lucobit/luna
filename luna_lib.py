# -*- coding: utf-8 -*-
"""
Luna 协议库：UCD2 帧编解码 + protobuf + scheme-3 加密助手。
算法来源：OpenInstaCine 项目 (erik-sutton95) 的 ucd2.py / luna_wire.py，
已经用户相机抓包数据 6/6 验证校验算法一致。
"""
from __future__ import annotations

import os
import struct


# ---------------------------------------------------------------- UCD2 校验

def _checksum_table() -> tuple[int, ...]:
    result = []
    for byte in range(256):
        value = byte << 24
        for _ in range(8):
            value = ((value << 1) ^ (0x04C11DB7 if value & 0x80000000 else 0)) & 0xFFFFFFFF
        result.append(value)
    return tuple(result)


_CHECKSUM_TABLE = _checksum_table()


def checksum(data: bytes) -> int:
    """UCD2 word-fed checksum（非标准 CRC-32）。"""
    value = 0xFFFFFFFF
    table = _CHECKSUM_TABLE
    for byte in data:
        value ^= byte
        for _ in range(4):
            value = ((value << 8) & 0xFFFFFFFF) ^ table[value >> 24]
    return value


# ---------------------------------------------------------------- 帧

class Frame:
    """一个校验通过的 UCD2 帧。"""

    def __init__(self, raw: bytes):
        self.raw = raw

    @property
    def frame_type(self) -> int:
        return self.raw[6]

    @property
    def sequence(self) -> int:
        return self.raw[7]

    @property
    def header_length(self) -> int:
        return self.raw[5]

    @property
    def payload(self) -> bytes:
        return self.raw[self.header_length:-4]

    @property
    def scheme3_encrypted(self) -> bool:
        return self.header_length == 43 and self.raw[12:15] == bytes.fromhex("40 1d 03")

    def plain_message(self):
        """frame_type==4 且明文头时返回 Message，否则 None。"""
        if self.frame_type != 4 or self.header_length != 12:
            return None
        data = self.payload
        if len(data) < 9:
            raise ValueError("Plain MESSAGE shorter than 9-byte inner header")
        tagged_id = int.from_bytes(data[3:7], "little")
        return Message(int.from_bytes(data[:2], "little"), data[2],
                       tagged_id & 0x3FFFFFFF, tagged_id & 0xC0000000,
                       data[7:9], data[9:])


class Message:
    def __init__(self, code, content_type, identifier, identifier_flags, reserved, body):
        self.code = code
        self.content_type = content_type
        self.identifier = identifier
        self.identifier_flags = identifier_flags
        self.reserved = reserved
        self.body = body

    def __repr__(self):
        return f"Message(code={self.code}, id={self.identifier}, body={len(self.body)}b)"


class Reassembler:
    """单方向流式帧重组。每个连接/方向各建一个实例。"""

    def __init__(self, max_frame_size: int = 64 * 1024 * 1024):
        self.max_frame_size = max_frame_size
        self.pending = bytearray()
        self.bad_checksums = 0
        self.rejected_headers = 0

    def feed(self, chunk: bytes) -> list[Frame]:
        self.pending.extend(chunk)
        frames = []
        while len(self.pending) >= 4:
            start = self.pending.find(b"UCD2")
            if start < 0:
                del self.pending[:len(self.pending) - 3]
                break
            if start:
                del self.pending[:start]
            if len(self.pending) < 12:
                break
            header_length = self.pending[5]
            payload_length = struct.unpack_from("<I", self.pending, 8)[0]
            total = header_length + payload_length + 4
            if self.pending[4] != 1 or header_length < 12 or total > self.max_frame_size:
                self.rejected_headers += 1
                del self.pending[:1]
                continue
            if len(self.pending) < total:
                break
            raw = bytes(self.pending[:total])
            if checksum(raw[:-4]) != int.from_bytes(raw[-4:], "little"):
                self.bad_checksums += 1
                del self.pending[:1]
                continue
            frames.append(Frame(raw))
            del self.pending[:total]
        return frames


# ---------------------------------------------------------------- protobuf 子集

def varint(value: int) -> bytes:
    if not 0 <= value < 1 << 64:
        raise ValueError("Expected unsigned 64-bit varint")
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def tag(field: int, wire: int) -> bytes:
    return varint((field << 3) | wire)


def integer(field: int, value: int) -> bytes:
    return tag(field, 0) + varint(value)


def blob(field: int, value: bytes) -> bytes:
    return tag(field, 2) + varint(len(value)) + value


def options(numbers: list[int]) -> bytes:
    return b"".join(integer(1, number) for number in numbers)


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(data):
            raise ValueError("Truncated varint")
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            raise ValueError("Varint overflow")
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, offset
    raise ValueError("Varint overflow")


def fields(data: bytes) -> list[tuple[int, int, int | bytes]]:
    offset, result = 0, []
    while offset < len(data):
        tagged, offset = read_varint(data, offset)
        field, wire = tagged >> 3, tagged & 7
        if not 0 < field < 1 << 29:
            raise ValueError("Invalid protobuf field number")
        if wire == 0:
            value, offset = read_varint(data, offset)
        elif wire in (1, 2, 5):
            size = read_varint(data, offset)[0] if wire == 2 else (8 if wire == 1 else 4)
            if wire == 2:
                offset += len(varint(size))
            if offset + size > len(data):
                raise ValueError("Truncated protobuf field")
            value = data[offset:offset + size]
            offset += size
        else:
            raise ValueError("Unsupported protobuf wire type")
        result.append((field, wire, value))
    return result


def one(data: bytes, number: int, default=None):
    try:
        parsed = fields(data)
    except ValueError:
        return default
    return next((value for field, _, value in reversed(parsed) if field == number), default)


def encryption_schemes(data: bytes) -> list[int]:
    result = []
    for field, wire, value in fields(data):
        if field != 1:
            continue
        if wire == 0:
            result.append(value)
        elif wire == 2:
            offset = 0
            while offset < len(value):
                scheme, offset = read_varint(value, offset)
                result.append(scheme)
    return result


# ---------------------------------------------------------------- scheme-3 加密

def derive_key(shared_secret: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=16, salt=b"UCD2-ENCRYPT",
                info=b"AES-SESSION-KEY").derive(shared_secret)


def complete_key_exchange(private_key, reply: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric import ec
    if one(reply, 1, 0) != 1:
        raise ValueError("相机密钥交换未返回 ENCRYPT_ERROR_NONE(1)")
    peer = one(reply, 2)
    if not isinstance(peer, bytes) or len(peer) != 65 or peer[0] != 4:
        raise ValueError("相机 P-256 公钥格式无效")
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer)
    return derive_key(private_key.exchange(ec.ECDH(), public_key))


def encode_frame(sequence: int, payload: bytes, key: bytes | None = None) -> bytes:
    if key is not None and len(key) != 16:
        raise ValueError("scheme-3 需要 128 位密钥")
    header = b"UCD2" + bytes([1, 43 if key is not None else 12, 4, sequence])
    header += struct.pack("<I", len(payload))
    if key is None:
        packet = header + payload
    else:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = os.urandom(12)
        encrypted = AESGCM(key).encrypt(nonce, payload, header)
        packet = header + bytes.fromhex("401d03") + nonce + encrypted[-16:] + encrypted[:-16]
    return packet + checksum(packet).to_bytes(4, "little")


def decode_message(frame: Frame, key: bytes | None = None):
    if frame.frame_type != 4:
        return None
    if frame.header_length == 12:
        return frame.plain_message()
    if not frame.scheme3_encrypted:
        raise ValueError("未知 UCD2 头扩展")
    if key is None or len(key) != 16:
        raise ValueError("未协商 scheme-3 密钥")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    payload = AESGCM(key).decrypt(frame.raw[15:27], frame.payload + frame.raw[27:43],
                                  frame.raw[:12])
    if len(payload) < 9:
        raise ValueError("短加密消息")
    tagged_id = int.from_bytes(payload[3:7], "little")
    return Message(int.from_bytes(payload[:2], "little"), payload[2],
                   tagged_id & 0x3FFFFFFF, tagged_id & 0xC0000000,
                   payload[7:9], payload[9:])


# ---------------------------------------------------------------- 常用报文

def heartbeat(sequence: int) -> bytes:
    packet = b"UCD2" + bytes([1, 12, 5, sequence]) + bytes(4)
    return packet + checksum(packet).to_bytes(4, "little")


def request_packet(sequence: int, code: int, identifier: int, body: bytes,
                   key: bytes | None = None) -> bytes:
    """content_type=2, flags=0x80000000 的标准请求帧。"""
    payload = struct.pack("<HBIH", code, 2, identifier | 0x80000000, 0) + body
    return encode_frame(sequence, payload, key)


# TCP 握手前导（官方 App 观察值）
TCP_GREETING_PREFIX = bytes.fromhex("11000000060000affaaffaaffaaffaaffa")
