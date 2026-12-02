# -*- coding: utf-8 -*-
"""
Luna 相机 BLE 配对工具（Windows / bleak）
=========================================
第一次使用：确保电脑蓝牙开启、手机 App 已与相机断开，然后运行:
    python luna_pair.py --authorize
运行后按提示在相机屏幕上点击"允许/确认"完成配对。
配对成功后身份保存在 .luna/luna-client-identity.json，以后无需再配。
再次运行（不带 --authorize）可检查配对状态。
"""
import argparse
import asyncio
import json
import sys
import uuid
from pathlib import Path

from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parent))
from luna_lib import (Reassembler, blob, complete_key_exchange, decode_message,
                      encryption_schemes, integer, one, options, request_packet)

FOLDER = Path(__file__).resolve().parent
LOCAL = FOLDER / ".luna"
SERVICE = "0000be80-0000-1000-8000-00805f9b34fb"
WRITE = "0000be81-0000-1000-8000-00805f9b34fb"
NOTIFY = "0000be82-0000-1000-8000-00805f9b34fb"


def load_identity() -> str:
    LOCAL.mkdir(exist_ok=True)
    path = LOCAL / "luna-client-identity.json"
    if path.exists():
        identity = json.loads(path.read_text())["authorization_id"]
        if not isinstance(identity, str) or str(uuid.UUID(identity)).upper() != identity:
            raise ValueError("本地身份文件无效，请删除 .luna/luna-client-identity.json 重试")
        return identity
    identity = str(uuid.uuid4()).upper()
    path.write_text(json.dumps({"authorization_id": identity}, indent=2))
    return identity


class BleSession:
    def __init__(self, client: BleakClient):
        self.client = client
        self.parser = Reassembler(max_frame_size=1 * 1024 * 1024)
        self.pending: dict[int, asyncio.Future] = {}
        self.approvals: asyncio.Queue = asyncio.Queue(maxsize=16)
        self.first = asyncio.Event()
        self.key = None
        self.failure = None
        self.message_id = 0
        self.sequence = 0

    def _on_notify(self, _char, data: bytearray):
        self.first.set()
        try:
            for frame in self.parser.feed(bytes(data)):
                message = decode_message(frame, self.key)
                if message is None:
                    continue
                if message.content_type != 2:
                    raise ValueError(f"意外的 content_type {message.content_type}")
                pending = self.pending.get(message.identifier)
                if pending is not None and message.code in (200, 500) and not pending.done():
                    pending.set_result(message)
                elif message.code in (8209, 8228):
                    try:
                        self.approvals.put_nowait(message)
                    except asyncio.QueueFull:
                        pass
                else:
                    print(f"  [通知] code={message.code} id={message.identifier} "
                          f"body={len(message.body)}B")
        except Exception as error:
            self.failure = error
            for future in self.pending.values():
                if not future.done():
                    future.set_exception(error)

    async def request(self, code: int, body: bytes = b"", encrypted: bool = False) -> bytes:
        if self.failure:
            raise self.failure
        if encrypted and self.key is None:
            raise ValueError("尚未协商密钥")
        self.message_id = self.message_id % 0x3FFFFFFE + 1
        self.sequence = (self.sequence + 1) & 255
        identifier = self.message_id
        packet = request_packet(self.sequence, code, identifier, body,
                                self.key if encrypted else None)
        future = asyncio.get_running_loop().create_future()
        self.pending[identifier] = future
        print(f"  -> 命令 {code} id={identifier} body={len(body)}B"
              f"{' (加密)' if encrypted else ''}", flush=True)
        try:
            for offset in range(0, len(packet), 206):
                chunk = packet[offset:offset + 206]
                await asyncio.wait_for(
                    self.client.write_gatt_char(WRITE, chunk, response=True), 10)
            response = await asyncio.wait_for(future, 10)
            if response.code != 200:
                raise RuntimeError(f"相机对命令 {code} 返回错误码 {response.code}")
            return response.body
        finally:
            self.pending.pop(identifier, None)
            if future.done() and not future.cancelled():
                future.exception()
            elif not future.done():
                future.cancel()


async def bootstrap(authorize: bool) -> int:
    identity = load_identity()
    print(f"本机授权身份: {identity}")

    print("[1/6] 扫描相机蓝牙 (约 20 秒，请确保相机开机、手机 App 已断开)...")
    device = await BleakScanner.find_device_by_filter(
        lambda d, a: SERVICE in getattr(a, "service_uuids", []),
        timeout=20)
    if device is None:
        print("未发现带 BE80 服务的相机。附近蓝牙设备：")
        found = await BleakScanner.discover(timeout=5)
        for item in found[:15]:
            print(f"    {item.name or '(无名)'}  {item.address}")
        return 1
    print(f"找到相机: {device.name} ({device.address})")

    async with BleakClient(device, timeout=20) as client:
        for char, need in ((WRITE, "write"), (NOTIFY, "notify")):
            item = client.services.get_characteristic(char)
            if item is None or need not in item.properties:
                print("GATT 指纹不匹配，这不是 Luna 相机")
                return 1
        print(f"[2/6] 已连接 (MTU={client.mtu_size})，订阅通知...")
        session = BleSession(client)
        await client.start_notify(NOTIFY, session._on_notify)
        try:
            await asyncio.wait_for(session.first.wait(), 5)
        except asyncio.TimeoutError:
            pass

        print("[3/6] 读取设备信息...")
        info = one(await session.request(8, options([48, 15, 30])), 2)
        model = one(info, 48, b"").decode(errors="replace")
        firmware = one(info, 30, b"").decode(errors="replace")
        print(f"    型号: {model}  固件: {firmware}")
        if "Luna" not in model:
            print("不是 Luna 相机，停止")
            return 1

        print("[4/6] 协商加密 (scheme-3, P-256)...")
        schemes = encryption_schemes(await session.request(240))
        print(f"    相机支持的加密方案: {schemes}")
        if 3 not in schemes:
            print("相机不提供 scheme-3")
            return 1
        private = ec.generate_private_key(ec.SECP256R1())
        public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        reply = await session.request(241, integer(1, 3) + blob(2, public))
        session.key = complete_key_exchange(private, reply)
        enc_info = one(await session.request(8, options([48]), encrypted=True), 2)
        if one(enc_info, 48, b"").decode(errors="replace") != model:
            print("加密身份校验失败")
            return 1
        print("    加密会话验证通过")

        print("[5/6] 检查授权状态...")
        auth = await session.request(39, blob(1, identity.encode()) + integer(2, 1)
                                     + blob(3, identity.encode()))
        status = one(auth, 1, 0)
        print(f"    授权状态: {status} ({'已配对' if status == 0 else '未配对'})")
        if status == 1:
            if not authorize:
                print("\n>>> 这是新设备，请重新运行并加 --authorize 参数，")
                print(">>> 然后在相机屏幕上点击允许。")
                return 2
            await session.request(86, integer(1, 1))
            print("\n" + "=" * 50)
            print("请在 Luna 相机屏幕上点击『允许/确认』连接！(120 秒内)")
            print("=" * 50)
            async with asyncio.timeout(120):
                while True:
                    message = await session.approvals.get()
                    result = one(message.body, 1, 0)
                    operation = one(message.body, 2, 0)
                    if operation not in (0, 1):
                        continue
                    if result != 0:
                        print(f"相机拒绝了配对 (result={result})")
                        return 1
                    break
            print("相机已批准！")
        elif status != 0:
            print(f"未知的授权状态 {status}")
            return 1

        print("[6/6] 加密读取相机 Wi-Fi 凭据...")
        wifi = one(await session.request(8, options([36, 37, 43]), encrypted=True), 2)
        information = one(wifi, 36)
        ssid = one(information, 1)
        password = one(information, 2)
        if isinstance(ssid, bytes) and isinstance(password, bytes):
            (LOCAL / "luna-wifi.json").write_text(json.dumps({
                "ssid": ssid.decode(), "password": password.decode(),
                "firmware": firmware, "identity": identity,
            }, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"    Wi-Fi: {ssid.decode()} (密码已保存)")
        print("\n*** 配对完成！身份已保存，以后下载无需再配对。***")
        return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--authorize", action="store_true",
                        help="请求相机屏幕批准（首次配对必须）")
    args = parser.parse_args()
    try:
        code = asyncio.run(bootstrap(args.authorize))
    except KeyboardInterrupt:
        code = 130
    input("\n按回车键退出...")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
