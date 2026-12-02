# -*- coding: utf-8 -*-
"""
Luna Ultra 无线下载器 (适用于 v1.2.7 固件)
==========================================
链路: BLE 已配对身份 -> TCP 6666 授权会话 -> cmd 13 列文件 -> HTTP 下载
关键: v1.2.7 文件在 SD 卡, HTTP 路径前缀为 /storage_external (旧版 /storage_internal 会 404)

前置条件:
  1. 已运行 luna_pair.py --authorize 完成蓝牙配对 (一次即可)
  2. 电脑已连接 Luna 相机 Wi-Fi (Luna Ultra xxxx.OSC)
  3. pip install bleak cryptography (仅配对时需要, 本脚本不需要)

用法:
  python luna_download.py                    # 下载全部文件到 ./LunaDownloads
  python luna_download.py --dir D:\视频       # 指定保存目录
  python luna_download.py --keep-session 120  # 保持授权会话 120 秒 (默认下载完即关)
"""
import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from luna_lib import Reassembler, blob, heartbeat, integer, options, request_packet

FOLDER = Path(__file__).resolve().parent
HOST = "192.168.42.1"
INT32_MAX = 2147483647
UA = "Lavf/60.3.100"
HTTP_PREFIXES = ("/storage_external", "")  # v1.2.7 SD卡优先; 空前缀为备用
LOG = []


def log(msg=""):
    print(msg, flush=True)
    LOG.append(str(msg))


class TcpSession:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.parser = Reassembler()
        self.pending = {}
        self.greeting = asyncio.Event()
        self.failure = None
        self.message_id = 0
        self.sequence = 0

    async def receive_loop(self):
        try:
            while data := await self.reader.read(65536):
                for frame in self.parser.feed(data):
                    if frame.frame_type == 5:
                        self.greeting.set()
                    elif frame.frame_type == 4:
                        message = frame.plain_message()
                        if message is None:
                            continue
                        future = self.pending.get(message.identifier)
                        if future is not None and message.code in (200, 500) and not future.done():
                            future.set_result(message)
        except Exception as error:
            self.failure = error
            self.greeting.set()
            for future in self.pending.values():
                if not future.done():
                    future.set_exception(error)

    async def send(self, packet):
        self.writer.write(packet)
        await asyncio.wait_for(self.writer.drain(), 8)

    async def keepalive_loop(self):
        seq = 0
        try:
            while True:
                seq = (seq + 1) & 255
                await self.send(heartbeat(seq))
                await asyncio.sleep(2)
        except Exception as error:
            self.failure = error

    async def request(self, code, body=b""):
        self.message_id += 1
        self.sequence = (self.sequence + 1) & 255
        packet = request_packet(self.sequence, code, self.message_id, body)
        future = asyncio.get_running_loop().create_future()
        self.pending[self.message_id] = future
        try:
            await self.send(packet)
            reply = await asyncio.wait_for(future, 8)
            if reply.code != 200:
                raise RuntimeError(f"cmd {code} 返回 {reply.code}: {reply.body[:80]!r}")
            return reply.body
        finally:
            self.pending.pop(self.message_id, None)
            if future.done() and not future.cancelled():
                future.exception()
            elif not future.done():
                future.cancel()


def probe_file(path):
    """返回一个可用 URL 和文件总字节数。"""
    for prefix in HTTP_PREFIXES:
        url = f"http://{HOST}{prefix}{path}"
        try:
            req = Request(url, headers={"User-Agent": UA, "Range": "bytes=0-0"})
            with urlopen(req, timeout=8) as r:
                cr = r.headers.get("Content-Range", "")
                total = int(cr.rsplit("/", 1)[-1]) if "/" in cr else int(
                    r.headers.get("Content-Length", "0"))
                if r.status in (200, 206) and total > 0:
                    return url, total
        except (HTTPError, URLError, OSError, ValueError):
            continue
    return None, 0


def fetch_file(path, dest, url, total):
    """下载文件, 支持断点续传。返回 (是否完整, 字节数)。"""
    existing = dest.stat().st_size if dest.exists() else 0
    if existing >= total:
        return True, existing
    for attempt in range(3):
        try:
            headers = {"User-Agent": UA}
            if existing:
                headers["Range"] = f"bytes={existing}-"
            req = Request(url, headers=headers)
            with urlopen(req, timeout=20) as r:
                mode = "ab" if existing and r.status == 206 else "wb"
                if mode == "wb":
                    existing = 0
                t0 = time.monotonic()
                with open(dest, mode) as f:
                    while chunk := r.read(131072):
                        f.write(chunk)
                        existing += len(chunk)
                        if existing % (1024 * 1024 * 8) < len(chunk):
                            speed = existing / max(time.monotonic() - t0, 0.1)
                            log(f"    {existing // 1048576}/{total // 1048576} MB "
                                f"({speed / 1048576:.1f} MB/s)")
                return dest.stat().st_size >= total, dest.stat().st_size
        except (HTTPError, URLError, OSError) as e:
            log(f"    第 {attempt + 1} 次下载中断: {e}, 重试...")
            time.sleep(1)
    return False, dest.stat().st_size if dest.exists() else 0


def extract_paths(data):
    out, cur = [], bytearray()
    for b in data + b"\x00":
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= 10 and "/DCIM/" in cur.decode():
                s = cur.decode()
                p = s[s.find("/DCIM/"):]
                if p not in out:
                    out.append(p)
            cur.clear()
    return out


async def main():
    ap = argparse.ArgumentParser(description="Luna Ultra 无线下载器")
    ap.add_argument("--dir", default=str(FOLDER / "LunaDownloads"), help="保存目录")
    ap.add_argument("--keep-session", type=int, default=0, help="下载完成后保持会话秒数")
    args = ap.parse_args()
    outdir = Path(args.dir)
    outdir.mkdir(parents=True, exist_ok=True)

    identity_path = FOLDER / ".luna" / "luna-client-identity.json"
    if not identity_path.exists():
        log("!! 未找到配对身份, 请先运行: python luna_pair.py --authorize")
        return 1
    ident = json.loads(identity_path.read_text())["authorization_id"].encode()

    log(f"Luna 下载器 | 输出目录: {outdir}")
    log("连接相机 TCP 6666 ...")
    reader, writer = await asyncio.open_connection(HOST, 6666)
    session = TcpSession(reader, writer)
    task_recv = asyncio.create_task(session.receive_loop())
    task_keep = asyncio.create_task(session.keepalive_loop())
    try:
        await asyncio.wait_for(session.greeting.wait(), 8)
        await session.request(8, options([48, 30]))
        payload = blob(1, ident) + integer(2, 1)
        await session.request(39, payload + blob(3, ident))
        await session.request(118, integer(1, 1))
        log("授权会话已建立 ✓")

        log("读取文件列表 ...")
        body = integer(1, 2) + integer(3, INT32_MAX) + integer(4, 3)
        paths = extract_paths(await session.request(13, body))
        if not paths:
            paths = extract_paths(await session.request(38, b""))
        log(f"找到 {len(paths)} 个文件:")
        for p in paths:
            log("  " + p)

        ok_count = 0
        for i, path in enumerate(paths, 1):
            name = Path(path).name
            dest = outdir / name
            log(f"\n[{i}/{len(paths)}] {name}")
            url, total = await asyncio.to_thread(probe_file, path)
            if not url:
                log("  ✗ 无法访问 (检查 Wi-Fi/路径)")
                continue
            log(f"  大小 {total / 1048576:.1f} MB | {url}")
            ok, size = await asyncio.to_thread(fetch_file, path, dest, url, total)
            if ok:
                ok_count += 1
                log(f"  ✓ 完成: {dest} ({size} 字节)")
            else:
                log(f"  ✗ 不完整: {dest} ({size}/{total} 字节)")

        log(f"\n结果: {ok_count}/{len(paths)} 个文件下载成功 -> {outdir}")
        if args.keep_session:
            log(f"保持会话 {args.keep_session} 秒 ...")
            await asyncio.sleep(args.keep_session)
        return 0 if ok_count == len(paths) else 2
    finally:
        task_keep.cancel()
        task_recv.cancel()
        writer.close()


if __name__ == "__main__":
    try:
        code = asyncio.run(main())
    except KeyboardInterrupt:
        code = 130
    except Exception as e:
        log(f"\n异常: {type(e).__name__}: {e}")
        code = 1
    (FOLDER / "luna_download_log.txt").write_text("\n".join(LOG), encoding="utf-8")
    try:
        input("\n按回车键退出...")
    except EOFError:
        pass
    sys.exit(code)
