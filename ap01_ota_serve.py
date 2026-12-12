#!/usr/bin/env python3
"""Serve an AP01 wire image over HTTPS for ``miIO.ota`` (no Xiaomi cloud needed).

The AP01 downloads ``app_url`` itself, so this server only has to be reachable
from the display on the LAN.  Combine it with::

    ap01_flash_custom.py run <image> --strategy direct \
        --local-rpc --url https://<lan-ip>:<port>/ap01.wire.bin --execute

``--local-rpc`` sends ``miIO.ota`` / ``miIO.recovery`` over LAN broadcast using
the MiIO token in the macOS Keychain (``ap01_local_rpc.py bootstrap``), so the
whole flow avoids the Xiaomi cloud.

Transport caveat: the AP01 validates TLS, so it will most likely reject a
self-signed certificate.  ``--self-signed`` is for experiments / trusted
private CAs; the reliable path is still a certificate the device trusts.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import ipaddress
import re
import ssl
import struct
import subprocess
import sys
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from ap01_custom_ota import RECOVERY_TAG, recovery_crc
except Exception:  # pragma: no cover - keeps --help usable without deps
    RECOVERY_TAG = b"0x5245434f56455259544147"
    recovery_crc = None  # type: ignore[assignment]


def lan_ip() -> str:
    for interface in ("en0", "en1"):
        completed = subprocess.run(
            ["ipconfig", "getifaddr", interface],
            capture_output=True,
            text=True,
            check=False,
        )
        candidate = completed.stdout.strip()
        try:
            if candidate and ipaddress.ip_address(candidate).is_private:
                return candidate
        except ValueError:
            pass
    return "127.0.0.1"


def validate_wire(path: Path) -> dict[str, object]:
    """Validate a wire image the way the device will see it after writing.

    The 0041/0055 download writer inverts the first byte, so a ``direct`` wire
    starts with ``0xBD`` and the trailer CRC belongs to the reconstructed
    original (first byte ``0x42``).  We rebuild that original before checking.
    """

    if recovery_crc is None:
        raise RuntimeError("无法导入 ap01_custom_ota（缺少依赖）")

    data = path.read_bytes()
    original = bytearray(data)
    if original[:1] == b"\xbd" and original[1:4] in (b"FNP", b"FAP"):
        original[0] ^= 0xFF  # 0xBD -> 0x42 (undo the transport inversion)

    marker = original.rfind(RECOVERY_TAG)
    if marker < 0 or marker + 40 != len(original):
        raise RuntimeError("镜像尾部不是 AP01 的 40 字节 RECOVERYTAG 布局")

    stored_len = struct.unpack_from(">I", original, marker + 32)[0]
    stored_crc = struct.unpack_from("<I", original, marker + 36)[0]
    computed_crc = recovery_crc(bytes(original[:-4]))

    if stored_len != len(original):
        raise RuntimeError(
            f"尾部长度字段 {stored_len} != 实际 {len(original)}"
        )
    if stored_crc != computed_crc:
        raise RuntimeError("镜像尾部 CRC 不匹配，请先用 ap01_flash_custom.py prepare 刷新")

    magic_ok = original[:4] in (b"BFNP", b"BFAP")
    return {
        "path": str(path),
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "first_byte": f"0x{data[0]:02X}" if data else None,
        "trailer_ok": True,
        "crc_ok": True,
        "magic_ok": magic_ok,
        "reconstructed_magic": original[:4].decode("ascii", "replace"),
    }



_RANGE = re.compile(r"^bytes=(\d*)-(\d*)$")


def make_handler(body: bytes, url_path: str, *, verbose: bool = True):
    etag = '"' + hashlib.sha256(body).hexdigest() + '"'
    stats: collections.Counter[str] = collections.Counter()

    class Handler(BaseHTTPRequestHandler):
        server_version = "AP01OtaServe/1.0"

        def _resolve_range(self) -> tuple[int, int] | None:
            header = self.headers.get("Range")
            if not header:
                return None
            match = _RANGE.match(header.strip())
            if not match:
                return None
            start_raw, end_raw = match.group(1), match.group(2)
            size = len(body)
            if start_raw == "" and end_raw == "":
                return None
            if start_raw == "":
                length = int(end_raw)
                start = max(0, size - length)
                return start, size - 1
            start = int(start_raw)
            end = int(end_raw) if end_raw else size - 1
            end = min(end, size - 1)
            if start > end or start >= size:
                return None
            return start, end

        def do_GET(self) -> None:  # noqa: N802
            if self.path != url_path:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            stats["gets"] += 1
            span = self._resolve_range()
            if span is not None:
                start, end = span
                chunk = body[start:end + 1]
                self.send_response(HTTPStatus.PARTIAL_CONTENT)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(body)}")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(chunk)))
                self.send_header("ETag", etag)
                self.end_headers()
                self.wfile.write(chunk)
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_HEAD(self) -> None:  # noqa: N802
            if self.path != url_path:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", etag)
            self.end_headers()

        def log_message(self, fmt: str, *args: object) -> None:
            if verbose:
                print(f"[{self.log_date_time_string()}] {self.address_string()} {fmt % args}", flush=True)

    Handler.stats = stats  # type: ignore[attr-defined]
    return Handler


def generate_self_signed(directory: Path, lan: str) -> tuple[Path, Path]:
    cert = directory / "ap01-ota-cert.pem"
    key = directory / "ap01-ota-key.pem"
    san = f"subjectAltName=DNS:localhost,IP:127.0.0.1,IP:{lan}"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "365",
            "-subj", "/CN=ap01-ota.local", "-addext", san,
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def build_ssl_context(cert: Path, key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return context


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("image", type=Path, help="wire 镜像（已预反转首字节）")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--path", default=None, help="URL 路径，默认用镜像文件名")
    parser.add_argument("--cert", type=Path, help="TLS 证书（PEM）")
    parser.add_argument("--key", type=Path, help="TLS 私钥（PEM）")
    parser.add_argument("--self-signed", action="store_true",
                        help="没有证书时临时生成自签证书（设备很可能拒绝）")
    parser.add_argument("--verbose", action="store_true", default=True)
    args = parser.parse_args()

    info = validate_wire(args.image)
    body = args.image.read_bytes()
    url_path = "/" + (args.path or args.image.name).lstrip("/")
    lan = lan_ip()

    if args.cert and args.key:
        cert, key = args.cert, args.key
    elif args.self_signed:
        tmp = Path(tempfile.mkdtemp(prefix="ap01-ota-cert-"))
        cert, key = generate_self_signed(tmp, lan)
        print(f"已生成自签证书：{cert}\n  （设备做 TLS 校验时多半会拒绝自签，仅用于实验）")
    else:
        raise SystemExit("需要 --cert/--key，或加 --self-signed 生成临时自签证书")

    httpd = ThreadingHTTPServer((args.bind, args.port), make_handler(body, url_path))
    context = build_ssl_context(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

    url = f"https://{lan}:{args.port}{url_path}"
    print("=" * 64)
    print(f"镜像    : {args.image} ({len(body)} 字节)")
    print(f"md5     : {info['md5']}")
    print(f"首字节  : {info['first_byte']}")
    print(f"OTA URL : {url}")
    print("-" * 64)
    print("下发（无需米家凭据）：")
    print(
        f"  python3 ap01_flash_custom.py run {args.image} --strategy direct \\\n"
        f"      --local-rpc --url '{url}' --execute"
    )
    print("=" * 64, flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。", flush=True)
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
