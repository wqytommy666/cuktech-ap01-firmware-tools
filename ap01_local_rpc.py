#!/usr/bin/env python3
"""Send AP01 MiIO RPC over LAN broadcast, without Xiaomi cloud transport.

This deliberately uses IPv4 broadcast for both discovery and the encrypted
request.  It works around the current router's broken/isolated ARP path: AP01
receives subnet broadcasts and can reply to the Mac, even though a unicast
packet from the Mac currently fails with EHOSTUNREACH.

Run ``bootstrap`` once while the Xiaomi account is reachable.  The AP01's
MiIO token and DID are then kept in the user's macOS login Keychain, never in
the project directory.  Later ``info``/``call`` operations need only the local
Wi-Fi/LAN; WAN access is not used.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import random
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from miio.protocol import Message

from mi_cloud import MODEL, MiCloud


MIIO_PORT = 54321
MIIO_HELLO = bytes.fromhex("21310020" + "ffffffff" * 3 + "00" * 16)
KEYCHAIN_SERVICE = "cuktech-ap01-tools.local-miio"
KEYCHAIN_ACCOUNT = MODEL
SECRET_KEYS = ("token", "password", "passwd", "pass_token", "ssecurity")


@dataclass(frozen=True)
class LocalIdentity:
    did: int
    token: bytes
    last_ip: str


def _security(*args: str, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["security", *args],
        input=input_text,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def save_identity(identity: LocalIdentity) -> None:
    payload = json.dumps(
        {
            "did": identity.did,
            "token": identity.token.hex(),
            "last_ip": identity.last_ip,
        },
        separators=(",", ":"),
    )
    # A trailing -w asks security(1) interactively instead of exposing the
    # password in argv.  It prompts twice for a new item; extra input is
    # harmless when an existing item needs only one prompt.
    run = _security(
        "add-generic-password",
        "-U",
        "-a",
        KEYCHAIN_ACCOUNT,
        "-s",
        KEYCHAIN_SERVICE,
        "-l",
        "CUKTECH AP01 local MiIO identity",
        "-w",
        input_text=payload + "\n" + payload + "\n",
    )
    if run.returncode != 0:
        raise RuntimeError(f"写入 macOS Keychain 失败：{run.stderr.strip()}")


def load_identity() -> LocalIdentity:
    run = _security(
        "find-generic-password",
        "-a",
        KEYCHAIN_ACCOUNT,
        "-s",
        KEYCHAIN_SERVICE,
        "-w",
    )
    if run.returncode != 0 or not run.stdout.strip():
        raise RuntimeError("未找到离线身份；联网时先运行 ap01_local_rpc.py bootstrap")
    try:
        value = json.loads(run.stdout)
        token = bytes.fromhex(str(value["token"]))
        identity = LocalIdentity(int(value["did"]), token, str(value["last_ip"]))
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise RuntimeError("Keychain 中的 AP01 离线身份格式无效") from error
    if len(identity.token) != 16:
        raise RuntimeError("Keychain 中的 AP01 MiIO token 长度无效")
    return identity


def delete_identity() -> bool:
    run = _security(
        "delete-generic-password",
        "-a",
        KEYCHAIN_ACCOUNT,
        "-s",
        KEYCHAIN_SERVICE,
    )
    return run.returncode == 0


def bootstrap() -> LocalIdentity:
    device = MiCloud().ap01()
    token = bytes.fromhex(str(device.get("token") or ""))
    if len(token) != 16:
        raise RuntimeError("小米设备列表未返回有效的 AP01 MiIO token")
    identity = LocalIdentity(
        did=int(device["did"]),
        token=token,
        last_ip=str(device.get("localip") or "0.0.0.0"),
    )
    save_identity(identity)
    return identity


def default_broadcast(last_ip: str) -> str:
    address = ipaddress.ip_address(last_ip)
    if address.version != 4 or address.is_unspecified:
        return "255.255.255.255"
    return str(ipaddress.ip_network(f"{address}/24", strict=False).broadcast_address)


def discover_target(
    sock: socket.socket, broadcast: str, did: int, timeout: float
) -> tuple[bytes, int, str]:
    for _ in range(3):
        sock.sendto(MIIO_HELLO, (broadcast, MIIO_PORT))
        time.sleep(0.03)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            packet, source = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if len(packet) < 32 or packet[:2] != b"\x21\x31":
            continue
        _, length, _, found_did, timestamp = struct.unpack(">HHIII", packet[:16])
        if length == 32 and found_did == did:
            return found_did.to_bytes(4, "big"), timestamp, source[0]
    raise TimeoutError("局域网广播中未发现 AP01；确认屏幕 Wi-Fi 已连接")


def build_request(
    identity: LocalIdentity,
    device_id: bytes,
    timestamp: int,
    method: str,
    params: Any,
    request_id: int,
) -> bytes:
    request = {"id": request_id, "method": method, "params": params}
    header = {
        "length": 0,
        "unknown": 0,
        "device_id": device_id,
        "ts": dt.datetime.utcfromtimestamp(timestamp + 1),
    }
    return Message.build(
        {"data": {"value": request}, "header": {"value": header}, "checksum": 0},
        token=identity.token,
    )


def local_rpc(
    identity: LocalIdentity,
    method: str,
    params: Any,
    *,
    broadcast: str,
    timeout: float,
) -> tuple[Any, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.15)
    sock.bind(("0.0.0.0", 0))
    try:
        device_id, timestamp, discovered_ip = discover_target(
            sock, broadcast, identity.did, timeout
        )
        request_id = random.randint(1, 9000)
        packet = build_request(
            identity, device_id, timestamp, method, params, request_id
        )
        # Send a command only once.  Discovery is repeated because it is
        # read-only, but silently repeating an arbitrary RPC could duplicate a
        # state change on firmware that does not de-duplicate request ids.
        sock.sendto(packet, (broadcast, MIIO_PORT))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                reply, source = sock.recvfrom(4096)
            except socket.timeout:
                continue
            try:
                decoded = Message.parse(reply, token=identity.token).data.value
            except Exception:
                # Other MiIO devices on the broadcast domain use different tokens.
                continue
            if not isinstance(decoded, dict) or decoded.get("id") != request_id:
                continue
            if "error" in decoded:
                raise RuntimeError(f"AP01 RPC error: {redact(decoded['error'])}")
            return decoded.get("result", decoded), source[0]
        raise TimeoutError("AP01 收到发现广播，但未返回有效的加密 RPC 响应")
    finally:
        sock.close()


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        output = {}
        for key, item in value.items():
            normalized = str(key).lower().replace("-", "_")
            output[key] = "<redacted>" if any(secret in normalized for secret in SECRET_KEYS) else redact(item)
        return output
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def parse_params(raw: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError as error:
        raise argparse.ArgumentTypeError(f"params 不是有效 JSON：{error}") from error


def main() -> None:
    parser = argparse.ArgumentParser(description="AP01 offline LAN MiIO RPC over broadcast")
    subparsers = parser.add_subparsers(dest="operation", required=True)
    subparsers.add_parser("bootstrap", help="联网读取身份并保存到 macOS Keychain")
    subparsers.add_parser("delete-keychain", help="删除保存的离线身份")

    info = subparsers.add_parser("info", help="离线读取并脱敏显示 miIO.info")
    info.add_argument("--broadcast")
    info.add_argument("--timeout", type=float, default=2.0)

    call = subparsers.add_parser("call", help="通过局域网广播发送现有 MiIO 方法")
    call.add_argument("method")
    call.add_argument("params", nargs="?", type=parse_params, default=[])
    call.add_argument("--broadcast")
    call.add_argument("--timeout", type=float, default=2.0)
    args = parser.parse_args()

    if args.operation == "bootstrap":
        identity = bootstrap()
        print(
            json.dumps(
                {
                    "status": "saved_to_macos_keychain",
                    "model": MODEL,
                    "last_ip": identity.last_ip,
                },
                ensure_ascii=False,
            )
        )
        return
    if args.operation == "delete-keychain":
        print(json.dumps({"deleted": delete_identity()}))
        return

    identity = load_identity()
    broadcast = args.broadcast or default_broadcast(identity.last_ip)
    method = "miIO.info" if args.operation == "info" else args.method
    params = [] if args.operation == "info" else args.params
    result, source = local_rpc(
        identity, method, params, broadcast=broadcast, timeout=args.timeout
    )
    print(
        json.dumps(
            {
                "transport": "local_udp_broadcast",
                "method": method,
                "source": source,
                "result": redact(result),
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
