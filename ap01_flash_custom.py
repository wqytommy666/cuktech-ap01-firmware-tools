#!/usr/bin/env python3
"""在 AP01 上写入自定义镜像：免降级直写，或先降到 0031。

三条路线（都用同一套离线镜像准备逻辑）：

1. ``unsigned``  —— 设备已经是 1.0.2_0031。0031 的 ``miIO.ota`` 没有
   0041/0055 的 “unsigned app firmware rejected” 分支，直接
   ``signed_file:false`` 安装，不校验签名。
2. ``direct``   —— 设备是 1.0.2_0041/0055，但不想降级。把镜像首字节取反后
   仍以 ``signed_file:true`` 下发：下载阶段会先把整镜像流式写进非活动槽，
   安装阶段的签名校验随后失败（预期），但槽里已经有完整镜像；再用
   ``miIO.recovery``（只校验尾部长度 + CRC32，不验签）切槽。
3. ``downgrade``—— 用官方 0031 镜像降级（0031 带合法签名，安装阶段能过），
   之后按路线 1 写任意自定义镜像。这是已被第三方 workbench 验证的保守路径。

安全约定：
* 默认只做离线准备，真正下发改写设备必须加 ``--execute``。
* ``direct`` 依赖 boot2 不拒绝改过的镜像；这是唯一未在真机证实的点。
* 每次调用最多发一次 ``miIO.ota``，不做自动重试，避免把设备写坏。
"""

from __future__ import annotations

import argparse
import hashlib
import time
from pathlib import Path
from typing import Any

try:
    from ap01_custom_ota import (
        RECOVERY_TAG,
        md5_file,
        probe_ota_url,
        recovery_crc,
        refresh_recovery_trailer,
        upload_to_xiaomi,
    )
    from mi_cloud import MiCloud
except Exception:  # pragma: no cover - 仅用于让 --help 在缺依赖时也能用
    MiCloud = None  # type: ignore[assignment]


FOOTER_LEN = 40
BFNP_MAGIC = (b"BFNP", b"BFAP")
FIRST_BYTE_FLIP = 0xFF


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_image(path: Path) -> dict[str, Any]:
    """Return the facts the device will check, without modifying the file."""

    data = path.read_bytes()
    info: dict[str, Any] = {
        "path": str(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "first_byte": f"0x{data[0]:02X}" if data else None,
        "magic": data[:4].decode("ascii", "replace"),
    }
    marker = data.rfind(RECOVERY_TAG)
    info["trailer_offset"] = marker
    info["trailer_count"] = data.count(RECOVERY_TAG)
    ok = marker >= 0 and marker + FOOTER_LEN == len(data)
    info["trailer_ok"] = ok
    if ok:
        import struct

        stored_len = struct.unpack_from(">I", data, marker + 32)[0]
        stored_crc = struct.unpack_from("<I", data, marker + 36)[0]
        computed_crc = recovery_crc(data[:-4])
        info.update(
            stored_length=stored_len,
            computed_length=len(data),
            length_ok=stored_len == len(data),
            stored_crc=f"0x{stored_crc:08X}",
            computed_crc=f"0x{computed_crc:08X}",
            crc_ok=stored_crc == computed_crc,
        )
    info["magic_ok"] = data[:4] in BFNP_MAGIC
    return info


def prepare_wire(
    source: Path,
    output: Path,
    *,
    preinvert_first_byte: bool = True,
    refresh_trailer: bool = True,
) -> bytearray:
    """Build the exact byte stream that must be served to the device.

    The trailer CRC is always computed over the *original* image.  The device's
    OTA writer inverts the first byte when it stores the image, so a wire image
    with the first byte already inverted ends up byte-identical in flash and the
    recovery CRC check passes.  Do the trailer refresh *before* the flip.
    """

    data = bytearray(source.read_bytes())
    if data[:4] not in BFNP_MAGIC and not (
        data[:1] == b"\xbd" and data[1:4] in (b"FNP", b"FAP")
    ):
        raise SystemExit(f"{source} 不是 BFNP/BFAP 镜像（前 4 字节 {data[:4]!r}）")

    if refresh_trailer:
        refresh_recovery_trailer(data)

    marker = data.rfind(RECOVERY_TAG)
    import struct

    if marker < 0 or marker + FOOTER_LEN != len(data):
        raise SystemExit("镜像尾部不是 AP01 的 40 字节 RECOVERYTAG 布局")
    stored_len = struct.unpack_from(">I", data, marker + 32)[0]
    stored_crc = struct.unpack_from("<I", data, marker + 36)[0]
    if stored_len != len(data) or stored_crc != recovery_crc(data[:-4]):
        raise SystemExit("RECOVERYTAG 长度/CRC 自检失败")

    if preinvert_first_byte:
        data[0] ^= FIRST_BYTE_FLIP

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)
    return data


def _result_ok(result: Any) -> bool:
    if result == ["ok"] or result == "ok":
        return True
    return isinstance(result, list) and "ok" in result


def _rpc(cloud: "MiCloud", did: str, method: str, params: Any) -> Any:
    response = cloud.rpc(did, method, params)
    if response.get("code") != 0:
        raise RuntimeError(
            f"{method} 被拒绝：code={response.get('code')} "
            f"message={response.get('message', 'unknown')}"
        )
    return response.get("result")


class LocalRpcClient:
    """Adapter that looks like :class:`MiCloud` but talks over LAN broadcast.

    It reuses ``ap01_local_rpc`` (MiIO over UDP 54321, token from Keychain), so
    ``ap01_flash_custom.py run --local-rpc`` needs neither the Xiaomi cloud nor
    MiHome credentials.  ``--url`` should point at the local HTTPS OTA server.
    """

    def __init__(self) -> None:
        from ap01_local_rpc import default_broadcast, load_identity  # local import

        self.identity = load_identity()
        self.broadcast = default_broadcast(self.identity.last_ip)
        self.timeout = 8.0

    def _call(self, method: str, params: Any) -> Any:
        from ap01_local_rpc import local_rpc

        result, _source = local_rpc(
            self.identity, method, params, broadcast=self.broadcast, timeout=self.timeout
        )
        return result

    def ap01(self) -> dict[str, Any]:
        from mi_cloud import MODEL

        return {
            "did": self.identity.did,
            "model": MODEL,
            "isOnline": True,
            "localip": self.identity.last_ip,
            "fw_ver": "unknown (local rpc)",
        }

    def rpc(self, did: str, method: str, params: Any = None) -> dict[str, Any]:
        try:
            return {"code": 0, "result": self._call(method, params if params is not None else [])}
        except Exception as error:  # surface as a MiCloud-shaped error
            return {"code": -1, "message": str(error)}


def _ota_params(
    url: str,
    wire: Path,
    *,
    signed: bool,
    install: bool,
) -> dict[str, Any]:
    params: dict[str, Any] = {
        "app_url": url,
        "file_md5": md5_file(wire),
        "proc": "dnld install" if install else "dnld",
        "mode": "normal",
        "signed_file": signed,
        "original_length": wire.stat().st_size,
    }
    if install:
        params["install"] = "1"
    if signed:
        # 0041/0055 的 parse 只有在 signed_file 为真时才继续；这两个字段是
        # 让下载阶段完整落盘、并把签名校验留在 install 阶段的关键。
        params["app_force"] = 1
        params["cert_verify"] = "optional"
    return params


def _poll(cloud: "MiCloud", did: str, timeout: int) -> str:
    """Wait for the download to finish; return the last observed stage."""

    start = time.monotonic()
    last = ""
    while time.monotonic() - start < timeout:
        try:
            state = _rpc(cloud, did, "miIO.get_ota_state", [])
            progress = _rpc(cloud, did, "miIO.get_ota_progress", [])
        except Exception:
            time.sleep(3)
            continue
        stage = state[0] if isinstance(state, list) and state else state
        value = progress[0] if isinstance(progress, list) and progress else progress
        line = f"state={stage} progress={value}"
        if line != last:
            print(f"[{int(time.monotonic() - start):>3}s] {line}")
            last = line
        if value == 100 or stage in ("downloaded", "installed"):
            return str(stage)
        if value == 101:
            # 101 既可能是成功后的旧标记，也可能是 install 失败（预期）。
            return "101"
        time.sleep(3)
    return last


def _commit_recovery(cloud: "MiCloud", did: str, retries: int = 3) -> bool:
    """Ask the device to CRC-check the staged slot and switch to it."""

    for attempt in range(1, retries + 1):
        result = _rpc(cloud, did, "miIO.recovery", {"module": "app"})
        if _result_ok(result):
            print(f"miIO.recovery 已接受（第 {attempt} 次）")
            return True
        print(f"miIO.recovery 返回 {result!r}（第 {attempt}/{retries} 次）")
        time.sleep(10)
    return False


def deliver(
    cloud: "MiCloud",
    wire: Path,
    url: str,
    *,
    strategy: str,
    execute: bool,
    timeout: int,
) -> None:
    device = cloud.ap01()
    did = str(device["did"])
    print(f"设备 DID={did} model={device.get('model')} 在线={device.get('isOnline')}")

    if strategy == "downgrade":
        if not execute:
            print("DRY-RUN：将发送 ota.downgrade{downgrade:1} → miIO.ota → miIO.recovery")
            return
        result = _rpc(cloud, did, "ota.downgrade", {"downgrade": 1})
        if not _result_ok(result):
            raise RuntimeError(f"ota.downgrade 未接受：{result!r}")

    signed = strategy != "unsigned"
    params = _ota_params(url, wire, signed=signed, install=True)
    print(f"strategy={strategy} signed_file={signed} md5={params['file_md5']} "
          f"length={params['original_length']}")
    if not execute:
        print("DRY-RUN：将发送 miIO.ota，然后按需 miIO.recovery")
        return
    probe_ota_url(url)
    result = _rpc(cloud, did, "miIO.ota", params)
    if not _result_ok(result):
        raise RuntimeError(f"miIO.ota 未接受：{result!r}")

    stage = _poll(cloud, did, timeout)
    print(f"下载阶段结束：{stage}")

    # 0031 的 unsigned 安装会自己切槽。0041/0055 的 direct 路线靠 recovery
    # 补一次 CRC 切槽；downgrade 写入的 0031 官方镜像虽然 install 能验签通过并
    # 自己切槽，但再发一次 recovery 是幂等的（CRC 同一槽、切同一槽），
    # workbench 也这么做，作为保险。
    if strategy in ("direct", "downgrade"):
        if not _commit_recovery(cloud, did):
            raise RuntimeError("miIO.recovery 未成功；镜像可能没通过 CRC 或设备不在线")


def cmd_inspect(args: argparse.Namespace) -> int:
    info = inspect_image(args.image)
    for key, value in info.items():
        print(f"{key:>16}: {value}")
    return 0


def cmd_prepare(args: argparse.Namespace) -> int:
    data = prepare_wire(
        args.image,
        args.output,
        preinvert_first_byte=not args.no_preinvert,
        refresh_trailer=not args.no_refresh,
    )
    wire_md5 = hashlib.md5(data).hexdigest()
    print(f"已写出 {args.output}（{len(data)} 字节）")
    print(f"wire first_byte=0x{data[0]:02X} md5={wire_md5}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    if args.strategy is None:
        raise SystemExit("--strategy 必填：unsigned / direct / downgrade")
    # 0031 的原生 unsigned 安装已在真机验证：`ap01_custom_ota.py` 直接下发
    # 未取反的镜像即可。0041/0055 的写入器会在 offset 0 取反首字节，所以直写
    # 与降级路线必须先把首字节预反转，flash 里才是原镜像、recovery CRC 才过。
    preinvert = args.strategy in ("direct", "downgrade")
    if args.no_preinvert:
        preinvert = False
    if args.force_preinvert:
        preinvert = True
    wire = args.output
    prepare_wire(
        args.image,
        wire,
        preinvert_first_byte=preinvert,
        refresh_trailer=True,
    )
    if not args.execute and not args.upload:
        # 完整 dry-run：不碰米家凭据，只把将要下发的参数打印出来。
        signed = args.strategy != "unsigned"
        params = _ota_params(args.url or "https://<ota-host>/image.bin", wire,
                             signed=signed, install=True)
        print("DRY-RUN：离线镜像已准备好，未连接设备。")
        if args.strategy == "downgrade":
            print("  将先发送 ota.downgrade {downgrade: 1}")
        print(f"  miIO.ota {params}")
        if args.strategy in ("direct", "downgrade"):
            print("  下载完成后发送 miIO.recovery {module: 'app'}")
        print("确认无误后加 --execute --url <真实 URL> 真正下发。")
        return 0
    if args.local_rpc and args.upload:
        raise SystemExit("--local-rpc 不能用 --upload（FDS 走云端）；请配合本地 HTTPS 服务的 --url")
    if not args.url and not args.upload:
        raise SystemExit(
            "需要 --url（AP01 可访问的 OTA 地址）、--upload（FDS），"
            "或 --local-rpc + --url（本地 HTTPS 服务）"
        )
    if args.local_rpc:
        cloud = LocalRpcClient()
        print("传输后端：LAN 本地 MiIO（无需米家凭据）")
    else:
        cloud = MiCloud()
    url = args.url
    if args.upload:
        url = upload_to_xiaomi(
            cloud, wire, fds_did=args.fds_did, fds_model=args.fds_model
        )
    deliver(
        cloud,
        wire,
        url,
        strategy=args.strategy,
        execute=args.execute,
        timeout=args.timeout,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("inspect", help="检查镜像尾部/长度/CRC，不改文件")
    p.add_argument("image", type=Path)
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("prepare", help="刷新尾部并（默认）取反首字节")
    p.add_argument("image", type=Path)
    p.add_argument("--output", "-o", type=Path, required=True)
    p.add_argument("--no-preinvert", action="store_true")
    p.add_argument("--no-refresh", action="store_true")
    p.set_defaults(func=cmd_prepare)

    p = sub.add_parser("run", help="准备并下发（默认 dry-run）")
    p.add_argument("image", type=Path)
    p.add_argument("--strategy", choices=["unsigned", "direct", "downgrade"], required=True)
    p.add_argument("--output", "-o", type=Path, default=Path("ap01-wire.bin"))
    p.add_argument("--url", help="已签名的 AP01 兼容 OTA URL")
    p.add_argument("--upload", action="store_true", help="通过 Xiaomi FDS 上传后使用返回 URL")
    p.add_argument("--local-rpc", action="store_true",
                   help="用局域网 MiIO 广播下发（无需米家凭据）；需配合本地 HTTPS 服务的 --url")
    p.add_argument("--fds-did")
    p.add_argument("--fds-model")
    p.add_argument("--timeout", type=int, default=360)
    p.add_argument("--execute", action="store_true", help="真正下发改写设备")
    p.add_argument("--no-preinvert", action="store_true", help="调试用：不取反首字节")
    p.add_argument("--force-preinvert", action="store_true", help="即使 unsigned 也取反首字节")
    p.set_defaults(func=cmd_run)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except PermissionError as error:
        raise SystemExit(
            "读取米家凭据失败（macOS TCC）。请给终端/OpenCode 授予“完全磁盘访问权限”，"
            f"或改用 --url 走本机 OTA 服务。原始错误：{error}"
        ) from None


if __name__ == "__main__":
    raise SystemExit(main())
