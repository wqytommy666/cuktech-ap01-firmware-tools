#!/usr/bin/env python3
"""Read-only analysis of a CUKTECH AP01 (BL618) flash dump.

This tool never talks to a device. It parses a dump produced by a BootROM
read so that a write is only attempted after the dump has been verified:

  1. Are both BFPT copies present, sane and CRC-valid?
  2. Which partition table is current, and what are the partitions?
  3. Which firmware build sits in each FW slot, and which slot boots?

Offsets and structures come from the Bouffalo boot2 reference headers in
``reference/`` and from the REA analysis recorded in
``cuktech-protocol-re/AP01_POGO_UART_FINDINGS.zh-CN.md``:

* partition table copies live at flash ``0xE000`` and ``0xF000``;
* each copy is ``0x10`` header bytes, ``entry_count * 0x24`` entries, then a
  4-byte CRC-32 over the entry array;
* the header CRC-32 covers the first 12 bytes (magic, version, count, age);
* a firmware slot starts with a 256-byte ``BFNP`` bootheader and its image
  begins ``group_image_offset`` (normally ``0x1000``) later.

Nothing here writes, erases or trusts an unverified dump.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

BFPT_MAGIC = 0x54504642  # "BFPT"
BFPT_BASES = (0xE000, 0xF000)
BFPT_HEADER_SIZE = 0x10
BFPT_ENTRY_SIZE = 0x24
BFPT_MAX_ENTRIES = 16

BOOTHEADER_MAGIC = {b"BFNP": "BFNP", b"BFAP": "BFAP"}
# The OTA writer stores a slot's first byte inverted until apply() succeeds, so
# 'B' becomes 0xBD on an interrupted update.
UNFINISHED_FIRST_BYTE = b"\xbd"
BOOTHEADER_SIZE = 0x100
FLASH_CFG_MAGIC = 0x47464346  # "FCFG"
CLK_CFG_MAGIC = 0x47464350  # "PCFG"
DEFAULT_IMAGE_OFFSET = 0x1000

BUILD_TAG_RE = re.compile(rb"ap01_v(\d{4})_release")

# SHA-256 of the image region [slot + 0x1000, slot + 0x1000 + img_len_cnt) for
# the builds already unpacked in this repository. Matching a dump slot by this
# hash identifies the firmware without trusting any string inside it.
KNOWN_IMAGE_SHA256 = {
    "6ece99402139e35f930d3c5aba6a727086024363ff0933fceaccc42fc49ae3c1": "1.0.2_0031",
    "570c4f09f1468861a64c9aab4b89f53d3b7b3fe4b54f668cfd80606cccf9f76a": "1.0.2_0041",
    "5864e8fd65c5668dbb35d2cb373b0aa45b8941d1cd939a4d458ec9f3de6826ae": "1.0.2_0055",
}


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_bfpt(data: bytes, base: int) -> dict[str, Any]:
    """Parse one BFPT copy. Returns a JSON-friendly dict, never raises."""
    table: dict[str, Any] = {"base": base, "ok": False, "entries": []}
    if base + BFPT_HEADER_SIZE > len(data):
        table["error"] = "dump ends before the table header"
        return table

    magic = _u32(data, base)
    version = _u16(data, base + 4)
    entry_count = _u16(data, base + 6)
    age = _u32(data, base + 8)
    crc = _u32(data, base + 12)
    computed = zlib.crc32(data[base:base + 12]) & 0xFFFFFFFF

    table.update(
        magic=f"0x{magic:08X}",
        magic_ok=magic == BFPT_MAGIC,
        version=version,
        entry_count=entry_count,
        age=age,
        crc32=f"0x{crc:08X}",
        crc32_computed=f"0x{computed:08X}",
        crc32_ok=computed == crc,
    )

    if magic != BFPT_MAGIC:
        table["error"] = "BFPT magic not found"
        return table
    if not 0 < entry_count <= BFPT_MAX_ENTRIES:
        table["error"] = f"implausible entry count {entry_count}"
        return table

    entries_start = base + BFPT_HEADER_SIZE
    entries_end = entries_start + entry_count * BFPT_ENTRY_SIZE
    if entries_end + 4 > len(data):
        table["error"] = "dump ends inside the entries"
        return table

    for index in range(entry_count):
        offset = entries_start + index * BFPT_ENTRY_SIZE
        ptype, device, active_index = struct.unpack_from("<BBB", data, offset)
        raw_name = data[offset + 3:offset + 12].split(b"\x00", 1)[0]
        name = raw_name.decode("ascii", "replace")
        # +12 address[0], +16 address[1], +20 length[0], +24 length[1],
        # +28 reserved, +32 age (confirmed against the boot2 parser/loader).
        addr0, addr1, len0, len1, _reserved = struct.unpack_from(
            "<IIIII", data, offset + 12
        )
        entry_age = _u32(data, offset + 32)
        table["entries"].append(
            {
                "index": index,
                "type": ptype,
                "device": device,
                "active_index": active_index,
                "name": name,
                "address": [addr0, addr1],
                "length": [len0, len1],
                "age": entry_age,
            }
        )

    # boot2 keeps a second CRC-32 immediately after the entry array; it covers
    # exactly the entries (write path: crc32(entries, entryCnt * 36)).
    entries_crc = _u32(data, entries_end)
    entries_computed = zlib.crc32(data[entries_start:entries_end]) & 0xFFFFFFFF
    table.update(
        entries_crc32=f"0x{entries_crc:08X}",
        entries_crc32_computed=f"0x{entries_computed:08X}",
        entries_crc32_ok=entries_crc == entries_computed,
        total_size=BFPT_HEADER_SIZE + entry_count * BFPT_ENTRY_SIZE + 4,
    )
    table["ok"] = True
    return table


def parse_bootheader(data: bytes, address: int) -> dict[str, Any]:
    """Parse a BFNP/BFAP firmware bootheader at ``address``."""
    header: dict[str, Any] = {"address": address, "ok": False}
    if address + BOOTHEADER_SIZE > len(data):
        header["error"] = "dump ends before the bootheader"
        return header

    magic = data[address:address + 4]
    if magic not in BOOTHEADER_MAGIC:
        # Before the OTA writer streams a slot it inverts the first byte, and
        # only apply() success restores it (REA: install/apply in 0055). A dump
        # taken mid-update therefore starts with 0xBD + "FNP"/"FAP".
        if magic[:1] == UNFINISHED_FIRST_BYTE and magic[1:] in (b"FNP", b"FAP"):
            header["unfinished_marker"] = True
            header["error"] = (
                "slot first byte inverted (unfinished OTA write marker)"
            )
            return header
        header["error"] = f"no BFNP/BFAP magic (found {magic!r})"
        return header

    flags = _u32(data, address + 120)
    group_offset = _u32(data, address + 124)
    aes_region_len = _u32(data, address + 128)
    image_length = _u32(data, address + 132)
    stored_hash = data[address + 136:address + 168]
    stored_crc = _u32(data, address + 252)
    computed_crc = zlib.crc32(data[address:address + 252]) & 0xFFFFFFFF

    header.update(
        magic=magic.decode("ascii"),
        revision=_u32(data, address + 4),
        flash_cfg_magic=f"0x{_u32(data, address + 8):08X}",
        clk_cfg_magic=f"0x{_u32(data, address + 100):08X}",
        flash_cfg_magic_ok=_u32(data, address + 8) == FLASH_CFG_MAGIC,
        clk_cfg_magic_ok=_u32(data, address + 100) == CLK_CFG_MAGIC,
        flags=f"0x{flags:08X}",
        sign_type=flags & 0x3,
        encrypt_type=(flags >> 2) & 0x3,
        no_segment=(flags >> 8) & 0x1,
        crc_ignore=(flags >> 16) & 0x1,
        hash_ignore=(flags >> 17) & 0x1,
        image_offset=group_offset,
        aes_region_len=aes_region_len,
        image_length=image_length,
        header_crc32=f"0x{stored_crc:08X}",
        header_crc32_computed=f"0x{computed_crc:08X}",
        header_crc32_ok=stored_crc == computed_crc,
    )

    image_start = address + group_offset
    image_end = image_start + image_length
    header["image_start"] = image_start
    header["image_end"] = image_end

    if image_start > len(data) or image_end > len(data):
        header["truncated"] = True
        header["error"] = "dump ends before the declared image"
        return header

    image = data[image_start:image_end]
    image_sha = _sha256(image)
    header["image_sha256"] = image_sha
    header["known_build"] = KNOWN_IMAGE_SHA256.get(image_sha)

    build = BUILD_TAG_RE.search(image)
    if build:
        header["build_tag"] = build.group(1).decode("ascii")

    header["image_hash_ok"] = None
    if not header["hash_ignore"]:
        expected = stored_hash.rstrip(b"\x00")
        header["image_hash_ok"] = hashlib.sha256(image).digest() == stored_hash

    header["ok"] = True
    return header


def active_fw_partition(table: dict[str, Any]) -> dict[str, Any] | None:
    for entry in table.get("entries", []):
        if entry["name"].upper() == "FW":
            return entry
    return None


def current_table(tables: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Pick the table boot2 would use: valid magic/CRC, then highest age."""
    usable = [t for t in tables
              if t.get("ok") and t.get("crc32_ok") and t.get("entries_crc32_ok")]
    if not usable:
        usable = [t for t in tables if t.get("ok") and t.get("crc32_ok")]
    if not usable:
        usable = [t for t in tables if t.get("ok")]
    if not usable:
        return None
    return max(usable, key=lambda t: (t["age"], t["base"]))


def scan_magic(data: bytes, needle: bytes, step: int) -> list[int]:
    stride = max(step, len(needle))
    return [offset for offset in range(0, len(data) - len(needle) + 1, stride)
            if data.startswith(needle, offset)]


def analyze(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    result: dict[str, Any] = {
        "file": str(path),
        "size": len(data),
        "size_hex": f"0x{len(data):X}",
        "size_looks_like_flash": None,
        "tables": [],
        "partitions": [],
        "active_table_base": None,
        "active_fw": None,
        "firmware": [],
        "bfpt_offsets": [],
        "bootheader_offsets": [],
        "warnings": [],
    }

    for exponent in range(20, 31):
        if len(data) == 1 << exponent:
            result["size_looks_like_flash"] = f"{1 << (exponent - 20)} MiB"
            break
    if result["size_looks_like_flash"] is None:
        result["warnings"].append("file size is not a power-of-two flash size")

    for base in BFPT_BASES:
        result["tables"].append(parse_bfpt(data, base))

    # A dump with an unexpected layout can still be inspected: report every
    # 4-byte-aligned BFPT magic so offsets are never assumed.
    result["bfpt_offsets"] = scan_magic(data, struct.pack("<I", BFPT_MAGIC), 4)
    for offset in result["bfpt_offsets"]:
        if offset in BFPT_BASES:
            continue
        result["tables"].append(parse_bfpt(data, offset))
        result["warnings"].append(
            f"extra BFPT at 0x{offset:X} (not the documented 0xE000/0xF000)"
        )

    chosen = current_table(result["tables"])
    if chosen is None:
        if data[:4] in BOOTHEADER_MAGIC:
            result["warnings"].append(
                "this looks like a single firmware image, not a full flash dump"
            )
        result["warnings"].append("no parseable partition table")
        return result

    readable = [t for t in result["tables"] if t.get("ok")]
    if len(readable) > 1:
        signatures = {
            tuple(
                (e["name"], e["active_index"], tuple(e["address"]), tuple(e["length"]))
                for e in t["entries"]
            )
            for t in readable
        }
        if len(signatures) > 1 and len({t["age"] for t in readable}) == 1:
            result["warnings"].append(
                "the BFPT copies disagree at the same age; the selected one may "
                "not match the bootloader's choice"
            )

    result["active_table_base"] = chosen["base"]
    result["partitions"] = chosen["entries"]

    missing = []
    if not chosen.get("crc32_ok"):
        missing.append("header CRC")
    if not chosen.get("entries_crc32_ok"):
        missing.append("entries CRC")
    if missing:
        result["warnings"].append(
            "selected BFPT failed " + " and ".join(missing)
            + "; treat this dump as unverified"
        )

    for entry in chosen["entries"]:
        for slot in (0, 1):
            length = entry["length"][slot]
            address = entry["address"][slot]
            if not length:
                continue
            if address + length > len(data):
                result["warnings"].append(
                    f"partition {entry['name']}[{slot}] 0x{address:X}+0x{length:X} "
                    "exceeds the dump"
                )

    fw = active_fw_partition(chosen)
    if fw is None:
        result["warnings"].append("no partition named FW")
    else:
        slot = fw["active_index"]
        if slot not in (0, 1):
            result["warnings"].append(f"FW active_index {slot} is out of range")
        else:
            result["active_fw"] = {
                "entry": fw["index"],
                "slot": slot,
                "address": fw["address"][slot],
                "length": fw["length"][slot],
            }
            if fw["address"][slot] + fw["length"][slot] > len(data):
                result["warnings"].append("active FW slot exceeds the dump")

    candidates = {base for base in (0x0, 0x10000, 0x210000)}
    if result["active_fw"]:
        candidates.add(result["active_fw"]["address"])
    for entry in chosen["entries"]:
        candidates.update(a for a in entry["address"] if a)
    for address in sorted(a for a in candidates if 0 <= a < len(data)):
        header = parse_bootheader(data, address)
        if header.get("ok") or "no BFNP/BFAP magic" not in header.get("error", ""):
            result["firmware"].append(header)
    for header in result["firmware"]:
        if header.get("unfinished_marker"):
            result["warnings"].append(
                f"FW slot at 0x{header['address']:X} is marked unfinished; "
                "an OTA write did not reach apply()"
            )

    result["bootheader_offsets"] = sorted(
        set(scan_magic(data, b"BFNP", DEFAULT_IMAGE_OFFSET))
        | set(scan_magic(data, b"BFAP", DEFAULT_IMAGE_OFFSET))
    )

    return result


def _fmt_address(value: int) -> str:
    return f"0x{value:08X}"


def render(result: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"File : {result['file']}")
    lines.append(
        f"Size : {result['size']:,} bytes ({result['size_hex']})"
        + (f" -> {result['size_looks_like_flash']}"
           if result.get("size_looks_like_flash") else "")
    )

    lines.append("")
    lines.append("Partition tables (BFPT)")
    if not result["tables"]:
        lines.append("  none")
    for table in result["tables"]:
        if not table.get("magic_ok"):
            lines.append(f"  {_fmt_address(table['base'])}  no BFPT magic")
            continue
        if not table.get("ok"):
            lines.append(f"  {_fmt_address(table['base'])}  FAIL: {table.get('error')}")
            continue
        crc = "hdr-crc ok" if table.get("crc32_ok") else "hdr-crc BAD"
        if table.get("entries_crc32_ok"):
            entry_crc = "entries-crc ok"
        else:
            entry_crc = "entries-crc BAD"
        lines.append(
            f"  {_fmt_address(table['base'])}  v{table['version']}  "
            f"entries={table['entry_count']}  age={table['age']}  "
            f"{crc}  {entry_crc}  [ok]"
        )
    if result.get("active_table_base") is not None:
        lines.append(f"  -> current table: {_fmt_address(result['active_table_base'])}")

    if result["partitions"]:
        lines.append("")
        lines.append("Partitions (current table)")
        lines.append(
            "  idx type dev act name      address0    address1    length0     length1     age"
        )
        for entry in result["partitions"]:
            lines.append(
                f"  [{entry['index']:02d}] {entry['type']:<4} {entry['device']:<3} "
                f"{entry['active_index']:<3} {entry['name']:<8}  "
                f"{_fmt_address(entry['address'][0])}  {_fmt_address(entry['address'][1])}  "
                f"{_fmt_address(entry['length'][0])}  {_fmt_address(entry['length'][1])}  "
                f"{entry['age']}"
            )

    if result.get("active_fw"):
        active = result["active_fw"]
        lines.append("")
        lines.append(
            f"Active FW slot: index {active['slot']} -> {_fmt_address(active['address'])} "
            f"(length {_fmt_address(active['length'])})"
        )
    else:
        lines.append("")
        lines.append("Active FW slot: unknown")

    if result["firmware"]:
        lines.append("")
        lines.append("Firmware bootheaders")
        for header in result["firmware"]:
            if not header.get("ok"):
                if header.get("unfinished_marker"):
                    lines.append(
                        f"  {_fmt_address(header['address'])}  UNFINISHED slot "
                        "(first byte inverted to 0xBD)"
                    )
                else:
                    lines.append(f"  {_fmt_address(header['address'])}  {header.get('error')}")
                continue
            identity = header.get("known_build") or (
                f"build:{header['build_tag']}" if header.get("build_tag") else "unidentified"
            )
            flags = []
            if header["header_crc32_ok"]:
                flags.append("hdr-crc ok")
            else:
                flags.append("hdr-crc BAD")
            if not (header["flash_cfg_magic_ok"] and header["clk_cfg_magic_ok"]):
                flags.append("cfg-magic BAD")
            if header["hash_ignore"]:
                flags.append("hash ignored")
            elif header["image_hash_ok"]:
                flags.append("image-hash ok")
            else:
                flags.append("image-hash BAD")
            if header.get("truncated"):
                flags.append("truncated")
            lines.append(
                f"  {_fmt_address(header['address'])}  {header['magic']}  "
                f"img_len={_fmt_address(header['image_length'])}  "
                f"sha256={header['image_sha256'][:16]}…  "
                f"{identity}  [{' | '.join(flags)}]"
            )
            if header["sign_type"] or header["encrypt_type"]:
                lines.append(
                    f"      sign_type={header['sign_type']} "
                    f"encrypt_type={header['encrypt_type']}"
                )

    if result["bootheader_offsets"]:
        lines.append("")
        lines.append(
            "BFNP/BFAP found at: "
            + ", ".join(_fmt_address(o) for o in result["bootheader_offsets"])
        )

    if result["warnings"]:
        lines.append("")
        lines.append("Warnings")
        for warning in result["warnings"]:
            lines.append(f"  ! {warning}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only analysis of a CUKTECH AP01 (BL618) flash dump."
    )
    parser.add_argument("dump", type=Path, help="flash dump produced by a BootROM read")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument(
        "--expect-active",
        choices=["0031", "0041", "0055"],
        help="exit non-zero unless the booting FW slot matches this build",
    )
    args = parser.parse_args(argv)

    if not args.dump.is_file():
        parser.error(f"not a file: {args.dump}")

    result = analyze(args.dump)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render(result))

    if not any(t.get("ok") for t in result["tables"]):
        print("error: no usable partition table in this dump", file=sys.stderr)
        return 2

    if args.expect_active:
        active = result.get("active_fw")
        expected = f"1.0.2_{args.expect_active}"
        if not active:
            print("error: cannot determine the booting firmware slot", file=sys.stderr)
            return 2
        booting = next(
            (h for h in result["firmware"]
             if h.get("ok") and h["address"] == active["address"]),
            None,
        )
        identity = None
        if booting:
            identity = booting.get("known_build") or (
                f"1.0.2_{booting['build_tag']}" if booting.get("build_tag") else None
            )
        if identity != expected:
            print(
                f"error: booting slot holds {identity or 'an unidentified build'}, "
                f"expected {expected}",
                file=sys.stderr,
            )
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
