import contextlib
import io
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

import ap01_flash_analyze as analyzer

HERE = Path(__file__).resolve().parent
ARTIFACTS = HERE / "artifacts"
BUILD_0031 = ARTIFACTS / "ap01-1.0.2_0031.bin"
BUILD_0041 = next(
    (p for p in (
        ARTIFACTS / "ap01-1.0.2_0041.bin",
        HERE.parent / "cuktech-ap01-screen-kit" / "artifacts" / "ap01-1.0.2_0041.bin",
    ) if p.is_file()),
    ARTIFACTS / "ap01-1.0.2_0041.bin",
)

FW_A = 0x00010000
FW_B = 0x00710000
FW_LEN = 0x00700000
RESOURCE = 0x00E10000
FLASH_SIZE = 0x01000000


def build_entry(index: int, ptype: int, name: str, addresses, lengths,
                active_index: int = 0, age: int = 0) -> bytes:
    entry = struct.pack("<BBB", ptype, 0, active_index)
    entry += name.encode("ascii").ljust(9, b"\x00")
    # +0x0C address[0], +0x10 address[1], +0x14 length[0], +0x18 length[1],
    # +0x1C reserved, +0x20 age.
    entry += struct.pack(
        "<IIIIII", addresses[0], addresses[1], lengths[0], lengths[1], 0, age
    )
    assert len(entry) == analyzer.BFPT_ENTRY_SIZE, len(entry)
    return entry


def build_bfpt(entries: list[bytes], age: int, version: int = 0) -> bytes:
    count = len(entries)
    head = struct.pack("<IHHI", analyzer.BFPT_MAGIC, version, count, age)
    crc = zlib.crc32(head) & 0xFFFFFFFF
    body = b"".join(entries)
    entries_crc = zlib.crc32(body) & 0xFFFFFFFF
    return head + struct.pack("<I", crc) + body + struct.pack("<I", entries_crc)


def synthetic_dump(age0: int = 3, age1: int = 1, active0: int = 0,
                   active1: int = 1) -> bytes:
    flash = bytearray(FLASH_SIZE)
    flash[FW_A:FW_A + BUILD_0031.stat().st_size] = BUILD_0031.read_bytes()
    flash[FW_B:FW_B + BUILD_0041.stat().st_size] = BUILD_0041.read_bytes()

    def entries(active: int) -> list[bytes]:
        return [
            build_entry(0, 0x16, "Boot2", (0, 0), (0xE000, 0)),
            build_entry(1, 0x00, "FW", (FW_A, FW_B), (FW_LEN, FW_LEN),
                        active_index=active, age=3),
            build_entry(2, 0x02, "media", (RESOURCE, 0), (FLASH_SIZE - RESOURCE, 0)),
        ]

    table0 = build_bfpt(entries(active0), age=age0)
    table1 = build_bfpt(entries(active1), age=age1)
    flash[0xE000:0xE000 + len(table0)] = table0
    flash[0xF000:0xF000 + len(table1)] = table1
    return bytes(flash)


class FlashAnalyzeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not BUILD_0031.is_file() or not BUILD_0041.is_file():
            raise unittest.SkipTest("known AP01 firmware artifacts are not present")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dump_path = Path(cls.tmp.name) / "ap01-dump.bin"
        cls.dump_path.write_bytes(synthetic_dump())

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_bfpt_header_round_trips(self) -> None:
        data = build_bfpt([build_entry(0, 0x16, "Boot2", (0, 0), (0xE000, 0))], age=7)
        table = analyzer.parse_bfpt(data, 0)
        self.assertTrue(table["ok"])
        self.assertTrue(table["crc32_ok"])
        self.assertTrue(table["entries_crc32_ok"])
        self.assertEqual(table["entry_count"], 1)
        self.assertEqual(table["age"], 7)
        self.assertEqual(table["entries"][0]["name"], "Boot2")
        # One entry: 16 header + 1*36 entry + 4 entries-CRC = 56 bytes.
        self.assertEqual(table["total_size"], 56)

    def test_max_table_is_596_bytes(self) -> None:
        self.assertEqual(
            analyzer.BFPT_HEADER_SIZE
            + analyzer.BFPT_MAX_ENTRIES * analyzer.BFPT_ENTRY_SIZE
            + 4,
            596,
        )

    def test_entry_age_is_at_plus_0x20(self) -> None:
        entry = build_entry(0, 0x00, "FW", (0x10000, 0x710000),
                            (0x700000, 0x700000), active_index=1, age=42)
        table = analyzer.parse_bfpt(build_bfpt([entry], age=5), 0)
        self.assertEqual(table["entries"][0]["age"], 42)
        self.assertEqual(table["entries"][0]["active_index"], 1)

    def test_bfpt_crc_mismatch_is_reported_not_accepted(self) -> None:
        entry = build_entry(0, 0x16, "Boot2", (0, 0), (0xE000, 0))
        data = bytearray(build_bfpt([entry], age=1))
        data[8] ^= 0xFF  # corrupt age, header CRC no longer matches
        table = analyzer.parse_bfpt(bytes(data), 0)
        self.assertTrue(table["ok"])
        self.assertFalse(table["crc32_ok"])

    def test_entries_crc_mismatch_is_reported(self) -> None:
        entry = build_entry(0, 0x16, "Boot2", (0, 0), (0xE000, 0))
        data = bytearray(build_bfpt([entry], age=1))
        data[16] ^= 0xFF  # corrupt the entry body, entries CRC no longer matches
        table = analyzer.parse_bfpt(bytes(data), 0)
        self.assertTrue(table["ok"])
        self.assertTrue(table["crc32_ok"])
        self.assertFalse(table["entries_crc32_ok"])

    def test_inverted_first_byte_marks_unfinished_slot(self) -> None:
        header = analyzer.parse_bootheader(
            bytes(analyzer.UNFINISHED_FIRST_BYTE + b"FNP" + b"\x00" * 252), 0
        )
        self.assertFalse(header["ok"])
        self.assertTrue(header["unfinished_marker"])

        data = bytearray(synthetic_dump())
        data[FW_B] = analyzer.UNFINISHED_FIRST_BYTE[0]
        path = Path(self.tmp.name) / "mid-ota.bin"
        path.write_bytes(bytes(data))
        result = analyzer.analyze(path)
        self.assertTrue(
            any("marked unfinished" in w for w in result["warnings"])
        )

    def test_bootheader_matches_known_build(self) -> None:
        data = BUILD_0031.read_bytes()
        header = analyzer.parse_bootheader(data, 0)
        self.assertTrue(header["ok"])
        self.assertTrue(header["header_crc32_ok"])
        self.assertTrue(header["flash_cfg_magic_ok"])
        self.assertTrue(header["clk_cfg_magic_ok"])
        self.assertTrue(header["hash_ignore"])
        self.assertEqual(header["known_build"], "1.0.2_0031")
        self.assertEqual(header["build_tag"], "0031")
        self.assertEqual(header["image_start"], 0x1000)

    def test_bootheader_rejects_non_header(self) -> None:
        header = analyzer.parse_bootheader(b"\x00" * 0x200, 0)
        self.assertFalse(header["ok"])
        self.assertIn("no BFNP/BFAP magic", header["error"])

    def test_dump_selects_newest_valid_table_and_both_slots(self) -> None:
        result = analyzer.analyze(self.dump_path)
        self.assertEqual(result["size_looks_like_flash"], "16 MiB")
        self.assertEqual(result["active_table_base"], 0xE000)
        self.assertEqual(result["active_fw"]["slot"], 0)
        self.assertEqual(result["active_fw"]["address"], FW_A)

        by_address = {h["address"]: h for h in result["firmware"] if h.get("ok")}
        self.assertEqual(by_address[FW_A]["known_build"], "1.0.2_0031")
        self.assertEqual(by_address[FW_B]["known_build"], "1.0.2_0041")
        self.assertTrue(all(h["header_crc32_ok"] for h in by_address.values()))

    def test_stale_table_is_ignored_even_when_it_points_elsewhere(self) -> None:
        table1 = analyzer.parse_bfpt(synthetic_dump(age0=3, age1=1, active1=1), 0xF000)
        self.assertEqual(table1["entries"][1]["active_index"], 1)
        result = analyzer.analyze(self.dump_path)
        self.assertEqual(result["active_fw"]["slot"], 0)

    def test_equal_age_disagreement_is_warned(self) -> None:
        path = Path(self.tmp.name) / "ambiguous.bin"
        path.write_bytes(synthetic_dump(age0=5, age1=5, active0=0, active1=1))
        result = analyzer.analyze(path)
        self.assertTrue(
            any("disagree at the same age" in w for w in result["warnings"])
        )

    def test_corrupt_entries_crc_marks_dump_unverified(self) -> None:
        data = bytearray(synthetic_dump())
        for base in analyzer.BFPT_BASES:
            data[base + analyzer.BFPT_HEADER_SIZE] ^= 0xFF
        path = Path(self.tmp.name) / "bad-entries.bin"
        path.write_bytes(bytes(data))
        result = analyzer.analyze(path)
        self.assertTrue(result["active_table_base"] is not None)
        self.assertTrue(
            any("treat this dump as unverified" in w for w in result["warnings"])
        )

    def test_json_output_is_serializable(self) -> None:
        result = analyzer.analyze(self.dump_path)
        payload = json.dumps(result)
        self.assertIn("1.0.2_0031", payload)

    def test_expect_active_passes_for_booting_slot(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            code = analyzer.main(
                [str(self.dump_path), "--expect-active", "0031", "--json"]
            )
        self.assertEqual(code, 0)

    def test_expect_active_fails_for_wrong_build(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            code = analyzer.main([str(self.dump_path), "--expect-active", "0041"])
        self.assertEqual(code, 1)

    def test_truncated_dump_has_no_usable_table(self) -> None:
        path = Path(self.tmp.name) / "truncated.bin"
        path.write_bytes(b"\x00" * 0x2000)
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            code = analyzer.main([str(path)])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
