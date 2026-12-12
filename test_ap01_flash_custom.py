#!/usr/bin/env python3
"""Offline tests for the custom-image wire preparation."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from ap01_custom_ota import recovery_crc
from ap01_flash_custom import inspect_image, prepare_wire


HERE = Path(__file__).resolve().parent
STOCK_0031 = HERE / "artifacts" / "ap01-1.0.2_0031.bin"
STOCK_0041 = HERE.parent / "cuktech-ap01-screen-kit" / "artifacts" / "ap01-1.0.2_0041.bin"

# The third-party workbench publishes this exact transport identity for the
# stock 0031 image with only its first byte inverted.
WORKBENCH_0031_WIRE_SHA256 = (
    "828adbb3ba6087765e9888f40c42177104b4a327088d8e9a2847a35ee61b48de"
)
WORKBENCH_0031_WIRE_MD5 = "5b6e53f94fd19b4d458785885620e412"


class InspectTests(unittest.TestCase):
    @unittest.skipUnless(STOCK_0041.exists(), "stock 0041 artifact missing")
    def test_stock_0041_trailer_is_valid(self) -> None:
        info = inspect_image(STOCK_0041)
        self.assertTrue(info["magic_ok"])
        self.assertTrue(info["trailer_ok"])
        self.assertTrue(info["length_ok"])
        self.assertTrue(info["crc_ok"])
        self.assertEqual(info["stored_crc"], "0x47FB9315")

    @unittest.skipUnless(STOCK_0031.exists(), "stock 0031 artifact missing")
    def test_stock_0031_trailer_is_valid(self) -> None:
        info = inspect_image(STOCK_0031)
        self.assertTrue(info["trailer_ok"])
        self.assertTrue(info["crc_ok"])


class PrepareTests(unittest.TestCase):
    @unittest.skipUnless(STOCK_0031.exists(), "stock 0031 artifact missing")
    def test_0031_wire_matches_workbench(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "wire.bin"
            prepare_wire(STOCK_0031, out)
            data = out.read_bytes()
        self.assertEqual(len(data), 6_804_520)
        self.assertEqual(data[0], 0xBD)
        self.assertEqual(hashlib.sha256(data).hexdigest(), WORKBENCH_0031_WIRE_SHA256)
        self.assertEqual(hashlib.md5(data).hexdigest(), WORKBENCH_0031_WIRE_MD5)

    @unittest.skipUnless(STOCK_0041.exists(), "stock 0041 artifact missing")
    def test_prepare_flips_only_the_first_byte(self) -> None:
        original = STOCK_0041.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "wire.bin"
            prepare_wire(STOCK_0041, out)
            wire = out.read_bytes()
        self.assertEqual(wire[0], original[0] ^ 0xFF)
        self.assertEqual(wire[1:], original[1:])
        # Trailer is computed over the un-inverted image and copied verbatim.
        self.assertEqual(wire[-40:], original[-40:])


class RefreshTests(unittest.TestCase):
    @unittest.skipUnless(STOCK_0041.exists(), "stock 0041 artifact missing")
    def test_refresh_after_mutation(self) -> None:
        data = bytearray(STOCK_0041.read_bytes())
        data[0x2000] ^= 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "mutated.bin"
            src.write_bytes(data)
            out = Path(tmp) / "wire.bin"
            prepare_wire(src, out, preinvert_first_byte=False)
            info = inspect_image(out)
            refreshed = out.read_bytes()
        self.assertTrue(info["crc_ok"], info)
        self.assertEqual(info["stored_length"], len(refreshed))
        self.assertEqual(
            int(info["stored_crc"], 16), recovery_crc(refreshed[:-4]) & 0xFFFFFFFF
        )


if __name__ == "__main__":
    unittest.main()
