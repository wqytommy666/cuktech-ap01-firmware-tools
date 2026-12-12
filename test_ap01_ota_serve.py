#!/usr/bin/env python3
"""Offline tests for the HTTPS OTA transport (handler + wire validation)."""

from __future__ import annotations

import http.client
import struct
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from ap01_custom_ota import RECOVERY_TAG, recovery_crc
from ap01_ota_serve import make_handler, validate_wire


def build_wire(total: int = 4096) -> bytes:
    """A minimal BFNP image with a valid 40-byte RECOVERYTAG trailer."""

    body = bytearray(b"BFNP" + b"\x00" * (total - 4 - 40))
    trailer = bytearray(40)
    trailer[0:len(RECOVERY_TAG)] = RECOVERY_TAG
    trailer[len(RECOVERY_TAG):len(RECOVERY_TAG) + 4] = b"\x01\x00\x04\x00"
    image = body + trailer
    struct.pack_into(">I", image, len(image) - 8, len(image))
    struct.pack_into("<I", image, len(image) - 4, recovery_crc(bytes(image[:-4])))
    return bytes(image)


class _Server:
    def __init__(self, body: bytes, path: str = "/ap01.bin"):
        self.handler = make_handler(body, path, verbose=False)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def request(port: int, method: str, path: str, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers=headers or {})
    response = conn.getresponse()
    body = response.read()
    conn.close()
    return response, body


class ValidateTests(unittest.TestCase):
    def test_valid_wire_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wire.bin"
            path.write_bytes(build_wire())
            info = validate_wire(path)
        self.assertTrue(info["trailer_ok"])
        self.assertTrue(info["crc_ok"])
        self.assertTrue(info["magic_ok"])

    def test_bad_crc_is_rejected(self) -> None:
        data = bytearray(build_wire())
        data[-1] ^= 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wire.bin"
            path.write_bytes(data)
            with self.assertRaises(RuntimeError):
                validate_wire(path)


class HandlerTests(unittest.TestCase):
    def test_get_full_body(self) -> None:
        body = build_wire()
        with _Server(body) as server:
            response, got = request(server.port, "GET", "/ap01.bin")
        self.assertEqual(response.status, 200)
        self.assertEqual(int(response.getheader("Content-Length")), len(body))
        self.assertEqual(got, body)

    def test_range_request(self) -> None:
        body = build_wire()
        with _Server(body) as server:
            response, got = request(server.port, "GET", "/ap01.bin", {"Range": "bytes=10-19"})
        self.assertEqual(response.status, 206)
        self.assertEqual(got, body[10:20])
        self.assertEqual(
            response.getheader("Content-Range"), f"bytes 10-19/{len(body)}"
        )

    def test_head_has_length_but_no_body(self) -> None:
        body = build_wire()
        with _Server(body) as server:
            response, got = request(server.port, "HEAD", "/ap01.bin")
        self.assertEqual(response.status, 200)
        self.assertEqual(int(response.getheader("Content-Length")), len(body))
        self.assertEqual(got, b"")

    def test_wrong_path_is_404(self) -> None:
        with _Server(build_wire()) as server:
            response, _ = request(server.port, "GET", "/nope.bin")
        self.assertEqual(response.status, 404)


if __name__ == "__main__":
    unittest.main()
