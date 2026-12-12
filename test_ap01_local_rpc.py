import unittest

from miio.protocol import Message

from ap01_local_rpc import LocalIdentity, build_request, default_broadcast, redact


class LocalRpcTests(unittest.TestCase):
    def test_broadcast_from_last_ip(self) -> None:
        self.assertEqual(default_broadcast("192.168.31.129"), "192.168.31.255")

    def test_request_round_trip(self) -> None:
        identity = LocalIdentity(0x01020304, bytes(range(16)), "192.168.1.2")
        packet = build_request(
            identity,
            b"\x01\x02\x03\x04",
            1_700_000_000,
            "miIO.info",
            [],
            123,
        )
        decoded = Message.parse(packet, token=identity.token)
        self.assertEqual(decoded.data.value["id"], 123)
        self.assertEqual(decoded.data.value["method"], "miIO.info")

    def test_secret_fields_are_redacted(self) -> None:
        value = {"token": "secret", "nested": {"passToken": "secret", "ok": 1}}
        self.assertEqual(
            redact(value),
            {"token": "<redacted>", "nested": {"passToken": "<redacted>", "ok": 1}},
        )


if __name__ == "__main__":
    unittest.main()
