"""Synthetic public UDP headers with opaque zero-filled bodies."""

import struct
import unittest

from libertybridge import tunnels
from libertybridge.datagram_evidence import Evidence


def wireguard(sequence, index=23, size=96):
    return struct.pack("<IIQ", 4, index, sequence) + bytes(size - 16)


def ike(
    *, initiator=19, responder=0, payload=33, version=0x20, exchange=34, flags=8, mid=0, length=80
):
    return struct.pack(
        "!QQBBBBII", initiator, responder, payload, version, exchange, flags, mid, length
    ) + bytes(52)


def esp(sequence, spi=512):
    return struct.pack("!II", spi, sequence) + bytes(64)


def openvpn(sequence, peer=37, slot=0):
    return struct.pack("!II", ((9 << 3 | slot) << 24) | peer, sequence) + bytes(56)


class TunnelTests(unittest.TestCase):
    def setUp(self):
        self.flow = Evidence()

    def send(self, data, server=54001, down=False, now=1):
        self.flow.down = down
        frame = bytes(13) + data + bytes(8)
        return tunnels.detect(self.flow, frame, 13, 13 + len(data), server, down, now)

    def test_wireguard_control_requires_a_matching_opposite_direction_reply(self):
        request = struct.pack("<II", 1, 13) + bytes(140)
        response = struct.pack("<III", 2, 15, 13) + bytes(80)
        self.assertIsNone(self.send(response, down=True))
        self.assertIsNone(self.send(request))
        self.assertIsNone(self.send(response))
        self.assertIsNone(self.send(response[:-1], down=True))
        self.assertIsNone(self.send(struct.pack("<II", 3, 42) + bytes(56), down=True))
        self.assertEqual(self.send(response, down=True), "proto_wireguard")
        self.assertIsNone(self.send(response, down=True))
        self.assertIsNone(self.send(request))
        self.assertIsNone(self.send(response, down=True, now=12))

    def test_midstream_wireguard_uses_full_counter_and_allows_mtu_capped_frames(self):
        for sequence in (1, 2**32 + 2, 2**32 + 3):
            self.assertIsNone(self.send(wireguard(sequence, size=1452)))
        self.assertEqual(self.send(wireguard(2**32 + 4, size=1452)), "proto_wireguard")
        self.assertEqual(self.send(wireguard(2**32 + 5, size=32)), "proto_wireguard")

    def test_data_requires_three_advancing_numbers_per_direction_and_stream(self):
        for packet, server, expected in (
            (wireguard, 443, "proto_wireguard"),
            (esp, 4500, "proto_ipsec"),
            (openvpn, 54321, "proto_openvpn"),
        ):
            with self.subTest(protocol=expected):
                self.flow = Evidence()
                self.assertIsNone(self.send(packet(700), server))
                self.assertIsNone(self.send(packet(701), server))
                self.assertIsNone(self.send(packet(701), server))
                self.assertIsNone(self.send(packet(702), server, down=True))
                self.assertIsNone(self.send(packet(702, 909), server))
                self.assertEqual(self.send(packet(703), server), expected)
                self.assertIsNone(self.send(packet(2000), server))

    def test_one_byte_keepalives_need_recent_confirmed_nat_traversal(self):
        self.assertIsNone(self.send(b"\xff", 4500))
        for n in (11, 12, 13):
            self.send(esp(n), 4500)
        self.assertIsNone(self.send(b"\xff", 4501))
        self.assertIsNone(self.send(b"\0", 4500))
        self.assertEqual(self.send(b"\xff", 4500, down=True, now=40), "proto_ipsec")
        self.assertIsNone(self.send(b"\xff", 4500, down=True, now=62))

    def test_invalid_framing_never_builds_evidence(self):
        for n in range(1, 7):
            for data, server in (
                (b"", 1194),
                (b"\xff", 4500),
                (bytes(64), 51820),
                (wireguard(n, index=0), 51820),
                (wireguard(n, size=48), 51820),
                (b"\x04\x01" + wireguard(n)[2:], 51820),
                (esp(n), 4501),
                (esp(n, spi=255), 4500),
                (esp(n)[:-1], 4500),
                (esp(n)[:16], 4500),
                (openvpn(n, peer=0xFFFFFF), 1194),
                (openvpn(n)[:24], 1194),
                (b"\x50" + openvpn(n)[1:], 1194),
            ):
                self.assertIsNone(self.send(data, server))

    def test_ike_header_requires_the_right_marker_version_flags_and_length(self):
        marker = bytes(4)
        for msg in (
            ike(),
            ike(responder=17, flags=0x20),
            ike(responder=17, payload=46, exchange=35, mid=1),
            ike(payload=1, version=0x10, exchange=2, flags=0),
        ):
            self.assertEqual(self.send(msg, 500), "proto_ipsec")
            self.assertEqual(self.send(marker + msg, 4500), "proto_ipsec")
            self.assertIsNone(self.send(marker + msg, 500))
            self.assertIsNone(self.send(msg, 4500))
        for msg in (
            ike(length=79),
            ike(version=0x30),
            ike(flags=1),
            ike(exchange=99),
            ike(initiator=0),
            ike(responder=1),
            ike(payload=0),
            ike(mid=1),
            ike()[:24],
        ):
            self.assertIsNone(self.send(msg, 500))
            self.assertIsNone(self.send(marker + msg, 4500))
