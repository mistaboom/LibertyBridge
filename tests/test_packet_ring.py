"""Synthetic retired blocks and network headers. No packet sockets."""

import socket
import struct
import unittest

from test_billing_capture import block
from test_observe import packet

from libertybridge import packet_decode, packet_ring


class RingTests(unittest.TestCase):
    def test_dual_ring_ties_keep_input_order_and_outlive_released_blocks(self):
        lan = block("lan", [(10, 1, b"z"), (10, 1, b"y"), (9, 99, b"b")])
        router = block("router", [(9, 98, b"a"), (10, 1, b"x")])
        # VLAN TCI includes priority bits. Retain only the ID.
        struct.pack_into("=I", router.queue, 64 + 20, 1 << 4)
        struct.pack_into("=I", router.queue, 64 + 32, 0xB123)
        records = []

        def visit(*row):
            if not records:
                for ring in (lan, router):
                    self.assertEqual(ring.index, 1)
                    self.assertEqual(struct.unpack_from("=I", ring.queue, 8), (0,))
                    ring.queue[:] = bytes(len(ring.queue))
            records.append(row)

        self.assertEqual(packet_ring.drain_ready([lan, router], visit), 0)
        self.assertEqual(records[0], ("router", socket.PACKET_OUTGOING, b"a", 0x123, 9, 98))
        self.assertEqual([r[2] for r in records], [b"a", b"b", b"z", b"y", b"x"])

    def test_filter_and_invalid_record_counts_match_on_both_paths(self):
        for merged in (True, False):
            with self.subTest(merged=merged):
                ring = block("router", [(1, i, b"test") for i in range(7)])
                step = struct.unpack_from("=I", ring.queue, 64)[0]
                ring.queue[64 + 58] = socket.PACKET_OTHERHOST
                struct.pack_into("=I", ring.queue, 64 + step + 8, 1_000_000_000)
                struct.pack_into("=I", ring.queue, 64 + step * 2 + 12, 3)
                struct.pack_into("=H", ring.queue, 64 + step * 3 + 24, 67)
                # A short step invalidates the remaining two records.
                struct.pack_into("=I", ring.queue, 64 + step * 4, 0)
                rings = [ring, block("lan", [])] if merged else [ring]
                seen = []
                lost = packet_ring.drain_ready(rings, lambda *row: seen.append(row[-1]))
                self.assertEqual((seen, lost), ([4], 5))
                self.assertEqual(ring.index, 1)

    def test_single_ring_releases_block_even_on_classifier_failure(self):
        ring = block("lan", [(1, 5, b"test")])

        def failed(*_):
            raise RuntimeError

        with self.assertRaises(RuntimeError):
            ring.drain(failed)
        self.assertEqual(ring.index, 1)
        self.assertEqual(struct.unpack_from("=I", ring.queue, 8), (0,))


class EnvelopeTests(unittest.TestCase):
    def test_all_ipv4_version_and_header_size_combinations(self):
        frame = bytearray(packet(data=bytes(40))[0])
        for value in range(256):
            frame[14] = value
            with self.subTest(value=value):
                if 0x45 <= value <= 0x4F:
                    result = packet_decode.decode(frame, None, False, lambda *_: True)
                    self.assertEqual(result[3:], (14 + (value & 15) * 4, 94))
                else:
                    with self.assertRaisesRegex(packet_decode.FrameError, "invalid_ipv4_header"):
                        packet_decode.decode(frame, None, False, lambda *_: True)

    def test_ipv6_options_remain_bounded_and_keep_the_client_direction(self):
        # Four complete extension headers followed by a fifth that stays opaque.
        frame = bytearray(
            packet(
                client="2001:db8::1", remote="2001:db8::2", reply=True, proto=60, data=bytes(20)
            )[0]
        )
        frame[54:94] = bytes([60]) + bytes(39)
        result = packet_decode.decode(memoryview(frame), 9, True, lambda *key: key)
        self.assertEqual(result[0][2][-1], 1)
        self.assertEqual(result[1:], (80, 0, 86, 94))
        frame[78] = 17
        result = packet_decode.decode(frame, None, True, lambda *_: True)
        self.assertEqual(result[1:], (80, 17, 86, 94))
