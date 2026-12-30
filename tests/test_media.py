"""Synthetic datagrams only. Exercise the shared per-direction evidence cache."""

import struct
import unittest

from libertybridge import media
from libertybridge.datagram_evidence import Evidence


def rtp(sequence, source=91, flags=0x80, kind=111, data=bytes(24)):
    return struct.pack("!BBHII", flags, kind, sequence, 0, source) + data


def turn(packet, channel=0x4001):
    return struct.pack("!HH", channel, len(packet)) + packet


def dtls(kind, epoch, size):
    return struct.pack("!BHH6xH", kind, 0xFEFD, epoch, size) + bytes(size)


class MediaTests(unittest.TestCase):
    def setUp(self):
        self.flow = Evidence()

    def detect(self, data, down=True):
        self.flow.down = down
        # Never read into bytes before or beyond the UDP payload.
        frame = bytes(42) + data + bytes(20)
        return media.detect(self.flow, frame, 42, 42 + len(data), 49347, down, 1.0)

    def test_sequence_wrap_reordering_and_direction(self):
        for sequence in (65534, 65534, 65533, 65535):
            self.assertIsNone(self.detect(rtp(sequence)))
        self.assertIsNone(self.detect(rtp(0), down=False))
        self.assertIsNone(self.detect(rtp(0, source=92)))
        self.assertEqual(self.detect(rtp(0, kind=239)), "proto_rtp")
        self.assertIsNone(self.detect(rtp(5000)))

    def test_csrc_extension_and_padding(self):
        data = bytes(4) + b"\xbe\xde\x00\x01" + bytes(4) + b"data" + b"\x00\x02"
        labels = [self.detect(rtp(i, flags=0xB1, data=data)) for i in range(3)]
        self.assertEqual(labels, [None, None, "proto_rtp"])

    def test_invalid_headers_never_establish_a_stream(self):
        for i in range(8):
            for packet in (
                rtp(i, flags=0x40),
                rtp(i, flags=0x8F),
                rtp(i, flags=0x90, data=bytes(3)),
                rtp(i, flags=0x90, data=b"\xbe\xde\xff\xff" + bytes(16)),
                rtp(i, flags=0xA0, data=b"data\x00"),
                rtp(i, flags=0xA0, data=b"data\xff"),
                rtp(i, kind=72),
                rtp(i, kind=200),
                rtp(i, data=b""),
            ):
                self.assertIsNone(self.detect(packet))
        self.assertIsNone(self.detect(rtp(8)))

    def test_turn_scopes_sources_and_allows_optional_alignment_only(self):
        for i in (10, 11):
            self.assertIsNone(self.detect(turn(rtp(i))))
        packet = rtp(12, data=b"media")
        for invalid in (turn(packet)[:-1], turn(packet) + bytes(1), turn(packet, 0x5000)):
            self.assertIsNone(self.detect(invalid))
        self.assertIsNone(self.detect(packet))
        self.assertIsNone(self.detect(turn(packet, 0x4002)))
        self.assertEqual(self.detect(turn(packet) + bytes(3)), "proto_rtp")

    def test_report_control_framing(self):
        receiver = b"\x81\xc9\x00\x07" + bytes(28)
        sender = b"\x80\xc8\x00\x06" + bytes(24)
        description = b"\x81\xca\x00\x02" + bytes(4) + b"\x01\x01x\x00"
        feedback = b"\x81\xce\x00\x02" + bytes(8)
        padded = b"\xa0\xc9\x00\x02" + bytes(7) + b"\x04"
        for report in (receiver, sender + description, turn(receiver + padded), feedback):
            self.assertEqual(self.detect(report), "proto_rtcp")
        for invalid in (
            padded + receiver,
            b"\x81\xc9\x00\x01" + bytes(4),
            receiver + description[:-1],
            feedback + b"\0",
            padded[:-1] + b"\0",
            sender * 17,
        ):
            self.assertIsNone(self.detect(invalid))

    def test_secure_control_requires_advancing_indices_and_valid_report_bounds(self):
        report = struct.pack("!BBHI", 0x8F, 205, 3, 197) + bytes(8)
        for n in (50, 51, 51, 52):
            index = struct.pack("!I", 0x80000000 | n)
            for invalid in (
                report + bytes(12) + index,
                report + bytes(16) + struct.pack("!I", n),
                b"\x80\xc9" + report[2:] + bytes(16) + index,
            ):
                self.assertIsNone(self.detect(invalid))
            for body in (
                report + bytes(16) + index,
                report + index + bytes(10),
                turn(report + bytes(28) + index),
                turn(b"\xaf" + report[1:] + bytes(16) + index, 0x4002),
            ):
                self.assertEqual(self.detect(body), "proto_srtcp" if n == 52 else None)
                if n == 52:
                    self.assertIsNone(self.detect(body, down=False))

    def test_dtls_record_boundaries_and_lookalikes(self):
        hello = dtls(22, 0, 50)
        protected = dtls(23, 1, 180)
        self.assertEqual(self.detect(turn(hello)), "proto_dtls")
        self.assertEqual(self.detect(protected + protected), "proto_dtls")
        for invalid in (
            b"\x16\x03\x03" + hello[3:],
            dtls(22, 0, 1),
            dtls(23, 0, 128),
            dtls(23, 1, 18433),
            protected[:-1],
            protected + bytes(1),
            protected * 17,
        ):
            self.assertIsNone(self.detect(invalid))
