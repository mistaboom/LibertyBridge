"""Synthetic midstream TCP segments and visible record framing only."""

import unittest
from unittest.mock import patch

from libertybridge import tls_records

KEY = ("device", "peer", 50000, 443)
OTHER = ("device", "peer", 50001, 443)


def record(size=48):
    return b"\x17\x03\x03" + size.to_bytes(2, "big") + bytes(size)


class RecordTrackerTests(unittest.TestCase):
    def setUp(self):
        self.tracker = tls_records.RecordTracker()

    def send(self, data, seq=0, *, key=KEY, down=True, now=1):
        frame = bytes(32) + data + record()
        return self.tracker.observe(key, frame, 32, 32 + len(data), seq & 0xFFFFFFFF, down, now)

    def test_two_distinct_headers_on_one_side_required(self):
        first = record()
        self.assertFalse(self.send(first))
        self.assertFalse(self.send(first))
        self.assertFalse(self.send(first, len(first), down=False))
        self.assertFalse(self.send(first, len(first), key=OTHER))
        self.assertTrue(self.send(record(200)[:5], len(first)))
        self.assertTrue(self.send(b"", down=False))
        self.assertTrue(self.send(bytes(16), len(first) + 5))
        self.assertFalse(self.send(b"", key=OTHER))

    def test_header_and_body_splits_across_tcp_wrap(self):
        data = record(64) + record(16) + record(128)
        base = 0xFFFFFFFE
        for offset, value in enumerate(data):
            match = self.send(bytes([value]), base + offset)
            self.assertEqual(match, offset >= len(record(64)) + 4)

    def test_no_match_on_embedded_short_records_or_predicted_bodies(self):
        self.assertFalse(self.send(b"prefix" + record() * 3))
        self.assertFalse(self.send(record(500)[:5]))
        self.assertFalse(self.send(record() * 3, 5))
        self.assertFalse(self.send(record(), 506))  # Missed a header byte.
        self.assertFalse(self.send(b""))

    def test_unaligned_long_record_requires_three_consistent_headers(self):
        encrypted = bytes(371) + record(2048) + record(1200) + record()
        base = 0xFFFFFF00
        self.assertFalse(self.send(encrypted[:1400], base))
        self.assertFalse(self.send(encrypted[1400:2800], base + 1400))
        self.assertFalse(self.send(b"", down=False))
        self.assertTrue(self.send(encrypted[2800:], base + 2800))
        self.assertTrue(self.send(b"", down=False))

    def test_resync_ignores_nonspanning_records_over_budget_and_wrong_boundaries(self):
        for data in (
            bytes(12) + record(1100) + record() * 2,
            bytes(2048) + record(1024)[:5],
            bytes(1300) + record()[:5],
            bytes(1300) + record(18433)[:5],
            bytes(1300) + record()[:4],
        ):
            self.assertFalse(self.send(data))
            self.assertFalse(self.tracker._streams)
        self.assertFalse(self.send(bytes(100) + record(1500)[:1200]))
        self.assertFalse(self.send(bytes(306) + record() * 2, 1300))
        self.assertFalse(self.send(b""))

    def test_overlapping_retransmission_must_agree(self):
        first = record()
        self.assertFalse(self.send(first[:4]))
        self.assertFalse(self.send(first[2:], 2))
        self.assertTrue(self.send(first[-3:] + record(), len(first) - 3))
        self.assertFalse(self.send(record(64), len(first)))
        self.assertFalse(self.send(b""))

    def test_contradictions_and_incomplete_headers(self):
        for invalid in (
            b"\x16\x03\x03\x00\x40",
            b"\x17\x03\x01\x00\x40",
            record(0),
            record(15),
            record(18433),
            b"ordinary bytes",
        ):
            self.assertFalse(self.send(record() * 2 + invalid))
            self.assertFalse(self.send(b""))
        self.assertFalse(self.send(record() + record()[:2]))
        self.assertFalse(self.send(record()[3:], len(record()) + 3))
        self.assertFalse(self.send(record(), 2 * len(record())))

    def test_reuse_expiry_and_clear(self):
        both = record() * 2
        self.assertTrue(self.send(both))
        self.assertTrue(self.send(both, down=False))
        self.tracker.forget(KEY)
        self.assertFalse(self.send(b""))
        self.assertTrue(self.send(both))
        self.assertFalse(self.send(b"", now=62))
        self.assertTrue(self.send(both, now=63))
        self.tracker.expire(124)
        self.assertFalse(self.tracker._streams)
        self.assertTrue(self.send(both, now=125))
        self.tracker.clear()
        self.assertFalse(self.send(b"", now=126))

    def test_bounded_streams_and_record_work(self):
        with patch.object(tls_records, "_MAX_STREAMS", 1):
            self.assertTrue(self.send(record() * 2))
            self.assertFalse(self.send(record(), key=OTHER))
            self.assertFalse(self.send(b""))
        self.assertFalse(self.send(record() * 65))
