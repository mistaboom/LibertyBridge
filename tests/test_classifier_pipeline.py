"""Simulated worker timing and packet capture paths. No sockets or service changes."""

import socket
import struct
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch

from libertybridge import packet_ring, traffic_runtime


class CaptureTimingTests(unittest.TestCase):
    def test_batches_end_before_next_checkpoint_without_waiting_for_controller(self):
        start = datetime(2026, 1, 1, tzinfo=UTC)
        end = start + timedelta(days=1)
        for age in (None, -30, 30):
            checkpoint = None if age is None else start - timedelta(seconds=age)
            self.assertEqual(traffic_runtime._poll_delay(start, end, checkpoint), 1.5)
        now = start + timedelta(seconds=1.6)
        self.assertAlmostEqual(traffic_runtime._poll_delay(now, end, start), 1.25)
        at_reset = now + timedelta(milliseconds=41)
        self.assertAlmostEqual(traffic_runtime._poll_delay(now, at_reset, start), 0.041)
        self.assertEqual(traffic_runtime._poll_delay(now, start, start), 0.01)

    def test_steady_transfer_supplies_labels_at_each_poll_despite_commit_time(self):
        start = datetime(2026, 1, 1, tzinfo=UTC)
        end = start + timedelta(days=1)
        now = start
        covered = 0
        observed = 0
        staged = 0
        # At 1,000 bytes per second, a delayed observation can label at
        # most the bytes from its own controller interval.
        for index in range(20):
            checkpoint = start + timedelta(milliseconds=index * 3040)
            for _ in range(2):
                delay = traffic_runtime._poll_delay(now, end, checkpoint)
                now += timedelta(seconds=delay)
                seen = round((now - start).total_seconds() * 1000)
                staged += seen - observed
                observed = seen
                now += timedelta(milliseconds=25)
            self.assertLess(now, checkpoint + timedelta(seconds=3))
            covered += min(staged, 3040)
            staged = 0
        self.assertGreater(covered / (20 * 3040), 0.99)

    def test_receive_blocks_and_mapped_capacity_agree(self):
        sock = Mock()
        with patch.object(packet_ring.mmap, "mmap") as mapping:
            ring = packet_ring.PacketRing(sock, "lan", False)
            block, count, frame, frames, timeout, _, _ = struct.unpack(
                "=7I", sock.setsockopt.call_args.args[2]
            )
            self.assertEqual(mapping.call_args.args[1], block * count)
            self.assertEqual(frame * frames, block * count)
            self.assertEqual(block * count, 16 * 1024 * 1024)
            self.assertEqual(timeout, 24)
            ring.close()
            mapping.return_value.close.assert_called_once()

    def test_ring_budget_is_bounded_and_wraps_at_the_configured_size(self):
        sock = Mock()
        for size in (1, 33, 3.5, True):
            with self.assertRaises(ValueError):
                packet_ring.PacketRing(sock, "lan", False, ring_mib=size)
        sock.setsockopt.assert_not_called()
        with patch.object(packet_ring.mmap, "mmap", return_value=bytearray(2 * 1024**2)):
            ring = packet_ring.PacketRing(sock, "lan", False, ring_mib=2)
            self.assertEqual(ring.blocks, 16)
            ring.index = ring.blocks - 1
            offset = ring.index * packet_ring._BLOCK
            struct.pack_into("=4I", ring.queue, offset + 8, 1, 0, 64, 64)
            with ring.borrow_block() as (_, _, view):
                self.assertTrue(view.readonly)
            self.assertEqual(ring.index, 0)
            self.assertEqual(struct.unpack_from("=I", ring.queue, offset + 8), (0,))

    def test_router_filter_is_optional_and_never_applied_on_lan(self):
        lan, router = Mock(), Mock()
        router.setsockopt.side_effect = [OSError(), None, None]
        with patch.object(packet_ring.mmap, "mmap"):
            packet_ring.PacketRing(lan, "lan", False).close()
            with self.assertLogs(packet_ring.__name__, "WARNING"):
                ring = packet_ring.PacketRing(router, "router", True)
                self.assertTrue(ring.egress_only)
                ring.close()
        self.assertEqual(
            router.setsockopt.call_args_list[0].args[:2],
            (socket.SOL_SOCKET, packet_ring._ATTACH_FILTER),
        )
        self.assertTrue(
            all(call.args[0] == packet_ring._SOL_PACKET for call in lan.setsockopt.call_args_list)
        )
