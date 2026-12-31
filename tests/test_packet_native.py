"""Differential checks against the portable packet reader. No network use."""

import importlib.util
import mmap
import random
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_billing_capture import block
from test_observe import CLIENT, MAC, PORTAL, hello, packet, udp

from libertybridge import observe, packet_ring
from tools import build_packet_reader as builder


def _compiled_scan():
    if packet_ring._scan is not None:
        return packet_ring._scan
    # Exercise a fresh build even on read-only CI checkouts. Retain the
    # portable implementation when the optional toolchain is absent.
    data = builder.compile_reader((builder.ROOT / builder.SOURCE).read_bytes(), required=False)
    if data is None:
        raise unittest.SkipTest("Packet reader build dependencies unavailable")
    with tempfile.TemporaryDirectory() as root:
        binary = Path(root) / Path(builder.EXTENSION).name
        binary.write_bytes(data)
        spec = importlib.util.spec_from_file_location("_packet_reader", binary)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.scan_views


def records(name, items):
    """Store kind and optional NIC-stripped VLAN metadata for each packet."""
    source = block(name, [(s, n, f) for s, n, f, _, _ in items])
    offset = 64
    for _, _, _, kind, tag in items:
        source.queue[offset + 58] = kind
        if tag is not None:
            struct.pack_into("=I", source.queue, offset + 20, 1 << 4)
            struct.pack_into("=I", source.queue, offset + 32, tag)
        offset += struct.unpack_from("=I", source.queue, offset)[0]
    return source


def observe_blocks(reader, lan, router):
    with patch.object(observe.socket, "socket"):
        source = observe.Observer("lan", PORTAL, "router")
    source.watch_macs = {MAC}
    totals = {}
    resolve = observe._resolver((), source.portal, source.local_macs)

    def visit(side, kind, frame, vlan, seconds, nanos, prior=None):
        return source._frame(totals, resolve, side, kind, frame, vlan, seconds + nanos / 1e9, prior)

    with patch.object(packet_ring, "_scan", reader):
        lost = packet_ring.process_ready([records("lan", lan), records("router", router)], visit)
    return (
        totals,
        source.packets,
        source.drops,
        source.unsupported_reasons,
        source.attachments,
        source._peers,
        lost,
    )


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reader = staticmethod(_compiled_scan())

    def test_direct_views_expire_before_either_block_is_reused(self):
        held = []
        rings = [block("lan", [(1, 0, b"left")]), block("router", [(2, 0, b"right")])]
        for ring in rings:
            mapping = mmap.mmap(-1, len(ring.queue))
            mapping[:] = ring.queue
            ring.queue = mapping
            self.addCleanup(mapping.close)

        def inspect(side, kind, frame, *rest):
            self.assertTrue(frame.readonly)
            self.assertIs(frame.obj, rings[len(held)].queue)
            self.assertEqual([r.index for r in rings], [0, 0])
            self.assertEqual(frame, b"left" if side == "lan" else b"right")
            held.append(frame)

        with patch.object(packet_ring, "_scan", self.reader):
            self.assertEqual(packet_ring.process_ready(rings, inspect), 0)
        self.assertEqual([r.index for r in rings], [1, 1])
        self.assertEqual(len(held), 2)
        for frame in held:
            with self.assertRaises(ValueError):
                bytes(frame)

    def test_handshake_evidence_survives_borrowed_frames(self):
        for port, prefix in (
            (443, hello("youtube.com")),
            (80, b"GET / HTTP/1.1\r\nHost: youtube.com\r\n\r\n"),
        ):
            with self.subTest(port=port):
                parts = [prefix[:3], prefix[3:]] if port == 443 else [prefix]
                packets = [packet(port=port, seq=0, flags=2)]
                seq = 1
                for chunk in parts:
                    packets.append(packet(port=port, seq=seq, data=chunk))
                    seq += len(chunk)
                items = [
                    (1, i, row[0], socket.PACKET_OUTGOING, None) for i, row in enumerate(packets)
                ]
                seen = observe_blocks(self.reader, [], items)
                self.assertEqual(seen, observe_blocks(None, [], items))
                self.assertEqual(seen[1], len(items))
                self.assertTrue(any("youtube" in key[-1] for key in seen[0]))

    def test_invalid_views_release_prior_exporters(self):
        for bad in (
            memoryview(bytearray(64)),
            memoryview(bytes(64))[::2],
            memoryview(bytes(64)).cast("H"),
        ):
            with mmap.mmap(-1, 64) as region, memoryview(region).toreadonly() as first:
                with self.assertRaises((ValueError, BufferError)):
                    self.reader((("lan", False, first), ("router", True, bad)), print)

    def test_every_transport_header_and_portal_request_survives_repeated_envelopes(self):
        lan, router = [], []
        for i in range(120):
            body = struct.pack("!BBHII", 128, 96, i // 2, i * 320, 1) if i % 2 else bytes(12)
            frame = bytearray(udp(False, 18000, "198.51.100.1", body + bytes(32))[0])
            # The transport payload changes even when only the IP ID differs.
            struct.pack_into("!H", frame, 22, i)
            tag = 0 if i % 20 == 0 else None
            data = bytes(frame)
            lan.append((50, 3 * i, data, socket.PACKET_OTHERHOST, tag))
            router.append((50, 3 * i + 1, data, socket.PACKET_OUTGOING, tag))
            if i % 15 == 0:
                lan.append((50, 3 * i + 2, data[:-5], socket.PACKET_OTHERHOST, None))
        for i in range(12):
            portal = bytearray(packet(remote=PORTAL)[0])
            struct.pack_into("!H", portal, 34, 20000 + i)
            lan.append((51, i, bytes(portal), socket.PACKET_HOST, None))
        alternate = packet(client="192.0.2.77")[0]
        lan.append((52, 1, alternate, socket.PACKET_OTHERHOST, None))
        seen = observe_blocks(self.reader, lan, router)
        self.assertEqual(seen, observe_blocks(None, lan, router))
        self.assertEqual(seen[1], 114)
        self.assertEqual(len(seen[5]), 12)
        self.assertIn((0, MAC, "192.0.2.77"), seen[4])
        self.assertIn((2, MAC, CLIENT), seen[4])
        self.assertEqual({k[-1] for k in seen[0]}, {"unknown_udp", "proto_rtp"})

    def test_reuse_excludes_changed_envelopes_and_month_boundary(self):
        frame = packet()[0]
        items = []
        for i in range(34):
            other = bytearray(frame)
            other[i] ^= 1
            items.extend([frame, bytes(other)])
        items.extend([frame, frame])
        ring = block("lan", [(59 + int(i == len(items) - 1), i, f) for i, f in enumerate(items)])
        hits = []

        def visit(*args):
            if args[-1] is not None:
                hits.append(args[5])
            return object()

        with ring.borrow_block() as data:
            self.reader((data,), visit)
        self.assertEqual(hits, [i for j in (18, 19, 24, 25) for i in (2 * j + 1, 2 * j + 2)])

    def test_malformed_records_and_timestamp_ties_have_identical_results(self):
        rng = random.Random(0xB1)
        for _ in range(250):
            rings = []
            for side in ("lan", "router"):
                data = [(rng.randrange(3), i % 4, rng.randbytes(100)) for i in range(7)]
                ring = block(side, data)
                for _ in range(rng.randrange(6)):
                    pos = rng.choice((12, 16, 20, 64 + 192 * rng.randrange(7) + rng.randrange(68)))
                    ring.queue[pos] ^= rng.randrange(256)
                rings.append(ring)
            snapshots = tuple(
                (ring.interface, ring.egress_only, memoryview(bytes(ring.queue))) for ring in rings
            )
            expected, actual = [], []
            slow = packet_ring.drain_ready(rings, lambda *args: expected.append(args))

            def record(side, kind, frame, vlan, seconds, nanos, prior):
                actual.append((side, kind, bytes(frame), vlan, seconds, nanos))

            fast = self.reader(snapshots, record)
            self.assertEqual((fast, actual), (slow, expected))

    def test_spurious_wakeup_keeps_merge_order_and_kernel_ownership(self):
        for backend in (None, self.reader):
            ready = block("router", [(60, 1, b"later"), (59, 0, b"earlier")])
            idle = block("lan", [(58, 0, b"not retired")])
            struct.pack_into("=I", idle.queue, 8, 0)
            seen = []
            with patch.object(packet_ring, "_scan", backend):
                lost = packet_ring.process_ready(
                    [idle, ready], lambda *args: seen.append(bytes(args[2]))
                )
            self.assertEqual((lost, seen), (0, [b"earlier", b"later"]))
            self.assertEqual((idle.index, ready.index), (0, 1))

    def test_invalid_buffers_and_callback_failure_are_contained(self):
        for blocks in ((), ((),), ((None, True, bytes(8)),), ((None, True, bytes(131073)),)):
            with self.assertRaises((ValueError, TypeError)):
                self.reader(blocks, print)
        ring = block("lan", [(1, 0, b"data")])

        def failed(*args):
            raise RuntimeError("visitor failed")

        with patch.object(packet_ring, "_scan", self.reader), self.assertRaises(RuntimeError):
            packet_ring.process_ready([ring], failed)
        self.assertEqual(ring.index, 1)
        self.assertEqual(struct.unpack_from("=I", ring.queue, 8)[0], 0)
