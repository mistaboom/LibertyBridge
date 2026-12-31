"""Differential checks against the portable packet reader. No network use."""

import importlib.util
import mmap
import random
import socket
import struct
import tempfile
import unittest
import weakref
from pathlib import Path
from unittest.mock import patch

from test_billing_capture import block
from test_observe import CLIENT, MAC, OTHER, PORTAL, datagrams_with_dns_changes, hello, packet, udp

from libertybridge import observe, packet_ring, providers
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

    def test_repeated_envelope_uses_current_dns_evidence_across_ports(self):
        lan, router = [], []
        for n, (frame, _, _, sender) in enumerate(datagrams_with_dns_changes()):
            port = lan if sender[2] == socket.PACKET_OUTGOING else router
            port.append((50, n, frame, socket.PACKET_OUTGOING, None))
        with patch.object(providers, "lookup", return_value="net_aws"):
            seen = observe_blocks(self.reader, lan, router)
            self.assertEqual(seen, observe_blocks(None, lan, router))
        self.assertEqual(seen[0][(2, MAC, CLIENT, "net_aws__udp")], [0, 156])
        self.assertEqual(seen[0][(2, MAC, CLIENT, "instagram")], [0, 78])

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

        def visit(side, kind, frame, vlan, seconds, nanos, prior):
            # The original envelope may survive an intervening cache miss.
            identity = seconds // 60, bytes(frame[:18]), bytes(frame[20:24]), bytes(frame[26:34])
            if prior is not None:
                self.assertEqual(prior, identity)
                hits.append(nanos)
            return identity

        with ring.borrow_block() as data:
            self.reader((data,), visit)
        self.assertEqual([i for i in hits if i % 2], [2 * j + 1 for j in (18, 19, 24, 25)])

    def test_interleaved_clients_and_collisions_preserve_every_egress_identity(self):
        first = packet()[0]
        second = packet(client="192.0.2.9")[0]
        # Same addresses, size and VLAN as first, but a different attachment.
        collision = packet(mac=OTHER)[0]
        rows = [first, second, first, second, collision, first, collision, second]
        rows.extend(packet(client=f"192.0.2.{i}")[0] for i in range(10, 74))
        rows *= 2
        lan, router = [], []
        for i, data in enumerate(rows):
            tag = None if i < 8 else i % 3
            lan.append((50, 3 * i, data, socket.PACKET_OTHERHOST, tag))
            lan.append((50, 3 * i + 1, data, socket.PACKET_OUTGOING, tag))
            router.append((50, 3 * i + 2, data, socket.PACKET_OUTGOING, tag))
        hits = set()
        visits = []

        def visit(side, kind, frame, vlan, seconds, nanos, prior):
            identity = side, kind, vlan, bytes(frame)
            visits.append(nanos)
            if prior is not None:
                self.assertEqual(prior, identity)
                hits.add(nanos)
            return identity

        with (
            records("lan", lan).borrow_block() as left,
            records("router", router).borrow_block() as right,
        ):
            self.assertEqual(self.reader((left, right), visit), 0)
        self.assertEqual(visits, list(range(3 * len(rows))))
        self.assertEqual({i for i in hits if i < 12}, set(range(6, 12)))
        self.assertEqual(
            observe_blocks(self.reader, lan, router), observe_blocks(None, lan, router)
        )

    def test_coalesced_ingress_never_hides_an_out_of_order_minute_change(self):
        first, second = packet()[0], packet(client="192.0.2.9")[0]
        items = [(59, first), (59, second), (59, first), (60, second), (59, first)]
        ring = records(
            "lan",
            [(s, i, f, socket.PACKET_OTHERHOST, None) for i, (s, f) in enumerate(items)],
        )
        seen = []

        def visit(side, kind, frame, vlan, seconds, nanos, prior):
            seen.append(nanos)
            return True

        with ring.borrow_block() as data:
            self.assertEqual(self.reader((data,), visit), 0)
        self.assertEqual(seen, [0, 1, 3, 4])

    def test_cached_objects_released_after_return_and_exception(self):
        class Decoded:
            pass

        refs = []
        items = [(10, i, packet(client=f"192.0.2.{8 + i % 32}")[0]) for i in range(65)]

        def visit(side, kind, frame, vlan, seconds, nanos, prior):
            if fail and nanos == 64:
                raise RuntimeError("visitor failed")
            value = Decoded()
            refs.append(weakref.ref(value))
            return value

        for fail in (False, True):
            with block("lan", items).borrow_block() as data:
                if fail:
                    with self.assertRaises(RuntimeError):
                        self.reader((data,), visit)
                else:
                    self.assertEqual(self.reader((data,), visit), 0)
            self.assertTrue(all(ref() is None for ref in refs))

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
            self.assert_matches_portable(rings)

    def assert_matches_portable(self, rings):
        snapshots = tuple(
            (ring.interface, ring.egress_only, memoryview(bytes(ring.queue))) for ring in rings
        )
        expected, actual = [], []
        slow = packet_ring.drain_ready(rings, lambda *args: expected.append(args))

        def record(side, kind, frame, vlan, seconds, nanos, prior):
            actual.append((side, kind, bytes(frame), vlan, seconds, nanos))

        fast = self.reader(snapshots, record)
        self.assertEqual((fast, actual), (slow, expected))

    def test_timestamp_merge_matches_portable_order_and_metadata(self):
        early, tie, late = (3_000_000_000, 1), (3_000_000_000, 2), (3_000_000_001, 0)
        for a, b in (
            ([early, tie, tie], [tie, tie, late]),
            ([early, late, tie], [tie]),
            ([tie, early], []),
            ([], []),
        ):
            for left, right in ((a, b), (b, a)):
                rings = [
                    records(
                        side, [(s, n, bytes([i]), kind, 4095) for i, (s, n) in enumerate(times)]
                    )
                    for side, kind, times in (
                        ("lan", 255, left),
                        ("router", socket.PACKET_OUTGOING, right),
                    )
                ]
                self.assert_matches_portable(rings)

    def test_merged_minute_transition_clears_both_caches_in_delivery_order(self):
        frame = packet()[0]
        lan = block("lan", [(59, 1, frame), (60, 1, frame), (60, 3, frame)])
        router = block("router", [(59, 2, frame), (59, 3, frame), (60, 2, frame)])
        seen = []

        def visit(side, kind, data, vlan, seconds, nanos, prior):
            seen.append((side, seconds, nanos, prior))
            return side

        with lan.borrow_block() as first, router.borrow_block() as second:
            self.assertEqual(self.reader((first, second), visit), 0)
        self.assertEqual(
            seen,
            [
                ("lan", 59, 1, None),
                ("router", 59, 2, None),
                ("router", 59, 3, "router"),
                ("lan", 60, 1, None),
                ("router", 60, 2, None),
                ("lan", 60, 3, "lan"),
            ],
        )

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
