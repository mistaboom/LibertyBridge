"""Exercise the registered detectors together and reconcile actual IP lengths."""

import random
import struct
import unittest
from unittest.mock import patch

from libertybridge import classify, datagram_evidence, protocols, providers
from libertybridge.datagram_evidence import DatagramEvidence
from libertybridge.transfers import DatagramDownloads
from test_media import rtp, turn
from test_tunnels import wireguard


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.cache = DatagramEvidence(protocols.DETECTORS)

    def send(self, packet, key=0, down=True, now=1, port=443):
        return self.cache.detect(key, packet, 0, len(packet), port, down, now)[0]

    def test_cache_is_scoped_expires_is_bounded_and_does_not_pin_a_name(self):
        with patch.object(datagram_evidence, "_MAX_FLOWS", 2):
            for i in range(3):
                label = self.send(wireguard(i), key=1)
            self.assertEqual(label, "proto_wireguard")
            self.assertEqual(self.send(b"opaque" * 50, key=1), "unknown")
            self.assertEqual(self.send(wireguard(3), key=2), "unknown")
            self.assertEqual(self.send(wireguard(4), key=3), "unknown")
            self.assertEqual(len(self.cache.flows), 2)
            self.assertEqual(self.send(wireguard(5), key=1), "unknown")
            self.assertEqual(self.send(wireguard(6), key=1), "unknown")
            self.assertEqual(self.send(wireguard(7), key=1, now=62), "unknown")
            for source in range(100):
                self.send(rtp(3, source=source), key=1, now=62)
            self.assertLessEqual(len(self.cache.flows[1]._streams), datagram_evidence._MAX_STREAMS)
            self.cache.expire(123)
            self.assertFalse(self.cache.flows)

    def test_turn_channels_overlapping_vpn_opcodes_preserve_media_evidence(self):
        labels = [self.send(turn(rtp(i), channel=0x4801)) for i in range(7)]
        self.assertEqual(labels, ["unknown"] * 2 + ["proto_rtp"] * 5)
        for i in range(7):
            opaque = struct.pack("!I", i + 1) + bytes(40)
            self.assertEqual(self.send(turn(opaque, channel=0x4802)), "unknown")

    def test_opaque_flows_only_allocate_sequence_state_when_needed(self):
        self.assertEqual(self.send(b"\x18" + bytes(99)), "unknown")
        self.assertIsNone(self.cache.flows[0]._streams)
        sequences = [2**64 - 2, 2**64 - 1, 0, 0, 2**64 - 1, 1, 130]
        labels = [self.send(wireguard(i)) for i in sequences]
        self.assertEqual(labels, ["unknown"] * 2 + ["proto_wireguard"] * 4 + ["unknown"])

    def test_short_quic_needs_multidirectional_continuity_and_variety(self):
        def short(i, prefix=b"abcdefgh"):
            return bytes([64 + i % 32]) + prefix + bytes(32 + i)

        for i in range(30):
            self.assertEqual(self.send(short(i), 1), "unknown")  # One direction
            self.assertEqual(self.send(short(0), 2, i % 2), "unknown")  # Replay
            self.assertEqual(self.send(short(i, b"abcdefg" + bytes([i])), 3, i % 2), "unknown")
            self.assertEqual(self.send(short(i, bytes(8)), 4, i % 2), "unknown")
            label = self.send(short(i), 5, i % 2, port=8443)
        self.assertEqual(label, "proto_quic_likely")
        self.assertEqual(self.send(b"\x00" * 50, 5), "unknown")
        self.assertEqual(self.send(short(31), 5), "unknown")
        self.cache.clear()
        self.assertFalse(self.cache.flows)

    def test_arbitrary_ports_and_random_bytes_give_no_credit(self):
        rand = random.Random(197)
        for i in range(10000):
            port = (443, 4500, 51820, 16393, 1194)[i % 5]
            packet = rand.randbytes(rand.randint(1, 1300))
            self.assertEqual(self.send(packet, port, i % 2, port=port), "unknown")

    def test_header_dispatch_matches_full_chain_including_state_resets(self):
        indexed = DatagramDownloads().evidence
        rand = random.Random(19)
        bodies = [
            *(bytes([i]) + rand.randbytes(95) for i in range(256)),
            *(wireguard(i) for i in range(9)),
            *(rtp(i) for i in range(10)),
            *(turn(rtp(i), channel=0x4801) for i in range(8)),
            *(bytes([64 + i]) + b"abcdefgh" + bytes(32 + i) for i in range(30)),
            bytes(50),
            b"@abcdefgh" + bytes(50),
        ]
        for port in (500, 4500, 443, 16393):
            for i, packet in enumerate(bodies):
                args = (port, packet, 0, len(packet), port, i % 2, i / 100)
                label, token = self.cache.detect(*args)
                actual, actual_token = indexed.detect(*args)
                self.assertEqual((label, bool(token)), (actual, bool(actual_token)))
        indexed.clear()
        self.assertEqual(indexed.detect(1, bytes(100), 0, 100, 443, True, 0), ("unknown", None))
        self.assertFalse(indexed.flows)

    def test_validated_header_preserves_unindexed_custom_detectors(self):
        def custom(flow, frame, start, end, server, down, now):
            return "custom" if frame[start] == 24 else None

        cache = DatagramEvidence(iter([custom]))
        for header in (24, 25, 24):
            result = cache.detect(1, bytes([header]), 0, 1, 443, True, 1, header)
            self.assertEqual(result, ("custom" if header == 24 else "unknown", None))

    def send_rtp(self, source, sequence, down=True):
        data = rtp(sequence, source=source)
        return self.cache.detect(1, data, 0, len(data), 16393, down, 1)

    def test_confirmed_stream_keeps_eviction_priority_but_never_reuses_a_token(self):
        self.cache = DatagramDownloads().evidence

        with patch.object(datagram_evidence, "_MAX_STREAMS", 2):
            label, first = self.send_rtp(1, 1)
            self.assertEqual(label, "unknown")
            self.assertIsNotNone(first)
            self.assertEqual(self.send_rtp(1, 2), ("unknown", first))
            self.assertEqual(self.send_rtp(1, 3), ("proto_rtp", first))
            _, second = self.send_rtp(2, 1)
            self.assertEqual(self.send_rtp(1, 4), ("proto_rtp", None))
            self.send_rtp(3, 1)  # Evicts source two.
            self.assertEqual(self.send_rtp(1, 5), ("proto_rtp", None))
            label, renewed = self.send_rtp(2, 2)
            self.assertEqual(label, "unknown")
            self.assertIsNotNone(renewed)
            self.assertIsNot(renewed, second)
            self.assertEqual(self.send_rtp(2, 3), ("unknown", renewed))

    def test_direction_change_preserves_pending_runs_through_wrap_and_restarts(self):
        self.cache = DatagramDownloads().evidence

        _, first = self.send_rtp(1, 65534)
        self.assertEqual(self.send_rtp(1, 65535), ("unknown", first))
        self.assertIsNone(self.cache.flows[1]._streams)
        _, reverse = self.send_rtp(1, 65534, False)
        self.assertIsNot(first, reverse)
        self.assertEqual(self.send_rtp(1, 0), ("proto_rtp", first))
        self.assertEqual(self.send_rtp(1, 65535, False), ("unknown", reverse))
        self.assertEqual(self.send_rtp(1, 0, False), ("proto_rtp", reverse))
        for sequence in (1, 2, 2, 0, 18):
            self.assertEqual(self.send_rtp(1, sequence), ("proto_rtp", None))
        label, restarted = self.send_rtp(1, 35)
        self.assertEqual(label, "unknown")
        self.assertIsNot(restarted, first)
        self.assertEqual(self.send_rtp(1, 36), ("unknown", restarted))
        self.assertEqual(self.send_rtp(1, 37), ("proto_rtp", restarted))

    def test_duplicate_does_not_refresh_competing_stream_or_reissue_its_token(self):
        with patch.object(datagram_evidence, "_MAX_STREAMS", 2):
            _, first = self.send_rtp(1, 1)
            _, second = self.send_rtp(2, 1)
            self.assertEqual(self.send_rtp(1, 1), ("unknown", None))
            self.send_rtp(3, 1)
            self.assertEqual(self.send_rtp(2, 2), ("unknown", second))
            _, renewed = self.send_rtp(1, 2)
            self.assertIsNot(renewed, first)

    def test_approved_labels_and_network_combinations_preserve_confidence(self):
        for key in protocols.LABELS:
            self.assertEqual(classify.identification(key), "protocol")
            for network in providers.LABELS:
                combined = classify.with_protocol(network, key)
                self.assertIn(combined, classify.LABELS)
                self.assertNotEqual(combined, network)
                self.assertEqual(classify.identification(combined), "network")
                self.assertEqual(classify.with_protocol("instagram", key), "instagram")
