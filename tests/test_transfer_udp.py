"""Isolated, synthetic QUIC-shaped bidirectional UDP transfer tests."""

import struct
import unittest
from unittest.mock import Mock

from libertybridge.dns_hints import DnsHints
from libertybridge.protocols import quic_initial, quic_long
from libertybridge.transfers import DatagramDownloads, Download
from test_dns_hints import CLIENT, PEER, PORT, RESOLVER, message, rr

V2 = 0x6B3343CF


def handshake(header=0xE0, version=1):
    # The client uses an empty source ID. Server Handshakes have no token field.
    return struct.pack("!BIBB", header, version, 0, 8) + bytes(8) + b"\x14" + bytes(20)


class DatagramTests(unittest.TestCase):
    def setUp(self):
        self.flows = DatagramDownloads()
        self.observer = Mock()
        self.observer.dns = DnsHints()
        self.observer.dns.site = Mock(return_value="example.org")
        self.observer.dns.lookup = Mock(return_value="unknown")
        self.observer.download.return_value = Download("adult", "example.org", "udp")
        self.events = []
        self.observer.delivery.side_effect = self.record

    def record(self, device, item, delta):
        if delta:
            self.events.append(delta)
        return item.category if item.reported else "unknown"

    def packet(self, down, header, now=0, *, version=1):
        # Eight-byte destination ID, empty source ID and token, 1182-byte body.
        data = (
            struct.pack("!BIB", header, version, 8)
            + bytes(10)
            + struct.pack("!H", 0x4000 | 1182)
            + bytes(1182)
        )
        return self.send(down, data, now)

    def send(self, down, data, now=0, *, port=443):
        ports = (port, 50001) if down else (50001, port)
        f = struct.pack("!HHHH", *ports, 8 + len(data), 0) + data
        return self.flows.observe(
            CLIENT, PEER, f, 0, len(f), down, now, self.observer, length=20 + len(f)
        )

    def test_dns_and_server_packets_alone_never_create_event(self):
        for _ in range(60):
            self.packet(True, 0x40)
        self.packet(False, 0xC0)
        self.packet(True, 0xC0)
        for _ in range(60):
            self.packet(True, 0x40)
        self.assertEqual(self.events, [])
        self.packet(False, 0x40)
        for _ in range(54):
            self.packet(True, 0x40)
        self.assertEqual(self.events, [])
        self.assertEqual(self.packet(True, 0x40), "adult")
        self.assertEqual(self.events, [66000])
        self.observer.dns.site.return_value = ""
        self.packet(True, 0x40)
        self.assertEqual(self.events, [66000])

    def test_no_dns_confirms_only_the_protocol_and_idle_expiry_removes_it(self):
        self.observer.dns.site.return_value = ""
        self.assertEqual(self.packet(False, 0xC0), "proto_quic")
        self.assertEqual(self.packet(True, 0x40, 20), "proto_quic")
        self.assertEqual(self.packet(True, 0x40, 81), "unknown")
        self.assertFalse(self.flows.flows)
        self.observer.download.assert_not_called()

    def test_late_dns_name_requires_a_fresh_initial_even_with_large_uploads(self):
        self.observer.dns.site.return_value = ""
        self.assertEqual(self.packet(False, 0xDF, version=V2), "proto_quic")
        self.observer.dns.lookup.return_value = "drive"
        for header in (0x40, 0x7F):
            self.assertEqual(self.packet(False, header), "proto_quic")
            self.assertEqual(self.packet(True, header), "proto_quic")
        self.assertEqual(self.observer.dns.lookup.call_count, 1)
        self.assertEqual(self.packet(False, 0xCF), "drive")

    def test_stateless_header_filter_preserves_stun_and_ntp(self):
        for kind in (1, 0x3FFF, 0x4001, 0x8001, 0xC001, 0):
            packet = struct.pack("!HHI", kind, 0, 0x2112A442) + bytes(12)
            self.assertEqual(self.send(True, packet) == "proto_stun", 0 < kind < 0x4000)
        for cookie in (0x2012A442, 0x2112A441):
            packet = struct.pack("!HHI", 1, 0, cookie) + bytes(12)
            self.assertEqual(self.send(True, packet), "unknown")
        # NTP can set both leap indicator bits when unsynchronized.
        reply = b"\xe4" + bytes(46) + b"\x01"
        self.assertEqual(self.send(True, reply, port=123), "proto_ntp")
        self.assertEqual(self.send(True, reply, port=443), "unknown")

    def test_unmatched_header_still_resets_existing_sequence_evidence(self):
        opaque = b"\x18" + bytes(40)
        self.assertEqual(self.send(True, opaque), "unknown")
        self.assertFalse(self.flows.evidence.flows)
        for i in range(12):
            packet = bytes([64 + i]) + b"abcdefgh" + bytes(32 + i)
            label = self.send(bool(i % 2), packet)
        self.assertEqual(label, "proto_quic_likely")
        self.assertEqual(self.send(True, opaque), "unknown")
        self.assertEqual(self.send(True, packet), "unknown")

    def test_arbitrary_header_ports_still_check_each_sequence(self):
        for sequence in (100, 101, 102):
            packet = struct.pack("!II", 0x18000001, sequence) + bytes(24)
            self.assertEqual(self.send(True, packet), "unknown")
            label = self.send(True, packet, port=4500)
        self.assertEqual(label.label, "proto_ipsec")
        self.assertTrue(label.confirmed)
        self.assertEqual(self.send(True, packet, port=4500), "proto_ipsec")

    def test_udp_header_never_reads_beyond_the_declared_or_captured_boundary(self):
        packet = struct.pack("!HHHH", 443, 50001, 28, 0) + struct.pack("!HHI", 1, 0, 0x2112A442)
        for end in range(len(packet) + 1):
            self.assertEqual(
                self.flows.observe(CLIENT, PEER, packet[:end], 0, 28, True, 0, self.observer),
                "unknown",
            )
        for size in (8, 9, 27, 29):
            frame = struct.pack("!HHHH", 443, 50001, size, 0) + packet[8:] + bytes(12)
            self.assertEqual(
                self.flows.observe(CLIENT, PEER, frame, 0, len(frame), True, 0, self.observer),
                "unknown",
            )
        self.assertFalse(self.flows.evidence.flows)

    def test_quic_network_label_and_dns_byte_credit_expire_on_the_exact_packet(self):
        dns = self.observer.dns = DnsHints(track_sites=True)

        def pair(now):
            domain = b"edge.cloudfront.net"
            answer = message(domain, reply=True, answers=(rr(PEER.packed, ttl=2),))
            dns.observe(CLIENT, RESOLVER, PORT, message(domain), False, now)
            dns.observe(CLIENT, RESOLVER, PORT, answer, True, now)

        pair(0)
        self.assertEqual(self.packet(False, 0xC0), "net_cloudfront__quic")
        self.assertEqual(self.packet(True, 0x40, 1.99), "net_cloudfront__quic")
        self.assertEqual(self.packet(True, 0x40, 2), "proto_quic")
        pair(3)
        self.assertEqual(self.packet(True, 0x40, 3), "proto_quic")
        self.assertEqual(dns.matched_bytes, 2 * 1228)
        self.assertEqual(self.packet(False, 0xC0, 3), "net_cloudfront__quic")
        self.assertEqual(dns.matched_bytes, 3 * 1228)
        self.observer.download.assert_not_called()

    def test_exact_dns_service_outranks_shared_site_and_never_switches(self):
        self.observer.dns.site.return_value = "google.com"
        self.observer.dns.lookup.return_value = "drive"
        self.observer.download.return_value = Download("unknown", "google.com", "udp")
        for down, header in ((False, 0xC0), (True, 0xC0), (False, 0x40), (True, 0x40)):
            self.assertEqual(self.packet(down, header), "drive")
        self.observer.delivery.assert_not_called()
        self.observer.dns.lookup.return_value = "photos"
        self.assertEqual(self.packet(True, 0x40), "proto_quic")
        self.assertEqual(self.packet(False, 0xC0), "photos")

    def test_quic_versions_and_malformed_framing(self):
        for flag, version in ((0xC9, 1), (0xD4, V2)):
            prefix = struct.pack("!BIB", flag, version, 8) + bytes(10)
            data = prefix + struct.pack("!H", 0x4000 | 1182) + bytes(1182)
            self.assertTrue(quic_initial(data, 0, len(data)))
            for invalid in (
                data[:-1],
                bytes([flag ^ 16]) + data[1:],
                data[:5] + bytes(1195),
                data[:5] + b"\x15" + data[6:],
                prefix + bytes(1184),
                prefix + b"\xff" * 1184,
                prefix[:-1] + b"\xff" * 1185,
            ):
                self.assertFalse(quic_initial(invalid, 0, len(invalid)))

    def test_each_version_accepts_a_framed_server_handshake_before_delivery(self):
        for initial, reply, version in ((0xC9, 0xE2, 1), (0xD4, 0xFA, V2)):
            with self.subTest(version=version):
                self.observer.download.return_value = Download("adult", "example.org", "udp")
                self.events.clear()
                self.assertEqual(self.packet(False, initial, version=version), "proto_quic")
                self.assertEqual(self.send(True, handshake(reply, version)), "proto_quic")
                self.assertEqual(self.send(False, b"\x40" + bytes(20)), "proto_quic")
                for _ in range(55):
                    self.packet(True, 0x40)
                self.assertEqual(self.events, [66000])

    def test_server_header_lengths_respect_the_udp_boundary(self):
        for flag, version in ((0xE1, 1), (0xF4, V2)):
            data = handshake(flag, version)
            frame = bytes(8) + data + bytes(32)
            for size in range(len(data)):
                self.assertFalse(quic_long(frame, 8, 8 + size, flow_version=version, down=True))
            self.assertTrue(quic_long(frame, 8, 8 + len(data), flow_version=version, down=True))
            self.assertTrue(quic_long(frame, 8, 8 + len(data), flow_version=version))
            self.assertFalse(quic_long(data, 0, len(data)))  # Never a client Initial.

    def test_invalid_server_packets_cannot_start_an_alert(self):
        self.packet(False, 0xC0)
        reply = handshake()
        for invalid in (
            b"\xc0",
            reply[:-1],
            handshake(0xF0, V2),
            handshake(0xD0),
            handshake(0xE0, 0),
            reply[:5] + b"\x15" + reply[6:],
            reply[:6] + b"\x15" + reply[7:],
            reply[:15] + b"\x13" + bytes(19),
            reply[:15] + b"\xff" + bytes(6),
            # A server Initial cannot carry a token.
            handshake(0xC0)[:15] + b"\x01\x00\x14" + bytes(20),
        ):
            self.assertEqual(self.send(True, invalid), "unknown")
        self.packet(False, 0x40)
        for _ in range(55):
            self.packet(True, 0x40)
        self.assertFalse(self.events)
        self.assertFalse(self.observer.download.return_value.server_seen)

    def test_short_fragments_cannot_confirm_a_transfer_or_add_download_bytes(self):
        self.packet(False, 0xC0)
        self.send(True, handshake())
        for size in range(1, 21):
            self.assertEqual(self.send(False, b"\x40" + bytes(size - 1)), "unknown")
        self.packet(True, 0x40)
        self.packet(False, 0x40)
        self.assertEqual(self.send(True, b"\x40" + bytes(19)), "unknown")
        self.send(True, b"\x40" + bytes(20))
        self.assertEqual(self.observer.download.return_value.received, 21)
        self.assertFalse(self.events)

    def test_invalid_packets_do_not_renew_a_confirmed_flow(self):
        self.packet(False, 0xC0)
        self.send(True, handshake())
        self.packet(False, 0x40)
        self.assertEqual(self.send(True, handshake(0xF0, V2), now=58), "unknown")
        self.assertEqual(self.send(False, b"\x40", now=59), "unknown")
        self.assertEqual(self.send(False, handshake()[:-1], now=59), "unknown")
        self.assertEqual(self.send(False, handshake(0xF0, V2), now=59), "unknown")
        for _ in range(55):
            self.assertEqual(self.packet(True, 0x40, now=61), "unknown")
        self.assertFalse(self.flows.flows)
        self.assertFalse(self.events)
