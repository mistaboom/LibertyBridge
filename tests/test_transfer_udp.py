"""Isolated, synthetic QUIC-shaped bidirectional UDP transfer tests."""
import struct
import unittest
from unittest.mock import Mock

from libertybridge.dns_hints import DnsHints
from libertybridge.transfers import DatagramDownloads


class DatagramTests(unittest.TestCase):
    def setUp(self):
        self.flows = DatagramDownloads()
        self.observer = Mock()
        self.observer.dns = DnsHints()
        self.observer.dns.site = Mock(return_value="example.org")
        self.observer.dns.lookup = Mock(return_value="unknown")
        from libertybridge.transfers import Download
        self.observer.download.return_value = Download("adult", "example.org", "udp")
        self.events = []
        self.observer.delivery.side_effect = self.record

    def record(self, device, item, delta):
        if delta:
            self.events.append(delta)
        return item.category if item.reported else "unknown"

    def packet(self, down, header, now=0):
        # Eight-byte destination ID, empty source ID and token, 1182-byte body.
        data = bytes([header]) + struct.pack("!IB", 1, 8) + bytes(10) + struct.pack("!H", 0x4000 | 1182) + bytes(1182)
        ports = (443,50001) if down else (50001,443)
        f = struct.pack("!HHHH",*ports,8+len(data),0) + data
        return self.flows.observe((7,"02:00:00:00:00:01","10.0.0.1"),"198.51.100.1",
                                  f,0,len(f),down,now,self.observer)

    def test_dns_and_server_packets_alone_never_create_event(self):
        for _ in range(60):
            self.packet(True,0x40)
        self.packet(False,0xc0)
        self.packet(True,0xc0)
        for _ in range(60):
            self.packet(True,0x40)
        self.assertEqual(self.events,[])
        self.packet(False,0x40)
        for _ in range(54):
            self.packet(True,0x40)
        self.assertEqual(self.events,[])
        self.assertEqual(self.packet(True,0x40),"adult")
        self.assertEqual(self.events,[66000])
        self.observer.dns.site.return_value = ""
        self.packet(True,0x40)
        self.assertEqual(self.events,[66000])

    def test_no_dns_confirms_only_the_protocol_and_idle_expiry_removes_it(self):
        self.observer.dns.site.return_value = ""
        self.assertEqual(self.packet(False, 0xc0), "proto_quic")
        self.assertEqual(self.packet(True, 0x40, 20), "proto_quic")
        self.assertEqual(self.packet(True, 0x40, 81), "unknown")
        self.assertFalse(self.flows.flows)
        self.observer.download.assert_not_called()

    def test_exact_dns_service_outranks_shared_site_and_never_switches(self):
        from libertybridge.transfers import Download
        self.observer.dns.site.return_value = "google.com"
        self.observer.dns.lookup.return_value = "drive"
        self.observer.download.return_value = Download("unknown", "google.com", "udp")
        for down, header in ((False, 0xc0), (True, 0xc0), (False, 0x40), (True, 0x40)):
            self.assertEqual(self.packet(down, header), "drive")
        self.observer.delivery.assert_not_called()
        self.observer.dns.lookup.return_value = "photos"
        self.assertEqual(self.packet(True, 0x40), "proto_quic")
        self.assertEqual(self.packet(False, 0xc0), "photos")

    def test_quic_versions_and_malformed_framing(self):
        from libertybridge.protocols import quic_initial
        for flag, version in ((0xc9, 1), (0xd4, 0x6b3343cf)):
            prefix = struct.pack("!BIB", flag, version, 8) + bytes(10)
            data = prefix + struct.pack("!H", 0x4000 | 1182) + bytes(1182)
            self.assertTrue(quic_initial(data, 0, len(data)))
            for invalid in (data[:-1], bytes([flag ^ 16]) + data[1:],
                            data[:5] + bytes(1195), data[:5] + b"\x15" + data[6:],
                            prefix + bytes(1184), prefix + b"\xff" * 1184,
                            prefix[:-1] + b"\xff" * 1185):
                self.assertFalse(quic_initial(invalid, 0, len(invalid)))
