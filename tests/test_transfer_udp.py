"""Isolated, synthetic QUIC-shaped bidirectional UDP transfer tests."""
import struct
import unittest
from unittest.mock import Mock

from libertybridge.transfers import DatagramDownloads


class DatagramTests(unittest.TestCase):
    def setUp(self):
        self.flows = DatagramDownloads()
        self.observer = Mock()
        self.observer.dns.site.return_value = "example.org"
        from libertybridge.transfers import Download
        self.observer.download.return_value = Download("adult", "example.org", "udp")
        self.events = []
        self.observer.delivery.side_effect = self.record

    def record(self, device, item, delta, down, size):
        if delta:
            self.events.append(delta)
        return item.category if item.reported else "unknown"

    def packet(self, down, header, now=0):
        data = bytes([header]) + struct.pack("!I", 1) + bytes(1195)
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
