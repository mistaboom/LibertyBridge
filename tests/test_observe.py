"""Synthetic Ethernet records only. Never open a packet socket."""

import socket
import ssl
import struct
import unittest
from ipaddress import ip_address, ip_network
from unittest.mock import MagicMock, patch

from libertybridge import observe

LOCAL = (ip_network("192.0.2.0/24"), ip_network("2001:db8:1::/64"))
CLIENT = "192.0.2.8"
PORTAL = "192.0.2.2"
MAC = "02:aa:00:00:00:04"
ROUTER = "02:bb:00:00:00:01"
OTHER = "02:cc:00:00:00:02"


def packet(
    *, client=CLIENT, mac=MAC, remote="198.51.100.10", reply=False, side=None,
    vlan=None, aux=None, port=443, data=b"", flags=16, seq=1, proto=6, fragment=0,
):
    src, dst = ip_address(client).packed, ip_address(remote).packed
    smac, dmac = bytes.fromhex(mac.replace(":", "")), bytes.fromhex(ROUTER.replace(":", ""))
    sport, dport = 54000, port
    if reply:
        src, dst, smac, dmac, sport, dport = dst, src, dmac, smac, dport, sport
    payload = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 80, flags, 0, 0, 0) + data
    frame = dmac + smac
    if vlan is not None:
        frame += struct.pack("!HH", 0x8100, vlan)
    if len(src) == 4:
        frame += struct.pack(
            "!HBBHHHBBH4s4s", 0x0800, 69, 0, len(payload) + 20,
            0, fragment, 64, proto, 0, src, dst,
        )
    else:
        frame += struct.pack("!HIHBB16s16s", 0x86DD, 6 << 28, len(payload), proto, 64, src, dst)
    controls = []
    if aux is not None:
        controls.append((263, 8, struct.pack("=IIIHHHH", 16, 0, 0, 0, 0, aux, 0x8100)))
    if side is None:
        side = ("lan", 0, socket.PACKET_OUTGOING if reply else socket.PACKET_OTHERHOST)
    return frame + payload + bytes(6), controls, 0, side


def hello(name="m.youtube.com"):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    output = ssl.MemoryBIO()
    client = context.wrap_bio(ssl.MemoryBIO(), output, server_hostname=name)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        return output.read()
    raise AssertionError


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.factory = self.enterContext(patch.object(observe.socket, "socket"))
        self.factory.side_effect = lambda *_: MagicMock()
        self.clock = self.enterContext(patch.object(observe.time, "monotonic", return_value=1))
        self.ready = self.enterContext(patch.object(observe.select, "select"))
        self.start()

    def start(self, **opts):
        self.observe = observe.Observer("lan", portal_ip=PORTAL, **opts)
        self.addCleanup(self.observe.close)

    def read(self, *records, drops=0):
        sockets = self.observe._sockets
        for sock in sockets:
            sock.recvmsg.side_effect = [*records, BlockingIOError()]
            sock.getsockopt.return_value = struct.pack("=II", 0, drops)
        done = False

        def select_once(*_):
            nonlocal done
            if done:
                self.clock.return_value += 1
                return ([], [], [])
            done = True
            return ([sockets[0]], [], [])

        self.ready.side_effect = select_once
        return self.observe.poll(LOCAL, 1)

    def test_patrol_reset_clears_all_pending_evidence(self):
        self.read(packet(flags=2), packet(seq=2, data=hello()))
        self.assertTrue(self.observe._hints.flows)
        for cache in (self.observe._udp.flows, self.observe._peers, self.observe.events, self.observe.sites):
            cache["test"] = 1
        self.observe.clear_hints()
        self.assertFalse(self.observe._hints.flows)
        self.assertFalse(self.observe._udp.flows)
        self.assertFalse(self.observe._peers)
        self.assertFalse(self.observe.events)
        self.assertFalse(self.observe.sites)

    def test_native_tagged_and_aux_data_with_padding(self):
        self.factory.assert_called_once_with(socket.AF_PACKET, socket.SOCK_RAW, 0)
        self.observe._sockets[0].bind.assert_called_once_with(("lan", 3))
        amounts = self.read(
            packet(), packet(reply=True), packet(vlan=2), packet(aux=0xA002, reply=True),
            packet(vlan=4094, proto=17), packet(vlan=4094, fragment=0x2000),
            packet(vlan=10, aux=3), packet(vlan=4095),
            packet(remote=PORTAL), packet(remote="192.0.2.7", reply=True),
        )
        self.assertEqual(amounts, {
            (0, MAC, CLIENT, "unknown"): (40, 40),
            (2, MAC, CLIENT, "unknown"): (40, 40),
            (4094, MAC, CLIENT, "unknown"): (80, 0),
        })
        self.assertEqual(self.observe.packets, 6)
        self.assertEqual(self.observe.unsupported, 2)

    def test_two_sided_only_forwarded_and_exclude_own(self):
        self.start(router="wan", local_macs=(OTHER.upper(),))
        wan = ("wan", 0, socket.PACKET_OUTGOING)
        amounts = self.read(
            packet(), packet(side=wan), packet(reply=True),
            packet(reply=True, side=("wan", 0, socket.PACKET_OTHERHOST)),
            packet(side=wan, mac=OTHER), packet(side=wan, client=PORTAL),
            packet(remote=PORTAL), packet(remote=PORTAL, side=wan),
            packet(remote="192.0.2.9", side=wan), packet(remote="192.0.2.9", reply=True),
        )
        self.assertEqual(amounts, {(0, MAC, CLIENT, "unknown"): (40, 40)})
        self.assertEqual(self.observe.peers(), {(CLIENT, 54000): (0, MAC)})

    def test_ipv6_and_link_traffic(self):
        client = "2001:db8:1::1"
        amounts = self.read(
            packet(client=client, remote="2001:db8:2::3", proto=17),
            packet(client=client, remote="2001:db8:2::3", proto=44, reply=True),
            *(packet(client=client, remote=peer) for peer in (
                "::1", "fe80::2", "ff02::1", "2001:db8:1::4"
            )),
            *(packet(remote=peer) for peer in (
                "0.0.0.0", "127.0.0.1", "169.254.0.1", "224.0.0.1", "255.255.255.255"
            )),
        )
        self.assertEqual(amounts, {(0, MAC, client, "unknown"): (60, 60)})

    def test_peers_must_be_unambiguous_inbound_tcp_and_recent(self):
        self.read(
            packet(remote=PORTAL, port=80), packet(remote=PORTAL, proto=17),
            packet(remote=PORTAL, reply=True), packet(remote=PORTAL, fragment=1),
            packet(remote=PORTAL, mac="ff:ff:ff:ff:ff:ff"),
            packet(remote=PORTAL, side=("lan", 0, socket.PACKET_BROADCAST)),
            packet(remote=PORTAL, side=("lan", 0, socket.PACKET_OUTGOING)),
        )
        self.assertEqual(self.observe.peers(), {})
        self.read(packet(remote=PORTAL, aux=2), packet(remote=PORTAL, vlan=2))
        self.assertEqual(self.observe.peers(), {(CLIENT, 54000): (2, MAC)})
        self.read(packet(remote=PORTAL, vlan=3), packet(remote=PORTAL, vlan=2))
        self.assertEqual(self.observe.peers(), {})
        self.clock.return_value += 46
        self.read(packet(remote=PORTAL))
        self.assertEqual(self.observe.peers(), {(CLIENT, 54000): (0, MAC)})
        self.clock.return_value += 46
        self.assertEqual(self.observe.peers(), {})

    def test_tls_in_order_only_and_response_label_per_vlan(self):
        h = hello()
        self.read(packet(flags=2, seq=0), packet(data=h[:60]))
        amounts = self.read(
            packet(seq=61, data=h[60:]), packet(reply=True, data=b"test"),
            packet(vlan=1, reply=True), packet(mac=OTHER, reply=True),
        )
        self.assertEqual(amounts, {
            (0, MAC, CLIENT, "youtube"): (len(h) - 20, 44),
            (1, MAC, CLIENT, "unknown"): (0, 40),
            (0, OTHER, CLIENT, "unknown"): (0, 40),
        })
        self.assertEqual(next(iter(self.observe._hints.flows.values())).partial, b"")
        self.read(packet(flags=2, seq=0), packet(data=h[:60]), packet(seq=63, data=h[60:]))
        self.assertEqual(self.read(packet(reply=True)), {(0, MAC, CLIENT, "unknown"): (0, 40)})

    def test_http_requires_syn_and_excludes_local(self):
        request = b"GET / HTTP/1.1\r\nHost: www.instagram.com\r\n\r\n"
        self.read(packet(port=80, data=request))
        self.assertFalse(self.observe._hints.flows)
        amounts = self.read(
            packet(port=80, flags=2, seq=0), packet(port=80, data=request),
            packet(port=80, reply=True), packet(port=80, flags=2, remote="192.0.2.10"),
        )
        self.assertEqual(amounts[(0, MAC, CLIENT, "instagram")], (40 + len(request), 40))
        self.assertEqual(len(self.observe._hints.flows), 1)
        self.clock.return_value += 181
        self.read()
        self.assertFalse(self.observe._hints.flows)

    def test_matched_download_only_after_handshake_and_useful_payload(self):
        self.start(policy_match=lambda h: ("adult","example.com"))
        syn = packet(flags=2, seq=0)
        self.read(syn, packet(data=hello("www.example.com")))
        self.assertFalse(self.observe.events)
        self.assertFalse(self.observe.sites)
        self.read(packet(reply=True, data=b"server handshake"), packet(data=b"client followup"))
        chunk = b"\x17\x03" + bytes(32766)
        first = packet(reply=True, seq=20, data=chunk)
        self.read(first, first)
        self.assertFalse(self.observe.events)
        self.read(packet(reply=True, seq=20+len(chunk), data=chunk))
        self.assertEqual(list(self.observe.events.values()), [65536])
        self.assertEqual(next(iter(self.observe.events))[1:],("adult","tls","example.com"))
        self.read(first)
        self.assertFalse(self.observe.events)

    def test_denial_and_lookups_are_not_downloads(self):
        self.start(policy_match=lambda h: ("adult","example.com"))
        self.read(packet(port=80,flags=2,seq=0), packet(port=80,data=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
        self.read(packet(port=80,reply=True,data=b"HTTP/1.1 403 Denied\r\n\r\n"),
                  packet(port=80,reply=True,data=bytes(40000)),
                  packet(port=80,reply=True,data=bytes(40000),seq=40001))
        self.assertFalse(self.observe.events)
        self.assertFalse(self.observe.sites)

    def test_local_dns_can_label_external_udp_without_billing_dns(self):
        def udp(reply, server, remote, body, vlan=2):
            frame, ctrl, flags, side = packet(reply=reply,remote=remote,port=server,vlan=vlan,proto=17)
            header = bytearray(frame[:38])
            struct.pack_into("!H",header,20,28+len(body))
            ports = (server,51991) if reply else (51991,server)
            return bytes(header)+struct.pack("!HHHH",*ports,len(body)+8,0)+body,ctrl,flags,side
        q = b"\x03www\x09instagram\x03com\x00\x00\x01\x00\x01"
        request = struct.pack("!6H",47,256,1,0,0,0)+q
        response = struct.pack("!6H",47,0x8180,1,1,0,0)+q+struct.pack(
            "!HHHIH4s",0xc00c,1,1,120,4,socket.inet_aton("198.51.100.10"))
        self.start(policy_match=lambda h: ("unknown",""))
        self.assertFalse(self.read(udp(False,53,"192.0.2.53",request),udp(True,53,"192.0.2.53",response)))
        self.assertFalse(self.observe.events)
        self.assertFalse(self.observe.sites)
        self.assertEqual(self.observe.diagnostics["matches"],1)
        data = self.read(udp(True,443,"198.51.100.10",b"x"*50),udp(True,443,"198.51.100.10",b"x"*50,3))
        self.assertEqual(data[(2,MAC,CLIENT,"instagram")],(0,78))
        self.assertEqual(data[(3,MAC,CLIENT,"unknown")],(0,78))
        self.assertEqual(self.observe.diagnostics["dns_bytes"],78)

    def test_capacity_truncation_stats_and_bad_framing(self):
        f, c, _, a = packet()
        with patch.object(observe, "_MAX_BUCKETS", 1):
            self.read(
                packet(), packet(vlan=2), (f, c, socket.MSG_CTRUNC, a),
                (f, [(263, 8, b"")], 0, a), (f[:30], c, 0, a), drops=5,
            )
        self.read(drops=3)
        self.assertEqual(self.observe.drops, 10)
        self.assertEqual(self.observe.unsupported, 2)
        self.assertEqual(self.observe.packets, 1)
        self.observe.close()
        self.observe._sockets[0].close.assert_called_once()
