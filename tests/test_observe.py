"""Synthetic Ethernet records only. Never open a packet socket."""

import socket
import ssl
import struct
import unittest
from ipaddress import ip_address, ip_network
from unittest.mock import MagicMock, patch

from libertybridge import classify, observe, policies, policy_events, policy_index, providers

LOCAL = (ip_network("192.0.2.0/24"), ip_network("2001:db8:1::/64"))
CLIENT = "192.0.2.8"
PORTAL = "192.0.2.2"
MAC = "02:aa:00:00:00:04"
ROUTER = "02:bb:00:00:00:01"
OTHER = "02:cc:00:00:00:02"


def packet(
    *,
    client=CLIENT,
    mac=MAC,
    remote="198.51.100.10",
    reply=False,
    side=None,
    vlan=None,
    aux=None,
    port=443,
    data=b"",
    flags=16,
    seq=1,
    proto=6,
    fragment=0,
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
            "!HBBHHHBBH4s4s",
            0x0800,
            69,
            0,
            len(payload) + 20,
            0,
            fragment,
            64,
            proto,
            0,
            src,
            dst,
        )
    else:
        frame += struct.pack("!HIHBB16s16s", 0x86DD, 6 << 28, len(payload), proto, 64, src, dst)
    controls = []
    if aux is not None:
        controls.append((263, 8, struct.pack("=IIIHHHH", 16, 0, 0, 0, 0, aux, 0x8100)))
    if side is None:
        side = ("lan", 0, socket.PACKET_OUTGOING if reply else socket.PACKET_OTHERHOST)
    return frame + payload + bytes(6), controls, 0, side


def udp(reply, server, remote, body, vlan=2):
    frame, ctrl, flags, side = packet(reply=reply, remote=remote, port=server, vlan=vlan, proto=17)
    header = bytearray(frame[:38])
    struct.pack_into("!H", header, 20, 28 + len(body))
    ports = (server, 51991) if reply else (51991, server)
    return bytes(header) + struct.pack("!HHHH", *ports, len(body) + 8, 0) + body, ctrl, flags, side


def datagrams_with_dns_changes():
    from test_dns_hints import PEER, RESOLVER, message, rr

    def exchange(domain, tx):
        query = message(domain, tx=tx)
        answer = message(domain, tx=tx, reply=True, answers=(rr(PEER.packed),))
        return udp(False, 53, str(RESOLVER), query), udp(True, 53, str(RESOLVER), answer)

    # The same client receives identical UDP packets from one shared IP.
    # Only the middle packet has a unique, paired service hint.
    data = udp(True, 443, str(PEER), bytes(50))
    return (
        data,
        *exchange(b"www.instagram.com", 1),
        data,
        *exchange(b"www.youtube.com", 2),
        data,
    )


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
        for cache in (
            self.observe._udp.flows,
            self.observe._peers,
            self.observe.events,
            self.observe.sites,
        ):
            cache["test"] = 1
        self.observe.clear_hints()
        self.assertFalse(self.observe._hints.flows)
        self.assertFalse(self.observe._udp.flows)
        self.assertFalse(self.observe._peers)
        self.assertFalse(self.observe.events)
        self.assertFalse(self.observe.sites)

    def test_manual_attachments_only_watch_ipv4_lan_ingress_for_one_interval(self):
        self.start(router="wan")
        self.observe.watch_macs = {MAC}
        self.assertFalse(
            self.read(
                packet(aux=7),
                packet(mac=OTHER),
                packet(remote="2001:db8::8", client="2001:db8:1::3"),
            )
        )
        self.assertEqual(self.observe.attachments, {(7, MAC, CLIENT)})
        self.read(packet(reply=True), packet(side=("wan", 0, socket.PACKET_OUTGOING)))
        self.assertFalse(self.observe.attachments)
        self.read(packet())
        self.observe.clear_hints()
        self.assertFalse(self.observe.attachments)

    def test_tunnel_and_media_estimates_conserve_internet_bytes(self):
        def stream(remote, reply, media=False):
            for index in range(4):
                if media:
                    body = struct.pack("!BBHII", 128, 111, index, 0, 719) + bytes(32)
                else:
                    body = struct.pack("<IIQ", 4, 719, index) + bytes(64)
                yield udp(reply, 8443, remote, body)

        remote = "198.51.100.10"
        with patch.object(providers, "lookup", return_value="net_datacamp"):
            self.assertEqual(
                self.read(
                    *stream(remote, True), *stream(remote, False), *stream("192.0.2.17", True)
                ),
                {
                    (2, MAC, CLIENT, "net_datacamp__wireguard"): (432, 432),
                },
            )
        self.observe.clear_hints()
        with patch.object(self.observe.dns, "lookup", return_value="net_cloudfront"):
            self.assertEqual(
                self.read(*stream(remote, True)),
                {(2, MAC, CLIENT, "net_cloudfront__wireguard"): (0, 432)},
            )
        self.observe.clear_hints()
        self.assertEqual(
            self.read(next(stream(remote, True)), *stream(remote, False, True)),
            {
                (2, MAC, CLIENT, "unknown_udp"): (0, 108),
                (2, MAC, CLIENT, "proto_rtp"): (288, 0),
            },
        )
        with patch.object(self.observe.dns, "lookup", return_value="youtube"):
            self.assertEqual(
                self.read(*stream(remote, False, True)), {(2, MAC, CLIENT, "youtube"): (288, 0)}
            )
        self.assertFalse(self.observe.events or self.observe.sites)

    def test_udp_promotion_tracks_one_run_one_direction_and_one_poll(self):
        def message(seq, index=29, reply=True):
            body = struct.pack("<IIQ", 4, index, seq) + bytes(64)
            return udp(reply, 1194, "198.51.100.10", body)

        key = 2, MAC, CLIENT
        self.assertEqual(self.read(message(1)), {(*key, "unknown_udp"): (0, 108)})
        self.assertEqual(
            self.read(
                message(2),
                message(2, reply=False),
                message(3),
                message(5, 31),
                message(8, 32),
                message(900, 32),
                message(901, 32),
                message(902, 32),
            ),
            {
                (*key, "proto_wireguard"): (0, 5 * 108),
                (*key, "unknown_udp"): (108, 2 * 108),
            },
        )
        self.assertFalse(self.observe._starts)
        with patch.object(observe, "_MAX_BUCKETS", 1):
            self.assertEqual(
                self.read(message(1, 80), message(2, 80), message(3, 80)),
                {(*key, "unknown_udp"): (0, 216)},
            )
        self.assertEqual(self.observe.drops, 1)
        self.assertEqual(self.read(message(4, 80)), {(*key, "proto_wireguard"): (0, 108)})

    def test_midstream_tls_estimate_yields_to_a_new_handshake(self):
        record = b"\x17\x03\x03\x00\x14" + bytes(20)
        self.assertEqual(
            self.read(packet(reply=True, data=record * 2), packet()),
            {(0, MAC, CLIENT, "proto_tls_likely"): (40, 90)},
        )
        self.assertFalse(self.observe.events or self.observe.sites)
        self.observe.clear_hints()
        self.assertEqual(self.read(packet()), {(0, MAC, CLIENT, "unknown_tcp"): (40, 0)})
        self.read(packet(reply=True, data=record * 2))
        self.read(packet(flags=2, seq=0), packet(data=hello()))
        self.assertEqual(self.read(packet(reply=True)), {(0, MAC, CLIENT, "youtube"): (0, 40)})
        self.read(packet(flags=4))
        self.assertEqual(self.read(packet()), {(0, MAC, CLIENT, "unknown_tcp"): (40, 0)})

    def test_per_poll_cache_preserves_policy_scope_and_validates_each_header(self):
        peer = "198.51.100.10"
        upload = packet(vlan=7, remote=peer)
        download = packet(reply=True, aux=7, remote=peer)
        data, ctrl, flags, side = upload
        bad = bytearray(data)
        struct.pack_into("!H", bad, 20, len(data) + 1)
        with patch.object(observe.network, "local_peer", wraps=observe.network.local_peer) as check:
            totals = self.read(
                upload,
                download,
                (bad, ctrl, flags, side),
                packet(vlan=7, proto=17),
                packet(vlan=7, fragment=0x2000),
            )
            check.assert_called_once()
            self.assertEqual(
                totals,
                {
                    (7, MAC, CLIENT, "unknown_tcp"): (40, 40),
                    (7, MAC, CLIENT, "unknown_udp"): (40, 0),
                    (7, MAC, CLIENT, "unknown"): (40, 0),
                },
            )
            self.assertEqual(self.observe.unsupported, 1)
            self.assertEqual(self.observe.unsupported_reasons, {"short_ipv4": 1})
            with patch(__name__ + ".LOCAL", (*LOCAL, ip_network(peer))):
                self.assertEqual(self.read(upload, download), {})
            self.assertEqual(check.call_count, 2)

    def test_endpoint_eviction_and_vlan_isolation_under_churn(self):
        with patch.object(observe, "_MAX_FLOWS", 2):
            resolve = observe._resolver(LOCAL, ip_address(PORTAL), set())

        def lookup(tag=2, mac=MAC, address=CLIENT):
            return resolve(
                tag,
                bytes.fromhex(mac.replace(":", "")),
                ip_address(address).packed,
                ip_address("198.51.100.10").packed,
            )

        first = lookup()
        self.assertIs(lookup(), first)
        self.assertNotEqual(first.device, lookup(3).device)
        self.assertNotEqual(first.device, lookup(mac=OTHER).device)
        self.assertEqual(resolve.cache_info().currsize, 2)
        self.assertIsNot(lookup(), first)
        self.assertNotEqual(first.device, lookup(address="192.0.2.9").device)
        self.assertIsNone(lookup(address=PORTAL))

    def test_native_tagged_and_aux_data_with_padding(self):
        self.factory.assert_called_once_with(socket.AF_PACKET, socket.SOCK_RAW, 0)
        self.observe._sockets[0].bind.assert_called_once_with(("lan", 3))
        amounts = self.read(
            packet(),
            packet(reply=True),
            packet(vlan=2),
            packet(aux=0xA002, reply=True),
            packet(vlan=4094, proto=17),
            packet(vlan=4094, fragment=0x2000),
            packet(vlan=10, aux=3),
            packet(vlan=4095),
            packet(remote=PORTAL),
            packet(remote="192.0.2.7", reply=True),
        )
        self.assertEqual(
            amounts,
            {
                (0, MAC, CLIENT, "unknown_tcp"): (40, 40),
                (2, MAC, CLIENT, "unknown_tcp"): (40, 40),
                (4094, MAC, CLIENT, "unknown_udp"): (40, 0),
                (4094, MAC, CLIENT, "unknown"): (40, 0),  # Opaque fragment.
            },
        )
        self.assertEqual(self.observe.packets, 6)
        self.assertEqual(self.observe.unsupported, 2)
        self.assertEqual(self.observe.unsupported_reasons, {"stacked_vlan": 1, "reserved_vlan": 1})

    def test_frame_diagnostics_are_bounded_and_never_include_packet_data(self):
        v4, *rest = packet(data=b"ignored")
        v6, *_ = packet(client="2001:db8:1::3", remote="2001:db8:2::4")
        invalid = [
            v4[:10],
            v4[:14] + b"\x44" + v4[15:],
            v4[:16] + bytes(2) + v4[18:],
            v6[:51],
            v6[:-10],
            v6[:14] + b"\x40" + v6[15:],
            v6[:18] + bytes(2) + v6[20:],
        ]
        self.assertFalse(self.read(*[(frame, *rest) for frame in invalid]))
        self.assertEqual(
            self.observe.unsupported_reasons,
            {
                "short_ethernet": 1,
                "invalid_ipv4_header": 1,
                "invalid_ipv4_length": 1,
                "short_ipv6": 2,
                "invalid_ipv6_header": 1,
                "zero_ipv6_payload": 1,
            },
        )
        self.assertEqual(self.observe.unsupported, len(invalid))
        self.assertFalse(self.observe.events or self.observe.attachments or self.observe.peers())
        details = self.observe.take_frame_details()
        self.assertIn(
            "short_ethernet port=lan direction=ingress vlan=unknown frame_bytes=10", details
        )
        self.assertIn("declared_ip=unknown available_ip=37 protocol=unknown", details)
        self.assertIn("declared_ip=60 available_ip=56 protocol=TCP", details)
        for private in (CLIENT, MAC, "ignored", "54000", "198.51.100.10"):
            self.assertNotIn(private, details)

    def test_short_ip_details_match_port_direction_and_ip_bytes_across_vlan_formats(self):
        self.start(router="uplink")
        out = ("uplink", 0, socket.PACKET_OUTGOING)
        incoming = ("uplink", 0, socket.PACKET_OTHERHOST)

        def short(**opts):
            frame, *rest = packet(**opts)
            return (frame[:-7], *rest)  # Strip six padding bytes and one IP byte.

        inline, *rest = short(vlan=2345, proto=17, reply=True)
        self.assertFalse(
            self.read(
                short(),
                short(side=out, aux=0),
                short(side=incoming),
                (inline, *rest),
                (inline[:12] + b"\x88\xa8" + inline[14:], *rest),
                short(client="2001:db8:1::3", remote="2001:db8:2::4", proto=60, vlan=1),
            )
        )
        self.assertEqual(
            self.observe.take_frame_details(),
            "sampled=5/5"
            " | short_ipv4 port=lan direction=ingress vlan=no declared_ip=40 available_ip=39 protocol=TCP copies=1"
            " | short_ipv4 port=router direction=egress vlan=yes declared_ip=40 available_ip=39 protocol=TCP copies=1"
            " | short_ipv4 port=lan direction=egress vlan=yes declared_ip=40 available_ip=39 protocol=UDP copies=2"
            " | short_ipv6 port=lan direction=ingress vlan=yes declared_ip=60 available_ip=59 protocol=60 copies=1",
        )
        self.assertEqual(self.observe.unsupported_reasons, {"short_ipv4": 4, "short_ipv6": 1})
        self.assertEqual((self.observe.drops, self.observe.packets), (0, 0))

    def test_frame_sample_budget_limits_parsing_and_resets_independently_of_totals(self):
        frame, *rest = packet(data=bytes(64))
        with patch.object(observe, "_frame_detail", wraps=observe._frame_detail) as detail:
            self.read(packet(), (frame, rest[0], socket.MSG_TRUNC, rest[-1]))
            detail.assert_not_called()
            self.assertFalse(self.observe.take_frame_details())
            first = (frame[:-7], *rest)
            self.read(*([first] * 24))
            self.read(*[(frame[:-n], *rest) for n in range(8, 32)])
            self.assertEqual(detail.call_count, 16)
            report = self.observe.take_frame_details()
            self.assertIn("sampled=16/48", report)
            self.assertEqual(report.count(" | "), 1)
            self.assertIn("copies=16", report)
            self.assertFalse(self.observe.take_frame_details())
            self.read(first)
            self.assertEqual(detail.call_count, 17)
            self.assertIn("sampled=1/1", self.observe.take_frame_details())
        self.assertEqual(self.observe.unsupported_reasons, {"short_ipv4": 49})
        self.assertEqual((self.observe.drops, self.observe.packets), (1, 1))

    def test_two_sided_only_forwarded_and_exclude_own(self):
        self.start(router="wan", local_macs=(OTHER.upper(),))
        wan = ("wan", 0, socket.PACKET_OUTGOING)
        amounts = self.read(
            packet(),
            packet(side=wan),
            packet(reply=True),
            packet(reply=True, side=("wan", 0, socket.PACKET_OTHERHOST)),
            packet(side=wan, mac=OTHER),
            packet(side=wan, client=PORTAL),
            packet(remote=PORTAL),
            packet(remote=PORTAL, side=wan),
            packet(remote="192.0.2.9", side=wan),
            packet(remote="192.0.2.9", reply=True),
        )
        self.assertEqual(amounts, {(0, MAC, CLIENT, "unknown_tcp"): (40, 40)})
        self.assertEqual(self.observe.peers(), {(CLIENT, 54000): (0, MAC)})

    def test_local_redirects_are_free_and_short_peer_reads_leave_login_hints_intact(self):
        self.start(router="wan", local_macs=(ROUTER,))
        amounts = self.read(packet(remote=PORTAL), packet(reply=True, port=80))
        self.assertEqual(amounts, {})
        self.assertEqual(self.observe.peers(max_age=4), {(CLIENT, 54000): (0, MAC)})
        self.clock.return_value += 5
        self.assertEqual(self.observe.peers(max_age=4), {})
        self.assertEqual(self.observe.peers(), {(CLIENT, 54000): (0, MAC)})

    def test_ipv6_and_link_traffic(self):
        client = "2001:db8:1::1"
        amounts = self.read(
            packet(client=client, remote="2001:db8:2::3", proto=17),
            packet(client=client, remote="2001:db8:2::3", proto=44, reply=True),
            *(
                packet(client=client, remote=peer)
                for peer in ("::1", "fe80::2", "ff02::1", "2001:db8:1::4")
            ),
            *(
                packet(remote=peer)
                for peer in ("0.0.0.0", "127.0.0.1", "169.254.0.1", "224.0.0.1", "255.255.255.255")
            ),
        )
        self.assertEqual(
            amounts,
            {
                (0, MAC, client, "unknown_udp"): (60, 0),
                (0, MAC, client, "unknown"): (0, 60),
            },
        )

    def test_peers_must_be_unambiguous_inbound_tcp_and_recent(self):
        self.read(
            packet(remote=PORTAL, port=80),
            packet(remote=PORTAL, proto=17),
            packet(remote=PORTAL, reply=True),
            packet(remote=PORTAL, fragment=1),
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
            packet(seq=61, data=h[60:]),
            packet(reply=True, data=b"test"),
            packet(vlan=1, reply=True),
            packet(mac=OTHER, reply=True),
        )
        self.assertEqual(
            amounts,
            {
                (0, MAC, CLIENT, "youtube"): (len(h) - 20, 44),
                (1, MAC, CLIENT, "unknown_tcp"): (0, 40),
                (0, OTHER, CLIENT, "unknown_tcp"): (0, 40),
            },
        )
        self.assertIsNone(next(iter(self.observe._hints.flows.values())).prefix)
        self.read(packet(flags=2, seq=0), packet(data=h[:60]), packet(seq=63, data=h[60:]))
        self.assertEqual(self.read(packet(reply=True)), {(0, MAC, CLIENT, "unknown_tcp"): (0, 40)})

    def test_http_requires_syn_and_excludes_local(self):
        request = b"GET / HTTP/1.1\r\nHost: www.instagram.com\r\n\r\n"
        self.read(packet(port=80, data=request))
        self.assertFalse(self.observe._hints.flows)
        amounts = self.read(
            packet(port=80, flags=2, seq=0),
            packet(port=80, data=request),
            packet(port=80, reply=True),
            packet(port=80, flags=2, remote="192.0.2.10"),
        )
        self.assertEqual(amounts, {(0, MAC, CLIENT, "instagram"): (80 + len(request), 40)})
        self.assertEqual(len(self.observe._hints.flows), 1)
        self.clock.return_value += 181
        self.read()
        self.assertFalse(self.observe._hints.flows)

    def test_matched_download_only_after_handshake_and_useful_payload(self):
        self.start(policy_match=lambda h: ("adult", "example.com"))
        syn = packet(flags=2, seq=0)
        self.read(syn, packet(data=hello("www.example.com")))
        self.assertFalse(self.observe.events)
        self.assertFalse(self.observe.sites)
        self.read(packet(reply=True, data=b"server handshake"), packet(data=b"client followup"))
        chunk = b"\x17\x03" + bytes(32766)
        first = packet(reply=True, seq=20, data=chunk)
        self.read(first, first)
        self.assertFalse(self.observe.events)
        self.read(packet(reply=True, seq=20 + len(chunk), data=chunk))
        self.assertEqual(list(self.observe.events.values()), [65536])
        self.assertEqual(next(iter(self.observe.events))[1:], ("adult", "tls", "example.com"))
        self.read(first)
        self.assertFalse(self.observe.events)

    def test_overlapping_download_thresholds_count_once_across_polls(self):
        policies_by_limit = [
            dict(policies.blank(), name=name, manual="example.org", threshold_kib=limit)
            for name, limit in (("Large", 4), ("First", 1), ("Second", 1))
        ]
        self.start(policy_match=policy_index.Index(policies_by_limit).match)
        self.read(
            packet(flags=2, seq=0),
            packet(data=hello("www.example.org")),
            packet(reply=True, data=b"server handshake" + bytes(4096)),
            packet(data=b"client followup"),
        )
        self.assertFalse(self.observe.events)
        first = packet(reply=True, seq=5000, data=b"\x17\x03" + bytes(1021))
        self.read(first, first)
        self.assertFalse(self.observe.events)
        total = 0
        offset = 1023
        for size, expected in ((1, 1024), (3071, 3071), (1, 1), (7, 7)):
            part = packet(reply=True, seq=5000 + offset, data=bytes(size))
            rows = self.read(part, part)
            self.assertEqual(rows, {(0, MAC, CLIENT, "policy"): (0, 2 * (40 + size))})
            ((key, delta),) = self.observe.events.items()
            offset += size
            total += delta
            self.assertEqual(delta, expected)
            names = [item["name"] for item in policy_events.matches(key[1])]
            self.assertEqual(names, (["Large"] if offset >= 4096 else []) + ["First", "Second"])
            self.assertFalse(self.observe.sites)
        self.assertEqual(total, offset)

    def test_http_policy_can_require_more_than_the_default_threshold(self):
        policy = dict(policies.blank(), name="Large", manual="example.org", threshold_kib=96)
        self.start(policy_match=policy_index.Index([policy]).match)
        self.read(
            packet(port=80, flags=2, seq=0),
            packet(port=80, data=b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"),
            packet(port=80, reply=True, data=b"HTTP/1.1 206 Partial\r\n\r\n".ljust(32768)),
            packet(port=80, reply=True, seq=32769, data=bytes(32768)),
        )
        self.assertFalse(self.observe.events)
        self.read(packet(port=80, reply=True, seq=65537, data=bytes(32768)))
        self.assertEqual(list(self.observe.events.values()), [96 * 1024])

    def test_small_udp_threshold_still_requires_two_way_quic_and_live_dns(self):
        policy = dict(policies.blank(), name="Small", manual="example.org", threshold_kib=1)
        self.start(policy_match=policy_index.Index([policy]).match)
        peer = "198.51.100.10"
        initial = (
            struct.pack("!BIB", 0xC0, 1, 8) + bytes(10) + struct.pack("!H", 0x449E) + bytes(1182)
        )
        response = udp(True, 443, peer, b"\x40" + bytes(1023))
        with patch.object(self.observe.dns, "site", return_value="example.org"):
            self.read(udp(False, 443, peer, initial), udp(True, 443, peer, initial), response)
            self.assertFalse(self.observe.events)
            self.read(udp(False, 443, peer, b"\x40" + bytes(100)), response)
            self.assertEqual(list(self.observe.events.values()), [1024])
        self.read(response)
        self.assertFalse(self.observe.events)

    def test_denial_and_lookups_are_not_downloads(self):
        self.start(policy_match=lambda h: ("adult", "example.com"))
        self.read(
            packet(port=80, flags=2, seq=0),
            packet(port=80, data=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        )
        self.read(
            packet(port=80, reply=True, data=b"HTTP/1.1 403 Denied\r\n\r\n"),
            packet(port=80, reply=True, data=bytes(40000)),
            packet(port=80, reply=True, data=bytes(40000), seq=40001),
        )
        self.assertFalse(self.observe.events)
        self.assertFalse(self.observe.sites)

    def test_local_dns_can_label_external_udp_without_billing_dns(self):
        q = b"\x03www\x09instagram\x03com\x00\x00\x01\x00\x01"
        request = struct.pack("!6H", 47, 256, 1, 0, 0, 0) + q
        response = (
            struct.pack("!6H", 47, 0x8180, 1, 1, 0, 0)
            + q
            + struct.pack("!HHHIH4s", 0xC00C, 1, 1, 120, 4, socket.inet_aton("198.51.100.10"))
        )
        self.start(policy_match=lambda h: ("unknown", ""))
        self.assertFalse(
            self.read(udp(False, 53, "192.0.2.53", request), udp(True, 53, "192.0.2.53", response))
        )
        self.assertFalse(self.observe.events)
        self.assertFalse(self.observe.sites)
        self.assertEqual(self.observe.diagnostics["matches"], 1)
        data = self.read(
            udp(True, 443, "198.51.100.10", b"x" * 50),
            udp(True, 443, "198.51.100.10", b"x" * 50, 3),
        )
        self.assertEqual(data[(2, MAC, CLIENT, "instagram")], (0, 78))
        self.assertEqual(data[(3, MAC, CLIENT, "unknown_udp")], (0, 78))
        self.assertEqual(self.observe.diagnostics["dns_bytes"], 78)

    def test_identical_datagrams_follow_new_and_conflicting_dns_within_one_poll(self):
        with patch.object(providers, "lookup", return_value="net_aws"):
            rows = self.read(*datagrams_with_dns_changes())
        self.assertEqual(
            rows,
            {(2, MAC, CLIENT, "net_aws__udp"): (0, 156), (2, MAC, CLIENT, "instagram"): (0, 78)},
        )
        self.assertEqual(self.observe.diagnostics["dns_bytes"], 78)
        self.assertEqual(self.observe.packets, 3)

    def test_only_internet_bytes_and_hints_on_tagged_and_native_networks(self):
        self.start(router="wan", policy_match=MagicMock(return_value=("unknown", "")))
        for vlan in (None, 37):
            for client, peer in (
                (CLIENT, "192.0.2.20"),
                (CLIENT, "172.22.19.7"),
                (CLIENT, "10.1.2.3"),
                (CLIENT, "192.168.144.2"),
                ("2001:db8:1::1", "fd00:2::2"),
                ("2001:db8:1::1", "2001:db8:1::29"),
            ):
                with self.subTest(peer=peer, vlan=vlan):
                    fields = {"port": 8443, "remote": peer, "client": client, "vlan": vlan}
                    wan = ("wan", 0, socket.PACKET_OUTGOING)
                    self.assertFalse(
                        self.read(
                            packet(**fields, side=wan, flags=2, seq=0),
                            packet(**fields, side=wan, data=hello()),
                            packet(**fields, reply=True, data=bytes(5000)),
                        )
                    )
        self.assertEqual(self.observe.packets, 0)
        self.observe._policy_match.assert_not_called()
        self.assertFalse(self.observe._hints.flows)
        self.assertFalse(self.observe.sites)
        self.assertFalse(self.observe.events)
        rows = self.read(
            packet(side=wan, vlan=37, flags=2, seq=0),
            packet(side=wan, vlan=37, data=hello()),
            packet(vlan=37, reply=True, data=bytes(5000)),
        )
        self.assertEqual(rows, {(37, MAC, CLIENT, "youtube"): (80 + len(hello()), 5040)})

    def test_early_bytes_follow_only_their_own_confirmed_connection_in_this_poll(self):
        h = hello("content.steamstatic.com")

        def tcp(**fields):
            return packet(port=8443, **fields)

        rows = self.read(
            tcp(flags=2, seq=0),
            tcp(reply=True, flags=18),
            tcp(data=h[:2]),
            tcp(data=h[:2]),
            tcp(seq=3, data=h[2:]),
            tcp(reply=True, data=bytes(1024)),
            packet(port=8080, flags=2),
            tcp(mac=OTHER, flags=2),
        )
        self.assertEqual(
            rows,
            {
                (0, MAC, CLIENT, "steam"): (160 + 2 + len(h), 1104),
                (0, MAC, CLIENT, "unknown_tcp"): (40, 0),
                (0, OTHER, CLIENT, "unknown_tcp"): (40, 0),
            },
        )
        self.assertEqual(self.read(tcp(flags=2)), {(0, MAC, CLIENT, "unknown_tcp"): (40, 0)})
        self.assertEqual(
            self.read(tcp(seq=2, data=h)), {(0, MAC, CLIENT, "steam"): (40 + len(h), 0)}
        )

    def test_rapid_port_reuse_cannot_strand_or_reassign_earlier_handshake_bytes(self):
        first, second = hello("youtube.com"), hello("netflix.com")
        rows = self.read(
            packet(flags=2, seq=0),
            packet(data=first),
            packet(flags=4, reply=True),
            packet(flags=2, seq=30),
            packet(seq=31, data=second),
        )
        self.assertEqual(
            rows,
            {
                (0, MAC, CLIENT, "youtube"): (80 + len(first), 40),
                (0, MAC, CLIENT, "netflix"): (80 + len(second), 0),
            },
        )

    def test_site_transfers_match_ledger_ip_lengths_in_both_directions(self):
        request = b"GET / HTTP/1.1\r\nHost: sub.example.org\r\n\r\n"
        status = b"HTTP/1.1 200 OK\r\n\r\n"

        def http(**fields):
            return packet(port=8080, **fields)

        rows = self.read(
            http(flags=2, seq=0),
            http(data=request),
            http(reply=True, data=status),
            http(data=request),
            http(reply=True, seq=len(status) + 1, data=bytes(2048)),
        )
        amount = 40 + len(request), 2128 + len(status)
        self.assertEqual(rows[(0, MAC, CLIENT, "site")], amount)
        self.assertEqual(self.observe.sites, {((0, MAC, CLIENT), "example.org"): list(amount)})
        self.assertEqual(rows[(0, MAC, CLIENT, "proto_http")], (80 + len(request), 0))
        self.assertFalse(self.observe.events)

    def test_explicit_host_beats_unrelated_dns_and_protocol_only_has_no_app(self):
        with patch.object(self.observe.dns, "lookup", return_value="netflix"):
            self.read(packet(flags=2, seq=0), packet(data=hello("www.example.org")))
            self.assertEqual(
                self.read(packet(reply=True)), {(0, MAC, CLIENT, "proto_tls"): (0, 40)}
            )
            self.read(packet(flags=2, seq=0), packet(data=hello("192.0.2.1")))
            self.assertEqual(self.read(packet(reply=True)), {(0, MAC, CLIENT, "netflix"): (0, 40)})
        self.assertEqual(self.read(packet(reply=True)), {(0, MAC, CLIENT, "proto_tls"): (0, 40)})
        self.read(packet(flags=2, seq=0), packet(data=hello("r1.googlevideo.com")))
        self.assertEqual(
            self.read(packet(reply=True)), {(0, MAC, CLIENT, "net_google_video__tls"): (0, 40)}
        )

    def test_protocol_evidence_not_ports(self):
        peer = "198.51.100.10"
        ntp = b"\x23" + bytes(46) + b"\x01"
        stun = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + bytes(12)
        ssh = b"SSH-2.0-Example\r\n"
        rows = self.read(
            udp(False, 123, peer, ntp),
            udp(False, 123, peer, bytes(48)),
            udp(False, 3478, peer, stun),
            udp(False, 3478, peer, stun[:-1]),
            packet(port=2222, flags=2, seq=0),
            packet(port=2222, data=ssh),
            packet(port=2222, reply=True, data=bytes(1024)),
        )
        self.assertEqual(
            rows,
            {
                (2, MAC, CLIENT, "proto_ntp"): (76, 0),
                (2, MAC, CLIENT, "proto_stun"): (48, 0),
                (2, MAC, CLIENT, "unknown_udp"): (123, 0),
                (0, MAC, CLIENT, "proto_ssh"): (80 + len(ssh), 1064),
            },
        )

    def test_network_and_protocol_follow_only_their_own_connection(self):
        named = hello("www.netflix.com")
        opaque = hello("192.0.2.1")
        with patch.object(providers, "lookup", return_value="net_aws"):
            rows = self.read(
                packet(port=443, flags=2, seq=0),
                packet(port=443, reply=True, flags=18),
                packet(port=443, data=opaque),
                packet(port=443, reply=True, data=bytes(10)),
                packet(port=8443, flags=2, seq=0),
                packet(port=8443, data=named),
                packet(port=9443, flags=2),
                packet(port=9443, reply=True, flags=18),
                udp(False, 443, "198.51.100.10", bytes(50)),
            )
            self.assertEqual(
                rows,
                {
                    (0, MAC, CLIENT, "net_aws__tls"): (80 + len(opaque), 90),
                    (0, MAC, CLIENT, "netflix"): (80 + len(named), 0),
                    (0, MAC, CLIENT, "net_aws__tcp"): (40, 40),
                    (2, MAC, CLIENT, "net_aws__udp"): (78, 0),
                },
            )
            # The next interval cannot move the previous interval's SYN.
            self.assertEqual(
                self.read(packet(port=9443, seq=2, data=named)),
                {(0, MAC, CLIENT, "netflix"): (40 + len(named), 0)},
            )

    def test_protocol_and_owner_preserved_for_datagrams_and_ip_headers(self):
        peer = "198.51.100.10"
        initial = (
            struct.pack("!BIB", 0xC0, 1, 8) + bytes(10) + struct.pack("!H", 0x449E) + bytes(1182)
        )
        ntp = b"\x23" + bytes(46) + b"\x01"
        with patch.object(providers, "lookup", return_value="net_apple"):
            rows = self.read(
                udp(False, 8443, peer, initial),
                udp(True, 8443, peer, b"\x40" + bytes(100)),
                udp(False, 123, peer, ntp),
                packet(proto=50),
                packet(proto=47, reply=True),
            )
            self.assertEqual(
                rows,
                {
                    (2, MAC, CLIENT, "net_apple__quic"): (1228, 129),
                    (2, MAC, CLIENT, "net_apple__ntp"): (76, 0),
                    (0, MAC, CLIENT, "net_apple__esp"): (40, 0),
                    (0, MAC, CLIENT, "net_apple__gre"): (0, 40),
                },
            )
            with patch.object(self.observe.dns, "lookup", return_value="net_cloudfront"):
                self.assertEqual(
                    self.read(udp(False, 443, peer, initial)),
                    {(2, MAC, CLIENT, "net_cloudfront__quic"): (1228, 0)},
                )
            self.assertEqual(
                self.read(udp(True, 443, peer, b"\x40" + bytes(100))),
                {(2, MAC, CLIENT, "net_apple__quic"): (0, 129)},
            )
        self.assertEqual(classify.LABELS["net_apple__quic"], "Apple network · QUIC")
        self.assertEqual(classify.LABELS["unknown_udp"], "Unclassified · UDP")

    def test_hidden_tls_needs_fresh_unique_dns_and_a_confirmed_transfer_for_a_site(self):
        peer = "198.51.100.10"
        question = b"\x03cdn\x07example\x03org\x00\x00\x01\x00\x01"
        request = struct.pack("!6H", 9, 256, 1, 0, 0, 0) + question
        response = (
            struct.pack("!6H", 9, 0x8180, 1, 1, 0, 0)
            + question
            + struct.pack("!HHHIH4s", 0xC00C, 1, 1, 5, 4, socket.inet_aton(peer))
        )
        self.assertFalse(
            self.read(udp(False, 53, "192.0.2.53", request), udp(True, 53, "192.0.2.53", response))
        )

        def tls(**fields):
            return packet(vlan=2, remote=peer, **fields)

        rows = self.read(
            tls(flags=2, seq=0),
            tls(data=hello("192.0.2.1")),
            tls(reply=True, data=b"server"),
            tls(data=b"client"),
        )
        self.assertEqual(list(rows), [(2, MAC, CLIENT, "proto_tls")])
        self.assertFalse(self.observe.sites)
        chunk = b"\x17\x03" + bytes(100)
        self.assertEqual(
            self.read(tls(reply=True, data=chunk)), {(2, MAC, CLIENT, "site"): (0, 142)}
        )
        self.assertEqual(self.observe.sites, {((2, MAC, CLIENT), "example.org"): [0, 142]})
        self.clock.return_value += 5
        self.assertEqual(
            self.read(tls(reply=True, seq=103, data=chunk)),
            {(2, MAC, CLIENT, "proto_tls"): (0, 142)},
        )
        self.assertFalse(self.observe.sites)

    def test_hidden_tls_never_creates_a_policy_alert_or_changes_sites_midstream(self):
        self.start(policy_match=lambda name: ("adult", "example.org"))
        with patch.object(self.observe.dns, "site", return_value="example.org"):
            self.read(packet(flags=2, seq=0), packet(data=hello("192.0.2.1")))
        chunk = b"\x17\x03" + bytes(32766)
        with patch.object(self.observe.dns, "site", return_value="example.com"):
            rows = self.read(
                packet(reply=True, data=b"server"),
                packet(data=b"client"),
                packet(reply=True, data=chunk),
                packet(reply=True, data=chunk, seq=32769),
            )
        self.assertEqual(list(rows), [(0, MAC, CLIENT, "proto_tls")])
        self.assertFalse(self.observe.sites)
        self.assertFalse(self.observe.events)

    def test_ipv6_options_allow_safe_transport_inspection_without_changing_ip_bytes(self):
        client = "2001:db8:1::8"

        def options(**fields):
            frame, *rest = packet(client=client, remote="2001:db8:2::9", **fields)
            header = bytearray(frame[:54])
            length = struct.unpack_from("!H", header, 18)[0]
            struct.pack_into("!HB", header, 18, length + 16, 0)
            return bytes(header) + b"\x3c" + bytes(7) + b"\x06" + bytes(7) + frame[54:], *rest

        h = hello()
        rows = self.read(options(flags=2, seq=0), options(data=h), options(reply=True))
        self.assertEqual(rows, {(0, MAC, client, "youtube"): (152 + len(h), 76)})
        # A truncated extension cannot fabricate a TCP header or hide IP bytes.
        frame, *rest = options(reply=True)
        invalid = frame[:55] + b"\xff" + frame[56:]
        self.assertEqual(self.read((invalid, *rest)), {(0, MAC, client, "unknown"): (0, 76)})

    def test_external_dns_and_confirmed_quic_site_use_separate_ip_totals(self):
        peer = "198.51.100.10"
        resolver = "203.0.113.53"
        question = b"\x03cdn\x07example\x03org\x00\x00\x01\x00\x01"
        request = struct.pack("!6H", 9, 256, 1, 0, 0, 0) + question
        response = (
            struct.pack("!6H", 9, 0x8180, 1, 1, 0, 0)
            + question
            + struct.pack("!HHHIH4s", 0xC00C, 1, 1, 3, 4, socket.inet_aton(peer))
        )
        initial = (
            struct.pack("!BIB", 0xC0, 1, 8) + bytes(10) + struct.pack("!H", 0x449E) + bytes(1182)
        )
        rows = self.read(
            udp(False, 53, resolver, request),
            udp(True, 53, resolver, response),
            udp(False, 443, peer, initial),
            udp(True, 443, peer, initial),
            udp(False, 443, peer, b"\x40" + bytes(100)),
            udp(True, 443, peer, b"\x40" + bytes(1000)),
            udp(False, 443, peer, b"\x40" + bytes(128)),
        )
        self.assertEqual(
            rows,
            {
                (2, MAC, CLIENT, "proto_dns"): (28 + len(request), 28 + len(response)),
                (2, MAC, CLIENT, "proto_quic"): (1357, 1228),
                (2, MAC, CLIENT, "site"): (157, 1029),
            },
        )
        self.assertEqual(self.observe.sites, {((2, MAC, CLIENT), "example.org"): [157, 1029]})
        self.clock.return_value += 3
        self.assertEqual(
            self.read(udp(True, 443, peer, b"\x40" + bytes(1000))),
            {(2, MAC, CLIENT, "proto_quic"): (0, 1029)},
        )
        self.assertFalse(self.observe.sites)

    def test_capacity_truncation_stats_and_bad_framing(self):
        f, c, _, a = packet()
        with patch.object(observe, "_MAX_BUCKETS", 1):
            self.read(
                packet(),
                packet(vlan=2),
                (f, c, socket.MSG_CTRUNC, a),
                (f, [(263, 8, b"")], 0, a),
                (f[:30], c, 0, a),
                drops=5,
            )
        self.read(drops=3)
        self.assertEqual(self.observe.drops, 10)
        self.assertEqual(self.observe.unsupported, 2)
        self.assertEqual(
            self.observe.unsupported_reasons, {"short_vlan_metadata": 1, "short_header": 1}
        )
        details = self.observe.take_frame_details()
        self.assertIn("short_vlan_metadata port=lan direction=ingress vlan=unknown", details)
        self.assertIn("short_header port=lan direction=ingress vlan=no frame_bytes=30", details)
        self.assertEqual(self.observe.packets, 1)
        self.observe.close()
        self.observe._sockets[0].close.assert_called_once()
