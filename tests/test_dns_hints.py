"""Synthetic DNS bodies only. No DNS client or resolver is involved."""

import struct
import unittest
from ipaddress import ip_address
from unittest.mock import patch

from libertybridge import dns_hints
from libertybridge.dns_hints import DnsHints

CLIENT = (7, "02:00:00:00:01:01", "192.0.2.5")
RESOLVER = ip_address("192.0.2.53")
PEER = ip_address("198.51.100.9")
PORT = 51789
Q = b"\xc0\x0c"


def name(value):
    return b"".join(bytes([len(part)]) + part for part in value.split(b".")) + b"\x00"


def rr(body, kind=1, ttl=120, owner=Q, group=1):
    return owner + struct.pack("!HHIH", kind, group, ttl, len(body)) + body


def chain(*targets):
    owner = Q
    records = []
    for target in targets:
        records.append(rr(name(target), 5, owner=owner))
        owner = name(target)
    return (*records, rr(PEER.packed, owner=owner))


def message(domain=b"www.instagram.com", *, reply=False, answers=(), extra=(), kind=1, tx=123):
    flags = 0x8180 if reply else 0x0100
    header = struct.pack("!6H", tx, flags, 1, len(answers), 0, len(extra))
    return header + name(domain) + struct.pack("!HH", kind, 1) + b"".join((*answers, *extra))


class DnsTests(unittest.TestCase):
    def setUp(self):
        self.hints = DnsHints()

    def send(self, payload, reply=False, now=1, client=CLIENT, resolver=RESOLVER, port=PORT):
        self.hints.observe(client, resolver, port, payload, reply, now)

    def pair(self, domain=b"www.instagram.com", ttl=120, now=1, answers=None, **fields):
        if answers is None:
            answers = (rr(PEER.packed, ttl=ttl),)
        self.send(message(domain, **fields), now=now)
        self.send(message(domain, reply=True, answers=answers, **fields), True, now)

    def test_question_callback_before_blocked_or_unanswered_lookup(self):
        calls = []
        self.hints = DnsHints(on_query=lambda device, host: calls.append((device, host)))
        self.send(message(b"Blocked.Example"))
        self.assertEqual(calls, [(CLIENT, b"blocked.example")])
        negative = message(b"blocked.example", reply=True)
        self.send(negative[:3] + b"\x83" + negative[4:], True)
        self.send(negative, True)
        self.send(message(b"unanswered.example", kind=28))
        self.assertEqual(calls, [(CLIENT, b"blocked.example"), (CLIENT, b"unanswered.example")])
        self.assertNotIn("unanswered.example", repr(vars(self.hints)))
        self.assertEqual(self.hints.matches, 0)

    def test_other_query_types_never_create_or_displace_address_hints(self):
        calls = []
        self.hints = DnsHints(on_query=lambda _, host: calls.append(host))
        self.send(message())
        for kind in (64, 65, 16, 33):
            domain = b"_Service._TCP.Example"
            self.send(message(domain, kind=kind, extra=(rr(b"", 41, 0, b"\0", 1232),)))
            self.send(message(domain, kind=kind, reply=True, answers=(rr(PEER.packed),)), True)
        self.assertEqual(len(self.hints._pending), 1)
        self.assertFalse(self.hints._addresses)
        self.send(message(reply=True, answers=(rr(PEER.packed),)), True)
        self.assertEqual(calls, [b"www.instagram.com"] + [b"_service._tcp.example"] * 4)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 2), "instagram")
        self.assertEqual((self.hints.queries, self.hints.responses, self.hints.matches), (1, 1, 1))

    def test_callback_accepts_only_complete_bounded_ascii_questions(self):
        calls = []
        self.hints = DnsHints(on_query=lambda _, host: calls.append(host))
        limit = b".".join([b"a" * 63] * 3 + [b"b" * 61])
        request = message(limit, kind=65)
        for i in range(len(request)):
            self.send(request[:i])
        for payload in (
            request + b"x",
            message(limit + b"c"),
            message(b"\xff.example"),
            message(b"bad\n.example"),
            message(b"host\x00.example"),
            message(b"-bad.example"),
            message(kind=0),
            message(kind=41),
            message(kind=65535),
            request[:-2] + b"\0\x03",
            message(extra=(rr(b"", 41, 0, b"\0", 1232),))[:-1],
        ):
            self.send(payload)
        self.send(request)
        self.assertEqual(calls, [limit])
        self.assertFalse(self.hints._pending)
        self.assertFalse(self.hints._addresses)

    def test_multiple_answers_edns_and_client_scope(self):
        other = ip_address("198.51.100.10")
        self.pair(
            answers=(rr(PEER.packed, ttl=20), rr(other.packed, ttl=5)),
            extra=(rr(b"", 41, 0, b"\0", 1232),),
        )
        self.assertEqual(self.hints.lookup(CLIENT, other, 5), "instagram")
        self.assertEqual(self.hints.lookup(CLIENT, other, 6), "unknown")
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 6), "instagram")
        self.assertEqual((self.hints.queries, self.hints.responses, self.hints.matches), (1, 1, 1))
        for device in (
            (0, *CLIENT[1:]),
            (7, "02:00:00:00:01:02", CLIENT[2]),
            (*CLIENT[:2], "192.0.2.6"),
        ):
            self.assertEqual(self.hints.lookup(device, PEER, 6), "unknown")

    def test_aaaa_case_insensitive_question_and_compressed_alias_chain(self):
        domain = b"media.instagram.com"
        address = ip_address("2001:db8::9")
        query = message(domain, kind=28)
        self.send(query)
        # CNAME targets can be owners addressed through later pointers.
        target_offset = len(query) + len(Q) + 10
        alias = rr(b"\x04edge\xc0\x12", 5, ttl=3)
        other = rr(name(b"server.example"), 5, owner=struct.pack("!H", 0xC000 + target_offset))
        final = rr(address.packed, 28, owner=name(b"server.example"))
        self.send(message(domain.upper(), kind=28, reply=True, answers=(alias, other, final)), True)
        self.assertEqual(self.hints.lookup(CLIENT, address, 3), "instagram")
        self.assertEqual(self.hints.lookup(CLIENT, address, 4), "unknown")

    def test_transaction_and_question_must_match(self):
        answer = message(reply=True, answers=(rr(PEER.packed),))
        self.send(answer, True)
        self.send(message())
        self.send(answer, True, port=PORT + 1)
        self.send(answer, True, resolver=ip_address("192.0.2.54"))
        self.send(answer, True, client=(3, *CLIENT[1:]))
        self.send(message(b"facebook.com", reply=True, answers=(rr(PEER.packed),)), True)
        self.send(message(tx=456, reply=True, answers=(rr(PEER.packed),)), True)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 1), "unknown")
        self.send(answer, True, now=50)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 50), "unknown")
        self.send(message(), now=51)
        self.send(message(b"facebook.com"), now=52)
        self.send(answer, True, now=53)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 53), "unknown")

    def test_negative_answer_or_query_error_cannot_label_an_address(self):
        answer = message(reply=True, answers=(rr(PEER.packed),))
        malformed = message()
        self.send(malformed[:3] + b"\x01" + malformed[4:])
        self.send(answer, True)
        self.send(message())
        self.send(answer[:3] + b"\x83" + answer[4:], True)
        self.send(answer, True)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 1), "unknown")
        self.assertEqual(self.hints.queries, 1)

    def test_no_raw_name_storage_and_no_replay(self):
        value = b"transient-profile.instagram.com"
        self.send(message(value))
        self.assertNotIn("transient-profile", repr(vars(self.hints)))
        answer = message(value, reply=True, answers=(rr(PEER.packed, ttl=4),))
        self.send(answer, True)
        self.assertNotIn("transient-profile", repr(vars(self.hints)))
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 2), "instagram")
        self.send(answer, True, now=3)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 5), "unknown")

    def test_service_and_site_recheck_on_answer_conflict_and_expiry(self):
        self.hints = DnsHints(track_sites=True)
        self.pair(ttl=20)
        for now in (1, 2):
            self.assertEqual(self.hints.site(CLIENT, PEER.packed, now), "instagram.com")
            self.assertEqual(self.hints.transfer(CLIENT, PEER, now, 64), "instagram")
        self.pair(b"example.org", ttl=3, now=3)
        for now in (3, 5.99):
            self.assertEqual(self.hints.transfer(CLIENT, PEER, now, 128), "unknown")
            self.assertEqual(self.hints.site(CLIENT, PEER, now), "")
        self.assertEqual(self.hints.site(CLIENT, PEER, 6), "instagram.com")
        self.assertEqual(self.hints.transfer(CLIENT, PEER, 6, 32), "instagram")
        self.assertEqual(self.hints.transfer(CLIENT, PEER, 6, 64, previous="unknown"), "unknown")
        self.assertEqual(self.hints.matched_bytes, 160)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 21), "unknown")
        self.assertEqual(self.hints.site(CLIENT, PEER, 21), "")
        self.assertFalse(self.hints._addresses)

    def test_shared_site_and_shared_service_resolve_independently(self):
        self.hints = DnsHints(track_sites=True)
        with patch.object(dns_hints.domain_names, "registrable", return_value="shared.example"):
            self.pair(ttl=8)
            self.pair(b"www.facebook.com", ttl=5, now=2)
        self.assertEqual(self.hints.site(CLIENT, PEER, 3), "shared.example")
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 3), "unknown")
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 7), "instagram")
        with patch.object(dns_hints.domain_names, "registrable", return_value="second.example"):
            self.pair(b"another.instagram.com", ttl=5, now=8)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 8), "instagram")
        self.assertEqual(self.hints.site(CLIENT, PEER, 8), "")
        self.assertEqual(self.hints.site(CLIENT, PEER, 9), "second.example")
        self.hints.clear()
        self.assertEqual(self.hints.site(CLIENT, PEER, 9), "")

    def test_shared_ip_unknown_and_conflicting_labels(self):
        self.pair()
        self.pair(b"another.instagram.com", now=2)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 2), "instagram")
        self.pair(b"example.org", ttl=5, now=3)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 7), "unknown")
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 8), "instagram")
        self.pair(b"www.facebook.com", now=9)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 10), "unknown")
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 125), "facebook")

    def test_never_follow_ambiguous_alias_or_unrelated_owner(self):
        a = rr(PEER.packed)
        cname = rr(name(b"facebook.com"), 5)
        for records in (
            (rr(PEER.packed, owner=name(b"other.example")),),
            (rr(PEER.packed, ttl=0),),
            (rr(PEER.packed, ttl=2**31),),
            (rr(PEER.packed, kind=28),),
            (rr(PEER.packed, group=3),),
            (cname, rr(PEER.packed, owner=name(b"facebook.com"))),
            (cname, a),
            (rr(Q, 5), a),
            (cname, cname, rr(PEER.packed, owner=name(b"facebook.com"))),
        ):
            self.pair(answers=records)
            self.assertEqual(self.hints.lookup(CLIENT, PEER, 1), "unknown")
        self.pair(answers=(), extra=(a,))
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 1), "unknown")

    def test_bad_framing_or_truncation_leaves_cache_untouched(self):
        response = message(reply=True, answers=(rr(PEER.packed),))
        self.send(message())
        for i in range(len(response)):
            self.send(response[:i], True)
        for payload in (
            response + b"\x00",
            response[:2] + b"\x83" + response[3:],
            response[:12] + Q + response[14:],
            bytes(5000),
            None,
            message(reply=True, answers=(rr(PEER.packed, owner=b"\xc0\x01"),)),
            message(reply=True, answers=(rr(PEER.packed, owner=b"\xff\xff"),)),
        ):
            self.send(payload, True)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 1), "unknown")
        self.assertEqual(self.hints.matches, 0)

    def test_capacity_age_bounds_and_clear(self):
        with (
            patch.object(dns_hints, "_MAX_PENDING", 2),
            patch.object(dns_hints, "_MAX_ADDRESSES", 2),
        ):
            for n in range(20):
                self.send(message(tx=n))
            self.assertEqual(len(self.hints._pending), 2)
            peers = [ip_address(f"198.51.100.{n + 1}") for n in range(10)]
            self.pair(answers=[rr(ip.packed, ttl=7000) for ip in peers])
            self.assertEqual(len(self.hints._addresses), 2)
            self.assertEqual(self.hints.lookup(CLIENT, peers[-1], 2), "instagram")
            self.hints.expire(400)
            self.assertFalse(self.hints._pending)
            self.assertFalse(self.hints._addresses)
            self.pair(now=401)
            self.hints.clear()
            self.assertEqual(self.hints.lookup(CLIENT, PEER, 402), "unknown")

    def test_tcp_cannot_complete_a_udp_transaction(self):
        response = message(reply=True, answers=(rr(PEER.packed),))
        self.send(message())
        self.hints.observe(CLIENT, RESOLVER, PORT, response, True, 2, transport=6)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 2), "unknown")
        self.send(response, True, 3)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 3), "instagram")

    def test_shared_delivery_does_not_override_specific_alias(self):
        edge = b"edge.cloudfront.net"
        self.pair(b"media.netflix.com", answers=chain(edge))
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 2), "netflix")
        self.hints.clear()
        self.pair(edge)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 2), "net_cloudfront")

    def test_alias_chain_requires_agreement_at_the_strongest_level(self):
        aws = b"edge.cloudfront.net"
        akamai = b"video.akamaized.net"
        for domain, aliases, expected in (
            (b"cdn.example", (aws,), "net_cloudfront"),
            (b"cdn.example", (akamai, b"other.akamaihd.net"), "net_akamai"),
            (b"cdn.example", (aws, akamai), "unknown"),
            (aws, (akamai,), "unknown"),
            (b"cdn.example", (aws, b"media.netflix.com", akamai), "netflix"),
            (b"cdn.example", (b"media.netflix.com", aws, b"video.youtube.com"), "unknown"),
        ):
            with self.subTest(domain=domain, aliases=aliases):
                self.hints.clear()
                self.pair(domain, answers=chain(*aliases))
                self.assertEqual(self.hints.lookup(CLIENT, PEER, 2), expected)

    def test_only_reachable_aliases_count_and_expire_with_the_shortest_ttl(self):
        edge = name(b"transient.cloudfront.net")
        final = name(b"server.example")
        address = ip_address("2001:db8::9")
        self.pair(
            b"cdn.example",
            kind=28,
            answers=(
                rr(edge, 5),
                rr(final, 5, ttl=3, owner=edge),
                rr(address.packed, 28, owner=final),
                rr(name(b"foreign.akamaized.net"), 5, owner=name(b"unrelated.example")),
            ),
        )
        self.assertEqual(self.hints.lookup(CLIENT, address, 3), "net_cloudfront")
        self.assertNotIn("transient", repr(vars(self.hints)))
        self.assertEqual(self.hints.lookup(CLIENT, address, 4), "unknown")
        self.pair(b"cdn.example", now=5, answers=(rr(edge, 5, ttl=0), rr(PEER.packed, owner=edge)))
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 5), "unknown")

    def test_shared_delivery_on_a_different_question_is_still_ambiguous(self):
        self.pair(b"cdn.example", answers=chain(b"shared.cloudfront.net"))
        self.pair(b"media.netflix.com", ttl=2, now=2)
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 3), "unknown")
        self.assertEqual(self.hints.lookup(CLIENT, PEER, 4), "net_cloudfront")

    def test_active_transfer_can_lose_a_hint_but_not_change_to_another_service(self):
        self.pair(ttl=2)
        service = self.hints.transfer(CLIENT, PEER, 1, 100)
        self.assertEqual(service, "instagram")
        self.pair(b"www.netflix.com", now=4)
        service = self.hints.transfer(CLIENT, PEER, 4, 200, previous=service)
        self.assertEqual(service, "unknown")
        self.assertEqual(self.hints.transfer(CLIENT, PEER, 5, 20, previous=service), "unknown")
        self.assertEqual(self.hints.transfer(CLIENT, PEER, 5, 50), "netflix")
        self.assertEqual(self.hints.matched_bytes, 150)
