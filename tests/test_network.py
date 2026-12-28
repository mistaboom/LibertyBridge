import unittest

from libertybridge.network import canonical_mac, canonical_network, evaluate


class AddressTests(unittest.TestCase):
    def test_mac_normalization(self):
        for mac in ("02-ab-cd-00-00-01", "02:ab:CD:00:00:01", "02abcd000001"):
            with self.subTest(mac=mac):
                self.assertEqual(canonical_mac(mac), "02:AB:CD:00:00:01")
        self.assertEqual(canonical_mac("00:00:00:00:00:01"), "00:00:00:00:00:01")

    def test_invalid_macs(self):
        for mac in (
            "00:00:00:00:00:00",
            "FF:FF:FF:FF:FF:FF",
            "01:00:5E:00:00:01",
            "02:00:00:00:00",
            "02:00:00-00:00:01",
            "02:00:00:00:00:0G",
            None,
        ):
            with self.subTest(mac=mac), self.assertRaises(ValueError):
                canonical_mac(mac)

    def test_explicit_lan_prefixes(self):
        for network in ("10.20.0.0/16", "192.0.2.0/24", "fd00:1::/48", "fe80::/64"):
            with self.subTest(network=network):
                self.assertEqual(canonical_network(network), network)
        self.assertEqual(canonical_network("2001:0DB8:0001::/64"), "2001:db8:1::/64")

    def test_invalid_or_overbroad_prefixes(self):
        for network in (
            "*",
            "0.0.0.0/0",
            "::/0",
            "192.168.1.1/24",
            "192.168.1.0/255.255.255.0",
            "192.168.1.1",
            "8.0.0.0/8",
            "2001:db8::/32",
            "127.0.0.1/32",
            "::1/128",
            "::ffff:127.0.0.1/128",
            "224.0.0.0/24",
            "ff02::/64",
            "fe80::%eth0/64",
            None,
        ):
            with self.subTest(network=network), self.assertRaises(ValueError):
                canonical_network(network)


class PreviewTests(unittest.TestCase):
    networks = ["192.168.1.0/24", "2001:db8:1::/64"]
    external = "203.0.113.5"

    def test_local_survives_pause_and_accounting_failure(self):
        for peer in ("192.168.1.5", "2001:db8:1::5"):
            with self.subTest(peer=peer):
                self.assertEqual(
                    evaluate(peer, networks=self.networks, paused=True, healthy=False),
                    "local",
                )

    def test_other_networks_have_no_implied_access(self):
        for peer in ("192.168.2.5", "10.0.0.1", "fd00::1", "2001:db8:2::5"):
            with self.subTest(peer=peer):
                self.assertEqual(evaluate(peer, networks=self.networks), "blocked")

    def test_external_ipv6_closed_until_metered(self):
        for infra in (False, True):
            self.assertEqual(
                evaluate(
                    "2001:db8:2::5",
                    networks=self.networks,
                    approved=True,
                    bytes_left=None,
                    infrastructure=infra,
                ),
                "blocked",
            )

    def test_infrastructure_skips_crew_quota_but_requires_healthy_accounting(self):
        self.assertEqual(
            evaluate(self.external, networks=[], infrastructure=True),
            "infrastructure",
        )
        self.assertEqual(
            evaluate(self.external, networks=[], infrastructure=True, healthy=False),
            "fault",
        )
        self.assertEqual(
            evaluate("192.168.1.5", networks=self.networks, infrastructure=True, healthy=False),
            "local",
        )

    def test_external_decisions(self):
        for options, expected in (
            ({"bytes_left": None}, "blocked"),
            ({"approved": True, "paused": True, "bytes_left": None}, "paused"),
            ({"approved": True, "paused": True}, "paused"),
            ({"approved": True}, "exhausted"),
            ({"approved": True, "bytes_left": -1}, "exhausted"),
            ({"approved": True, "bytes_left": 1}, "allowed"),
            ({"approved": True, "bytes_left": None}, "allowed"),
            ({"approved": True, "bytes_left": None, "healthy": False}, "fault"),
            ({"approved": True, "bytes_left": True}, "fault"),
            ({"approved": "false", "bytes_left": None}, "blocked"),
        ):
            with self.subTest(options=options):
                decision = evaluate(self.external, networks=self.networks, **options)
                self.assertEqual(decision, expected)

    def test_unknown_peer_or_invalid_config_fails_closed(self):
        for peer in (None, "", "host.example", "0.0.0.0", "::", 123, "127.0.0.1"):
            with self.subTest(peer=peer):
                self.assertEqual(
                    evaluate(peer, networks=self.networks, approved=True, bytes_left=None),
                    "fault",
                )
        self.assertEqual(
            evaluate("192.168.1.5", networks=self.networks + ["::/0"]),
            "fault",
        )
        self.assertEqual(
            evaluate(self.external, networks="", approved=True, bytes_left=None),
            "fault",
        )
