"""Management settings use literal IPs and never change the host."""

import json
import unittest
from dataclasses import replace

from libertybridge.ipconfig import IPConfig

STATIC = IPConfig(
    mode="static",
    address="192.0.2.18",
    prefix=24,
    gateway="192.0.2.1",
    dns1="198.51.100.53",
    dns2="2001:db8::53",
)


class IPConfigTests(unittest.TestCase):
    def test_default_uses_dhcp_and_system_dns(self):
        config = IPConfig()
        self.assertEqual(config.ifupdown("net0"), "auto net0\niface net0 inet dhcp\n")
        self.assertIsNone(config.resolv_conf())
        self.assertEqual(config.nameservers, ())

    def test_static_form_and_rendering(self):
        config = IPConfig.from_form(
            {
                "mode": "static",
                "address": " 192.0.2.18 ",
                "prefix": "24",
                "gateway": "192.0.2.1",
                "dns1": "198.51.100.53",
                "dns2": "2001:0DB8:0:0:0:0:0:53",
                "action": "ipconfig",
                "csrf": "ignored",
            }
        )
        self.assertEqual(config, STATIC)
        self.assertEqual(
            config.ifupdown("net0.12"),
            "auto net0.12\n"
            "iface net0.12 inet static\n"
            "    address 192.0.2.18/24\n"
            "    gateway 192.0.2.1\n"
            "    dns-nameservers 198.51.100.53 2001:db8::53\n",
        )
        self.assertEqual(
            config.resolv_conf(), "nameserver 198.51.100.53\nnameserver 2001:db8::53\n"
        )

    def test_dhcp_ignores_stale_static_fields_and_rejects_custom_dns(self):
        fields = dict(mode="dhcp", address="192.0.2.18", prefix="24", gateway="192.0.2.1")
        self.assertEqual(IPConfig.from_form(fields), IPConfig())
        with self.assertRaises(ValueError):
            IPConfig.from_form({**fields, "dns1": "fd00::2"})

    def test_roundtrip_and_revalidation(self):
        for config in (STATIC, IPConfig(), replace(STATIC, dns1="fd00::2", dns2="")):
            self.assertEqual(IPConfig.from_json(config.to_json()), config)
        for raw in (
            "invalid",
            "[]",
            "null",
            '{"interface":"net0"}',
            '{"mode":"manual"}',
            '{"dns1":true}',
            '{"address":"192.0.2.10"}',
            json.dumps({**json.loads(STATIC.to_json()), "dns1": "192.0.2.2\nsearch example"}),
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                IPConfig.from_json(raw)

    def test_prefix_and_mode_validation(self):
        for prefix in ("", "0", "33", "-1", "/24", "+8", "24.0", "24\n", "255.255.255.0", True):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                IPConfig.from_form({"mode": "static", "address": STATIC.address, "prefix": prefix})
        for prefix in (True, 24.0, 0, None, "24"):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                replace(STATIC, prefix=prefix)
        for form in ({}, {"mode": "static", "prefix": "24"}, {"mode": "dynamic"}):
            with self.subTest(form=form), self.assertRaises(ValueError):
                IPConfig.from_form(form)

    def test_static_network_validation(self):
        for field, values in (
            ("address", ["192.0.2.0", "192.0.2.255", "2001:db8::1", "192.0.2.1/24"]),
            ("gateway", ["192.0.2.0", "192.0.2.255", "198.51.100.1", STATIC.address, "::1"]),
            ("dns1", ["192.0.2.0", "192.0.2.255", ""]),
        ):
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    replace(STATIC, **{field: value})
        link = IPConfig(mode="static", address="192.0.2.0", prefix=31, gateway="192.0.2.1")
        self.assertIn("gateway 192.0.2.1", link.ifupdown("net0"))
        host = replace(link, prefix=32, gateway="")
        self.assertNotIn("gateway", host.ifupdown("net0"))

    def test_resolvers_reject_duplicates_nonunicast_and_injected_text(self):
        with self.assertRaises(ValueError):
            replace(STATIC, dns1="fd00::a", dns2="FD00:0::A")
        for value in (
            "dns.example",
            "192.0.2.10:53",
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "169.254.0.12",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:192.0.2.5",
            "fe80::1",
            "fe80::1%net0",
            "fd00::5%net0",
            "ff02::1",
            "192.0.2.1 192.0.2.2",
            "192.0.2.1\noptions rotate",
            "192.0.2.1\n",
            "192.0.2.1\0",
            False,
            1,
            None,
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                replace(STATIC, dns1=value, dns2="")

    def test_interface_is_a_single_device_name(self):
        for name in ("", "lo", "..", "-x", "net0 net1", "net0\n", "net0;cmd", "x" * 16, 1):
            with self.subTest(name=name), self.assertRaises(ValueError):
                STATIC.ifupdown(name)
