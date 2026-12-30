"""Offline network estimates from public address intervals and synthetic feeds."""

import gzip
import unittest
from ipaddress import IPv4Address, IPv6Address, ip_address
from unittest.mock import patch

from libertybridge import provider_data, providers
from tools import update_providers


class ProviderTests(unittest.TestCase):
    def test_lookup_public_examples_without_connections(self):
        examples = {
            "8.8.8.8": "net_google",
            "1.1.1.1": "net_cloudflare",
            "17.253.144.10": "net_apple",
            "13.107.42.14": "net_microsoft",
            "157.240.14.35": "net_meta",
            "54.239.28.85": "net_aws",
            "9.9.9.9": "net_quad9",
            "208.67.222.222": "net_opendns",
            "185.15.59.224": "net_wikimedia",
            "207.241.224.2": "net_archive",
            "2606:4700:4700::1111": "net_cloudflare",
            "2001:4860:4860::8888": "net_google",
            "2620:fe::fe": "net_quad9",
            "2620:119:35::35": "net_opendns",
        }
        for address, key in examples.items():
            self.assertEqual(providers.lookup(ip_address(address)), key)
            self.assertIn("network", providers.LABELS[key])

    def test_no_guessing_for_missing_or_invalid_addresses(self):
        for address in (
            "10.1.1.1",
            "192.0.2.1",
            "203.0.113.90",
            "::",
            "::ffff:8.8.8.8",
            "2001:db8::1",
            "fe80::1",
            "fd00::1",
            "ff02::1",
        ):
            self.assertEqual(providers.lookup(ip_address(address)), "unknown")
        self.assertEqual(providers.lookup("not an IP object"), "unknown")

    def test_snapshot_matches_reviewed_origins(self):
        expected = {
            f"net_{key}": (f"{name} network", asns)
            for key, (name, _, asns) in update_providers._ORIGINS.items()
        }
        self.assertEqual(provider_data.ORIGINS, expected)
        observed = set(providers._index(4)[2]) | set(providers._index(6)[2])
        self.assertEqual(observed, expected.keys())

    def test_snapshot_boundaries_and_holes(self):
        self.assertRegex(provider_data.SOURCE_SHA256, "^[0-9a-f]{64}$")
        self.assertTrue(all(key.startswith("net_") for key in providers.LABELS))
        for version, cls in ((4, IPv4Address), (6, IPv6Address)):
            starts, ends, keys = providers._index(version)
            self.assertTrue(starts)
            previous = -1
            for start, end, key in zip(starts, ends, keys, strict=True):
                self.assertLess(previous, start)
                self.assertLessEqual(start, end)
                self.assertEqual(providers.lookup(cls(start)), key)
                self.assertEqual(providers.lookup(cls(end)), key)
                if previous < start - 1:
                    self.assertEqual(providers.lookup(cls(start - 1)), "unknown")
                previous = end


class SourceTests(unittest.TestCase):
    sample = (
        b"8.8.8.0\t8.8.8.255\t12345\tUS\tFixture Network\n"
        b"2001:4860::\t2001:4860::ffff\t12345\tUS\tFixture Network\n"
    )

    def setUp(self):
        self.enterContext(
            patch.object(
                update_providers, "_ORIGINS", {"fixture": ("Fixture", "fixture network", (12345,))}
            )
        )

    def test_deterministic_snapshot(self):
        raw = gzip.compress(self.sample, mtime=1_700_000_000)
        text, stamp = update_providers.render(raw)
        self.assertEqual(text, update_providers.render(raw)[0])
        self.assertIn(stamp.isoformat(), text)
        self.assertIn('"net_fixture"', text)

    def test_invalid_snapshot_refused(self):
        for raw in (
            self.sample + self.sample,
            self.sample.replace(b"Fixture Network", b"New Owner"),
            self.sample.replace(b"Fixture Network", b"Fixture Network - New Owner"),
            self.sample.replace(b"8.8.8.", b"10.0.0."),
            self.sample.partition(b"\n")[0],
            b"bad row",
        ):
            with self.assertRaises(ValueError):
                update_providers.render(gzip.compress(raw, mtime=1_700_000_000))

    def test_reject_duplicate_origin_assignment(self):
        update_providers._ORIGINS["other"] = ("Other", "fixture network", (12345,))
        with self.assertRaisesRegex(ValueError, "two networks"):
            update_providers.render(gzip.compress(self.sample, mtime=1_700_000_000))
