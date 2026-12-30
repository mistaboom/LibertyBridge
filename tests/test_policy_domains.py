"""Synthetic policy fixtures only. Never request any listed domain."""

import unittest
from unittest.mock import patch

from libertybridge import catalog_build as build, policy_data, policy_domains as policy
from tools import update_policy_domains as update


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.suffixes = ({b"test", b"uk", b"co.uk"}, {b"wild.test"}, {b"hosting.test"})
        self.adult = b"alpha.test"
        self.gambling = b"bravo.co.uk"
        self.conflict = b"ambiguous.test"
        data, self.counts = build._pack(
            (
                {self.adult, self.conflict, b"example.reddit.com", b"reddit.com"},
                {self.gambling, self.conflict},
            )
        )
        self.enterContext(patch.object(policy, "_snapshot", return_value=data))

    def test_only_complete_names_and_only_the_listed_suffix_returned(self):
        self.assertEqual(policy.lookup(self.adult), "adult")
        self.assertEqual(policy.match(b"child.billing.Alpha.TEST."), ("adult", "alpha.test"))
        self.assertEqual(policy.match(b"www.BRAVO.co.uk."), ("gambling", "bravo.co.uk"))
        self.assertEqual(policy.match(b"x." * 64 + self.adult), ("adult", "alpha.test"))
        self.assertEqual(policy.lookup(b"sex-gambling.test"), "unknown")

    def test_conflicts_shared_platforms_and_bad_inputs_have_no_result(self):
        for host in (
            b"example.reddit.com",
            b"reddit.com",
            b"child.example.reddit.com",
            b"sub.ambiguous.test",
            self.conflict,
            b"alpha.test.other",
            b"fake-alpha.test",
            b"alpha.test:443",
            b"alpha.test..",
            b"alpha..test",
            b"bad@alpha.test",
            b"x\0.alpha.test",
            b"a." * 126 + self.adult,
            b"a" * 64 + b".alpha.test",
            b"-invalid.alpha.test",
            b"\xff.alpha.test",
            b"192.0.2.1",
            b"2001:db8::1",
            None,
            "",
            bytearray(self.adult),
        ):
            self.assertEqual(policy.match(host), ("unknown", ""))
        self.assertEqual(self.counts, {"adult": 3, "gambling": 1})

    def test_generator_two_exact_lists_only(self):
        primary = b"""# Comment
alpha.test
bravo.co.uk
one-source.test
*.wild.test
host.hosting.test
tenant.wild.test
co.uk
0.0.0.0 some.test
URL://some.test/path
sub.another.test
"""
        secondary = primary.replace(b"one-source.test", b"other.test")
        self.assertEqual(
            build._agreement(primary, secondary, self.suffixes), {self.adult, self.gambling}
        )
        for item in (
            b"cloudfront.net",
            b"sub.google.com",
            b"reddit.com",
            b"workers.dev",
            b"blogspot.com",
            b"cloudflare.com",
            b"discord.com",
            b"telegram.org",
        ):
            self.assertFalse(
                build._eligible(item, ({b"com", b"net", b"dev", b"org"}, set(), set()))
            )

    def test_digest_collision_refused(self):
        with patch.object(policy, "_digest", return_value=b"x" * (policy._WIDTH - 1)):
            with self.assertRaises(ValueError):
                build._pack(({self.adult}, {self.gambling}))


class OfflineSnapshotTests(unittest.TestCase):
    def test_snapshot_sorted_distinct_and_complete(self):
        data = policy._snapshot()
        counts = dict.fromkeys(policy._CATEGORIES, 0)
        last = b""
        self.assertEqual(len(data), sum(policy_data.COUNTS.values()) * policy._WIDTH)
        for offset in range(0, len(data), policy._WIDTH):
            row = data[offset : offset + policy._WIDTH]
            self.assertGreater(row[:-1], last)
            last = row[:-1]
            counts[policy._CATEGORIES[row[-1]]] += 1
        self.assertEqual(counts, policy_data.COUNTS)
        self.assertGreater(counts["adult"], 50000)
        self.assertGreater(counts["gambling"], 2000)
        self.assertEqual(set(policy_data.SOURCE_SHA256), set(update.FEEDS))
        self.assertTrue(all(len(v) == 64 for v in policy_data.SOURCE_SHA256.values()))

    def test_shared_platforms_absent(self):
        data = policy._snapshot()
        for host in policy._SHARED:
            self.assertFalse(policy._find(data, host))
