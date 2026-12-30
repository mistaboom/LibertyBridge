"""Read legacy two-list snapshots without contacting or rebuilding any source."""

import hashlib
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

from libertybridge import catalog, catalog_build, policy_data, policy_domains, policy_feeds
from libertybridge import catalog_update as updater


class LegacyCatalogTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(policy_feeds, "REQUEST", self.directory / "feeds.json"))
        self.path = self.directory / catalog.INDEX
        self.now = datetime.now(UTC)
        self.data, counts = catalog_build._pack(({b"one.test"}, {b"two.test"}))
        self.enterContext(patch.object(policy_data, "COUNTS", counts))
        self.header = dict(
            format=1,
            source="online",
            updated=self.now.isoformat(),
            counts=counts,
            sha256=hashlib.sha256(self.data).hexdigest(),
        )

    def snapshot(self, **changes):
        return json.dumps(self.header | changes).encode("ascii") + b"\n" + self.data

    def test_previous_seed_and_online_catalogs_remain_readable(self):
        for source in ("seed", "online"):
            with self.subTest(source=source):
                blob = self.snapshot(source=source)
                policy_feeds._write(self.path, blob)
                info, data = catalog.read(self.directory)
                self.assertEqual(info["source"], source)
                self.assertEqual(policy_domains.match(b"cdn.one.test", data), ("adult", "one.test"))
                self.assertEqual(policy_domains.match(b"two.test", data), ("gambling", "two.test"))
                self.assertEqual(policy_domains.match(b"other.test", data), ("unknown", ""))
                # The URL worker owns only individual caches. Empty requests
                # cannot overwrite an older snapshot or queue a default source.
                policy_feeds.request([])
                fetch = Mock()
                self.assertTrue(updater.update(self.directory, fetch, self.now))
                fetch.assert_not_called()
                self.assertEqual(self.path.read_bytes(), blob)

    def test_incomplete_or_unknown_snapshots_are_rejected(self):
        for blob in (
            self.snapshot()[:-1],
            self.snapshot()[:-1] + b"\xfe",
            self.snapshot(format=2),
            self.snapshot(source="unknown"),
            self.snapshot(updated="2026-01-01"),
            self.snapshot(counts={"adult": 1}),
            self.snapshot(counts={"adult": 0, "gambling": 2}),
        ):
            with self.assertRaises(ValueError):
                catalog.decode(blob)


if __name__ == "__main__":
    unittest.main()
