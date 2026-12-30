"""Catalog lifecycle tests with synthetic reserved names and no network."""

import gzip
import io
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

from libertybridge import catalog, policy_data, policy_domains, policy_feeds
from libertybridge import catalog_update as updater


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(policy_feeds, "REQUEST", self.directory / "feeds.json"))
        self.path = self.directory / catalog.INDEX
        self.now = datetime.now(UTC)
        self.enterContext(patch.object(policy_data, "COUNTS", {"adult": 10, "gambling": 10}))
        self.enterContext(
            patch.object(updater, "parse_suffixes", return_value=({b"test"}, set(), set()))
        )
        self.feeds = {"psl": b"suffixes"}
        for category in ("a", "g"):
            for feed in ("sw_", "hz_"):
                self.feeds[feed + category] = (
                    b"".join(f"{category}{i}.test\n".encode() for i in range(10))
                    + (feed[:2] + category + ".test\n").encode()
                )

    def run_update(self, days=0):
        return updater.update(
            self.directory, self.feeds.__getitem__, self.now + timedelta(days=days)
        )

    def test_initial_install_weekly_skip_and_live_reload(self):
        self.assertEqual(catalog.status(self.directory)["source"], "bundled")
        index = catalog.Index(self.directory)
        self.assertTrue(self.run_update())
        index.refresh()
        self.assertEqual(index.match(b"cdn.a0.test"), ("adult", "a0.test"))
        self.assertEqual(index.match(b"swa.test"), ("unknown", ""))
        # A single-list match remains available to less restrictive policies.
        individual = policy_feeds.read(updater.LIVE["sw_a"], self.directory)
        self.assertIn(policy_domains._digest(b"swa.test"), bytes(individual["data"]))
        self.assertEqual(individual["updated"], self.now.isoformat())
        self.assertFalse(individual["failed"])
        self.assertEqual(index.match(b"g1.test"), ("gambling", "g1.test"))
        fetch = Mock()
        self.assertTrue(updater.update(self.directory, fetch, self.now + timedelta(days=6)))
        fetch.assert_not_called()
        for key in ("sw_a", "hz_a"):
            self.feeds[key] = self.feeds[key].replace(b"a0.test", b"new.test")
        self.assertTrue(self.run_update(7))
        index.refresh()
        self.assertEqual(index.match(b"a0.test"), ("unknown", ""))
        self.assertEqual(index.match(b"new.test"), ("adult", "new.test"))
        self.assertFalse(catalog.status(self.directory)["failed"])

    def test_corrupt_snapshot_keeps_running_copy_and_can_recover(self):
        self.assertTrue(self.run_update())
        index = catalog.Index(self.directory)
        damaged = self.path.read_bytes()[:-1] + b"\xfe"
        updater._write(self.path, damaged)
        with self.assertLogs(level="WARNING"):
            index.refresh()
        self.assertEqual(index.match(b"g3.test")[0], "gambling")
        self.assertTrue(catalog.status(self.directory)["failed"])
        self.assertEqual(catalog.status(self.directory)["source"], "bundled")
        self.assertTrue(self.run_update(1))
        self.assertFalse(catalog.status(self.directory)["failed"])

    def test_failure_keeps_prior_snapshot_and_retries_next_day(self):
        self.assertTrue(self.run_update())
        prior = self.path.read_bytes()
        self.assertFalse(
            updater.update(
                self.directory, Mock(side_effect=TimeoutError), self.now + timedelta(days=7)
            )
        )
        self.assertTrue(catalog.status(self.directory)["failed"])
        for replacement in (
            b"",
            b"g1.test\n",
            self.feeds["hz_g"].replace(b"g1.test\ng2.test", b"other.test"),
        ):
            with patch.dict(self.feeds, hz_g=replacement):
                self.assertFalse(self.run_update(8))
            self.assertEqual(self.path.read_bytes(), prior)
        self.assertTrue(self.run_update(9))
        self.assertFalse(catalog.status(self.directory)["failed"])

    def test_offline_seed_is_immediately_eligible_for_refresh(self):
        self.path.write_bytes(updater.build(self.feeds.__getitem__, "seed", self.now))
        self.assertEqual(catalog.status(self.directory)["source"], "seed")
        self.assertTrue(self.run_update())
        self.assertEqual(catalog.status(self.directory)["source"], "online")

    def test_limited_compressed_download_and_no_redirects(self):
        def read(data, url, headers):
            stream = io.BytesIO(data)
            stream.headers = headers
            stream.geturl = lambda: url
            stream.status = 200
            with patch.object(updater.urllib.request, "build_opener") as opener:
                opener.return_value.open.return_value = stream
                return updater.download("sw_g")

        url = updater.LIVE["sw_g"]
        headers = {"Content-Encoding": "gzip"}
        self.assertEqual(read(gzip.compress(b"domain.test"), url, headers), b"domain.test")
        with patch.object(updater, "_MAX_FEED", 128), self.assertRaises(ValueError):
            read(gzip.compress(b"x" * 500), url, headers)
        with self.assertRaises(ValueError):
            read(b"domain.test", "https://other.test", {})
        with self.assertRaises(ValueError):
            read(b"domain.test", url, {"Content-Length": "20"})
        with self.assertRaises(ValueError):
            updater._NoRedirect().redirect_request()


if __name__ == "__main__":
    unittest.main()
