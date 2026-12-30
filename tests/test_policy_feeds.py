"""Offline exercises for independent HTTPS sources and isolated catalog caches."""

import gzip
import io
import json
import socket
import ssl
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from libertybridge import catalog_update as updater
from libertybridge import policy_domains
from libertybridge import policy_feeds as feeds

URL = "https://lists.example.org/games.txt"
SECOND = "https://lists.example.org/adult.txt"
SUFFIXES = ({b"test", b"com", b"co.test"}, set(), {b"shared.test"})


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = datetime.now(UTC)
        self.enterContext(patch.object(feeds, "REQUEST", self.directory / "feeds.json"))
        self.enterContext(patch.object(updater.domain_names, "_public", return_value=SUFFIXES))

    def update(self, fetch, days=0):
        return updater.update(self.directory, fetch=fetch, now=self.now + timedelta(days=days))

    def test_validation_without_lookups(self):
        with patch.object(socket, "getaddrinfo") as resolve:
            self.assertEqual(feeds.validate_url("HTTPS://LISTS.EXAMPLE.ORG:443/games.txt"), URL)
            for url in (
                "http://lists.example.org/games.txt",
                "https://localhost/feed",
                "https://[::1]/data",
                "https://127.0.0.1/data",
                "https://host.local/feed",
                "https://127.1/",
                "https://lists.example.org:8443/data",
                URL + "#part",
                URL + "?format=text",
                "https://user@lists.example.org/games.txt",
                URL + "\nother",
                URL + "\\",
                URL + "x" * 1024,
            ):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    feeds.validate_url(url)
            resolve.assert_not_called()

    def test_redirects_lengths_and_gzip_are_checked_for_all_downloads(self):
        def fetch(blob, status=200, **headers):
            stream = io.BytesIO(blob)
            stream.status = status
            stream.headers = {"Content-Encoding": "gzip", **headers}
            with patch.object(updater, "_PublicHTTPS") as client:
                client.return_value.getresponse.return_value = stream
                result = updater.download_url(URL)
                client.return_value.request.assert_called_once_with(
                    "GET", "/games.txt", headers={"Accept-Encoding": "gzip"}
                )
                return result

        self.assertEqual(fetch(gzip.compress(b"one.test")), b"one.test")
        with self.assertRaises(ValueError):
            fetch(b"", 302)
        with self.assertRaises(ValueError):
            fetch(gzip.compress(b"one.test"), **{"Content-Length": "4"})
        with self.assertRaises(ValueError):
            fetch(b"one.test", **{"Content-Encoding": "br"})
        with patch.object(updater, "_MAX_FEED", 64):
            with self.assertRaises(ValueError):
                fetch(gzip.compress(b"b" * 1024))
            with self.assertRaises(ValueError):
                fetch(b"x" * 65, **{"Content-Encoding": "identity"})

    def test_resolver_checks_every_answer_and_connects_only_to_pinned_endpoint(self):
        client = updater._PublicHTTPS("lists.example.org", timeout=10)
        self.assertTrue(client._context.check_hostname)
        self.assertEqual(client._context.verify_mode, ssl.CERT_REQUIRED)
        endpoint = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        with (
            patch.object(socket, "getaddrinfo") as resolve,
            patch.object(socket, "socket") as create,
            patch.object(client, "_context") as context,
        ):
            for address in (
                "127.0.0.1",
                "192.168.1.1",
                "169.254.169.254",
                "::1",
                "ff02::1",
                "::ffff:127.0.0.1",
                "2002:7f00:0001::1",
                "64:ff9b::7f00:1",
                "100.64.0.1",
                "224.1.1.1",
            ):
                resolve.return_value = [endpoint, (*endpoint[:4], (address, 443))]
                with self.subTest(address=address), self.assertRaises(ValueError):
                    client.connect()
            create.assert_not_called()
            resolve.reset_mock()
            resolve.return_value = [endpoint]
            sock = MagicMock()
            create.return_value.__enter__.return_value = sock
            client.connect()
            resolve.assert_called_once_with("lists.example.org.", 443, type=socket.SOCK_STREAM)
            sock.connect.assert_called_once_with(endpoint[-1])
            context.wrap_socket.assert_called_once_with(sock, server_hostname="lists.example.org")

    def test_supported_formats_canonicalization_and_domain_limits(self):
        raw = b"""
            # plain, hosts and simple domain rules
            alpha.test
            ALPHA.test.
            0.0.0.0 beta.test # comment
            127.0.0.1 gamma.test
            ||delta.co.test^
            ||ads.shared.test^
            ||ad.test^$script
            @@||exception.test^
            ad.server.test
            invalid
            co.test
            192.0.2.1 device.test
            youtube.com
        """
        expected = [b"alpha.test", b"beta.test", b"gamma.test", b"delta.co.test"]
        self.assertEqual(
            feeds.compile_feed(raw, SUFFIXES),
            b"".join(sorted(policy_domains._digest(name) for name in expected)),
        )
        with patch.object(feeds, "MAX_DOMAINS", 3), self.assertRaises(ValueError):
            feeds.compile_feed(raw, SUFFIXES)
        with self.assertRaises(ValueError):
            feeds.compile_feed(b"# empty list", SUFFIXES)

    def test_manifest_deduplication_expiring_previews_and_cache_cleanup(self):
        feeds.request([URL, URL], [URL, SECOND])
        first = feeds.REQUEST.stat()
        self.assertEqual(first.st_mode & 0o777, 0o640)
        feeds.request([URL], [SECOND])
        self.assertEqual(feeds.REQUEST.stat().st_ino, first.st_ino)
        self.assertEqual(feeds.requested(self.now), [URL, SECOND])
        fetch = Mock(return_value=b"one.test\n")
        self.assertTrue(self.update(fetch))
        self.assertEqual(fetch.call_count, 2)
        held = feeds.read(SECOND, self.directory)["data"]
        self.assertTrue(held.readonly)
        self.assertTrue(self.update(fetch, 2))
        self.assertEqual(fetch.call_count, 2)
        self.assertFalse(feeds.read(SECOND, self.directory)["data"])
        self.assertEqual(held, policy_domains._digest(b"one.test"))
        feeds.request([])
        self.assertTrue(self.update(fetch, 3))
        self.assertFalse(feeds.read(URL, self.directory)["data"])
        self.assertTrue(feeds.REQUEST.is_file())

    def test_missing_manifest_keeps_caches_until_explicitly_cleared(self):
        fetch = Mock()
        data = feeds.compile_feed(b"one.test", SUFFIXES)
        feeds.publish(URL, data, self.directory, self.now)
        feeds.mark_failed(URL, self.directory, self.now)
        self.assertTrue(self.update(fetch, 8))
        self.assertEqual(feeds.read(URL, self.directory)["data"], data)
        self.assertTrue(feeds.read(URL, self.directory)["failed"])
        self.assertFalse(feeds.REQUEST.exists())

        feeds.request([])
        self.assertEqual(feeds.requested(self.now), [])
        self.assertTrue(self.update(fetch, 9))
        self.assertFalse(feeds.read(URL, self.directory)["data"])
        self.assertFalse(feeds.read(URL, self.directory)["failed"])
        fetch.assert_not_called()

    def test_saved_and_preview_limits_allow_all_upgraded_sources(self):
        # URL paths may expand to twice their size when serialized to JSON.
        urls = [(URL + f"/{i:02d}/").ljust(1024, '"') for i in range(28)]
        feeds.request(urls[:20], urls[20:])
        self.assertEqual(feeds.requested(self.now), urls)
        self.assertEqual(feeds.requested(self.now + timedelta(days=2)), urls[:20])
        self.assertGreaterEqual(feeds.MAX_TOTAL_DOMAINS, 4_000_000 + 4 * feeds.MAX_DOMAINS)
        with self.assertRaises(ValueError):
            feeds.request(urls[:21])
        with self.assertRaises(ValueError):
            feeds.request(urls[:19], urls[19:])
        self.assertEqual(feeds.requested(self.now), urls)

    def test_worker_downloads_only_requested_urls_and_reuses_saved_indexes(self):
        feeds.request([URL], [SECOND])
        feeds.publish(URL, feeds.compile_feed(b"one.test", SUFFIXES), self.directory, self.now)
        stream = io.BytesIO(b"two.test")
        stream.status, stream.headers = 200, {}
        with patch.object(updater, "_PublicHTTPS") as client:
            client.return_value.getresponse.return_value = stream
            self.assertTrue(updater.update(self.directory, now=self.now))
            client.assert_called_once()
            self.assertEqual(client.call_args.args[0], "lists.example.org")
            client.return_value.request.assert_called_once_with(
                "GET", "/adult.txt", headers={"Accept-Encoding": "gzip"}
            )
            client.return_value.close.assert_called_once()
        self.assertEqual(
            feeds.read(URL, self.directory)["data"], policy_domains._digest(b"one.test")
        )
        self.assertEqual(
            feeds.read(SECOND, self.directory)["data"], policy_domains._digest(b"two.test")
        )

    def test_reject_untrusted_manifest_retain_previous_indexes(self):
        with self.assertRaises(ValueError):
            feeds.request([URL + str(i) for i in range(feeds.MAX_URLS + 1)])
        feeds.request([URL])
        self.assertTrue(self.update(lambda _: b"one.test\n"))
        bad = {"saved": ["http://localhost/"], "preview": [], "expires": 0}
        bad_preview = {"saved": [], "preview": ["http://localhost/"], "expires": 0}
        fetch = Mock()
        for blob in (json.dumps(bad), json.dumps(bad_preview), "{", "[]" * 50_000):
            feeds.REQUEST.write_text(blob)
            self.assertFalse(self.update(fetch, 8))
            self.assertTrue(feeds.read(URL, self.directory)["data"])
        feeds.REQUEST.unlink()
        feeds.REQUEST.symlink_to("some-other-file")
        self.assertFalse(self.update(fetch, 8))
        fetch.assert_not_called()

    def test_independent_weekly_refresh_failure_recovery_and_corruption(self):
        feeds.request([URL, SECOND])
        fetch = Mock(return_value=b"one.test\ntwo.test\n")
        self.assertTrue(self.update(fetch))
        first = feeds.read(URL, self.directory)
        self.assertEqual(first["updated"], self.now.isoformat())
        self.assertFalse(first["failed"])
        self.assertTrue(self.update(fetch, days=6))
        self.assertEqual(fetch.call_count, 2)
        next_edition = {URL: b"one.test", SECOND: b"three.test\nfour.test"}
        with redirect_stdout(io.StringIO()) as output:
            self.assertFalse(self.update(next_edition.__getitem__, days=7))
        self.assertNotIn(URL, output.getvalue())
        self.assertNotIn("one.test", output.getvalue())
        failed = feeds.read(URL, self.directory)
        self.assertEqual(failed["revision"], first["revision"])
        self.assertTrue(failed["failed"])
        self.assertFalse(feeds.read(SECOND, self.directory)["failed"])
        self.assertNotEqual(first["revision"], feeds.read(SECOND, self.directory)["revision"])
        self.assertTrue(self.update(fetch, days=8))
        self.assertEqual(fetch.call_count, 3)
        self.assertFalse(feeds.read(URL, self.directory)["failed"])
        feeds._write(feeds._path(URL, self.directory), b"incomplete data")
        self.assertTrue(feeds.read(URL, self.directory)["failed"])
        self.assertFalse(feeds.read(URL, self.directory)["data"])
        self.assertTrue(self.update(fetch, days=9))

    def test_invalid_or_oversized_replacement_keeps_last_working_copy(self):
        feeds.request([URL])
        self.assertTrue(self.update(lambda _: b"one.test"))
        previous = feeds.read(URL, self.directory)
        oversized = b"".join(f"new{i}.test\n".encode() for i in range(102))
        for replacement in (b"", oversized):
            with self.subTest(size=len(replacement)), redirect_stdout(io.StringIO()):
                self.assertFalse(self.update(lambda _: replacement, days=7))
                self.assertEqual(feeds.read(URL, self.directory), previous | {"failed": True})

    def test_total_budget_and_source_failures_do_not_suppress_other_updates(self):
        feeds.request([URL, SECOND])
        with patch.object(feeds, "MAX_TOTAL_DOMAINS", 2):
            self.assertFalse(self.update(lambda _: b"first.test\nsecond.test"))
            self.assertEqual(
                sum(bool(feeds.read(url, self.directory)["data"]) for url in [URL, SECOND]), 1
            )
        fetch = Mock(side_effect=TimeoutError(URL))
        with redirect_stdout(io.StringIO()) as output:
            self.assertFalse(self.update(fetch))
        self.assertNotIn(URL, output.getvalue())


if __name__ == "__main__":
    unittest.main()
