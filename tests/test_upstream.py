"""Synthetic HTTPS outcomes and sandboxed observer handoff. No external requests."""

import json
import os
import signal
import socket
import ssl
import unittest
from http.client import RemoteDisconnected
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from libertybridge import upstream, upstream_probe as probe, worker_files

START = 1_800_000_000
URLS = "https://one.example.test/204 https://two.example.test/check"


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.env = {"LB_INTERFACE": "bridge0", "LB_UPSTREAM_TARGETS": URLS}
        self.alarm = self.enterContext(patch.object(signal, "alarm"))
        self.enterContext(patch.object(socket, "getaddrinfo", side_effect=AssertionError))

    def target(self):
        interface, _, urls = probe.settings(self.env)
        return probe.Target(urls[0], interface, ssl.create_default_context(), None)

    def test_stalled_resolver_is_inconclusive_and_cannot_grow_a_queue(self):
        pool = MagicMock()
        pending = pool.submit.return_value
        pending.done.return_value = False
        pending.result.side_effect = TimeoutError
        target = self.target()
        target.client.resolver = probe.Resolver(pool)
        for _ in range(6):
            self.assertEqual(target.check(), "dns")
        pool.submit.assert_called_once()
        pending.result.assert_called_once_with(timeout=probe.TIMEOUT - 1)
        pending.done.return_value = True
        pending.result.side_effect = socket.gaierror
        self.assertEqual(target.check(), "dns")
        self.assertEqual(pool.submit.call_count, 2)

    def test_targets_and_intervals_are_configurable_but_require_independent_hosts(self):
        interface, interval, urls = probe.settings({"LB_INTERFACE": "bridge0"})
        self.assertEqual((interface, interval), ("bridge0", 5))
        self.assertGreaterEqual(len(urls), 2)
        self.assertEqual(probe.settings(dict(self.env, LB_UPSTREAM_INTERVAL="90"))[1], 90)
        for override in (
            dict(LB_INTERFACE=""),
            dict(LB_UPSTREAM_INTERVAL="4"),
            dict(LB_UPSTREAM_INTERVAL="301"),
            dict(LB_UPSTREAM_TARGETS=""),
            dict(LB_UPSTREAM_TARGETS=URLS.split()[0]),
            dict(LB_UPSTREAM_TARGETS=URLS.replace("two", "one")),
            dict(LB_UPSTREAM_TARGETS=URLS.replace("https:", "http:")),
            dict(LB_UPSTREAM_TARGETS=URLS.replace("one.example.test", "localhost")),
            dict(LB_UPSTREAM_TARGETS=URLS + "?q=ignored"),
            dict(LB_UPSTREAM_TARGETS=URLS + "#fragment"),
            dict(LB_UPSTREAM_TARGETS=URLS.replace("two", "user@two")),
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                probe.settings(dict(self.env, **override))

    def test_public_only_tls_pinned_to_bridge_without_any_fallback(self):
        target = self.target()
        self.assertTrue(target.client._context.check_hostname)
        self.assertEqual(target.client._context.verify_mode, ssl.CERT_REQUIRED)
        endpoint = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        private = (*endpoint[:4], ("127.0.0.1", 443))
        with (
            patch.object(socket, "getaddrinfo", return_value=[endpoint, private]) as resolve,
            patch.object(socket, "socket") as create,
            patch.object(target.client, "_context") as tls,
        ):
            self.assertEqual(target.check(), "destination")
            create.assert_not_called()
            resolve.return_value = [endpoint]
            sock = create.return_value.__enter__.return_value
            sock.setsockopt.side_effect = PermissionError
            self.assertEqual(target.check(), "interface")
            sock.connect.assert_not_called()
            sock.setsockopt.side_effect = None
            target.client.connect()
            sock.setsockopt.assert_called_with(
                socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"bridge0"
            )
            sock.connect.assert_called_once_with(endpoint[4])
            tls.wrap_socket.assert_called_once_with(sock, server_hostname="one.example.test")

    def test_204_only_no_redirects_no_body_download_and_connection_reuse(self):
        target = self.target()
        client = target.client = MagicMock()
        response = client.getresponse.return_value.__enter__.return_value
        response.chunked = False
        for status in (200, 302, 407, 500):
            response.status = status
            self.assertEqual(target.check(), "response")
        response.read.assert_not_called()
        self.assertEqual(client.close.call_count, 4)
        self.assertEqual(client.request.call_count, 4)
        client.reset_mock()
        response.status = 204
        client.request.side_effect = [RemoteDisconnected, None]
        self.assertEqual(target.check(), "ok")
        self.assertEqual(client.request.call_count, 2)
        client.request.assert_called_with("GET", "/204", headers={"Cache-Control": "no-cache"})
        client.close.assert_called_once()
        response.read.assert_called_once_with(1)
        self.alarm.assert_called_with(0)

    def test_failure_classes_close_connection_without_returning_error_text(self):
        target = self.target()
        client = target.client = MagicMock()
        client.sock = None
        for error, result in (
            (ssl.SSLCertVerificationError, "tls"),
            (socket.gaierror, "dns"),
            (probe.Deadline, "network"),
            (TimeoutError, "network"),
            (RemoteDisconnected, "network"),
        ):
            client.reset_mock()
            client.request.side_effect = error
            self.assertEqual(target.check(), result)
            client.request.assert_called_once()
            client.close.assert_called_once()
            self.alarm.assert_called_with(0)


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.monitor = probe.Monitor(5)
        self.now = START

    def advance(self, *results):
        for result in results:
            self.now += 5
            report = self.monitor.observe(self.now, result)
        return report

    def test_flicker_outage_and_recovery_preserve_only_failed_bounds(self):
        self.assertEqual(self.advance("ok", "ok").state, "online")
        transient = self.advance("network", "network", "ok")
        self.assertEqual(transient.state, "online")
        self.assertFalse(transient.history)
        first = self.now + 5
        suspected = self.advance(*["network"] * 3)
        self.assertEqual(suspected.state, "suspected")
        outage = self.advance(*["network"] * 3)
        self.assertEqual(outage.state, "unreachable")
        self.assertEqual(
            outage.history, (upstream.Incident(first, self.now, 6, "unreachable", "network"),)
        )
        self.assertEqual(self.advance("ok").state, "checking")
        self.assertEqual(self.advance("network", "ok").state, "checking")
        recovered = self.advance("ok")
        self.assertEqual(recovered.state, "online")
        self.assertEqual(recovered.history, outage.history)
        self.assertEqual(recovered.last_ok, self.now)

    def test_inconclusive_failures_are_visible_without_confirming_an_outage(self):
        for result in ("dns", "tls", "response", "interface", "destination"):
            self.advance("ok", "ok")
            report = self.advance(*[result] * 8)
            self.assertEqual(report.state, "unknown")
            self.assertEqual(report.history[0].result, result)
            self.assertEqual(report.history[0].failures, 8)
        self.assertEqual(len(report.history), 5)

    def test_missing_checks_clock_changes_and_restart_never_join_incidents(self):
        first = self.advance(*["network"] * 6)
        self.now += 3600
        report = self.advance("network", "network")
        self.assertEqual(report.state, "checking")
        self.assertEqual(report.history, first.history)
        self.monitor = probe.Monitor(5, report.history)
        report = self.advance(*["network"] * 3)
        self.assertEqual(len(report.history), 2)
        self.assertEqual(report.history[0].failures, 3)
        self.now = START - 100
        self.assertEqual(self.advance("network").history, ())

    def test_bounded_history_and_untrusted_status(self):
        for _ in range(3 * upstream.LIMIT):
            report = self.advance("network", "network", "network", "ok", "ok")
        self.assertEqual(len(report.history), upstream.LIMIT)
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        self.assertEqual(upstream.read(path).state, "unknown")
        worker_files.publish(path, report.encode())
        self.assertEqual(upstream.read(path, now=self.now), report)
        self.assertEqual(upstream.read(path, now=self.now - 1), upstream.Report())
        stale = upstream.read(path, now=self.now + 15)
        self.assertEqual(stale.state, "unknown")
        self.assertEqual(stale.history, report.history)
        valid = json.loads(report.encode())
        for data in (
            b"broken",
            b" " * 8193,
            b"null",
            b"[]",
            b"[" * 1200,
            *(
                json.dumps(dict(valid, **changes)).encode()
                for changes in (
                    dict(version=2),
                    dict(state="invalid"),
                    dict(checked=True),
                    dict(interval=9999),
                    dict(history=[{}]),
                    dict(history=valid["history"] * 2),
                    dict(history=[dict(valid["history"][0], last=self.now + 1)]),
                )
            ),
        ):
            path.write_bytes(data)
            self.assertEqual(upstream.read(path, now=self.now), upstream.Report())
        path.unlink()
        os.mkfifo(path)
        self.assertEqual(upstream.read(path, now=self.now), upstream.Report())
        path.unlink()
        path.symlink_to("other")
        self.assertEqual(upstream.read(path, now=self.now), upstream.Report())

    def test_worker_rotates_one_target_per_tick_and_persists_incidents_without_addresses(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        current, archive = directory / "current", directory / "archive"
        calls = []
        stop = MagicMock()
        stop.is_set.side_effect = lambda: len(calls) == 8

        def outcome(i):
            calls.append(i)
            return "network" if len(calls) <= 6 else "ok"

        targets = [MagicMock(), MagicMock()]
        for i, target in enumerate(targets):
            target.check.side_effect = lambda i=i: outcome(i)
        with (
            patch.object(upstream, "CURRENT", current),
            patch.object(upstream, "ARCHIVE", archive),
            patch.object(probe.time, "time", side_effect=lambda: START + len(calls) * 5),
            patch.object(probe.time, "monotonic", return_value=100),
        ):
            probe.run(stop, 5, targets)
            report = upstream.read()
        self.assertEqual(calls, [0, 1] * 4)
        self.assertEqual(report.state, "online")
        self.assertEqual(report.history[0].failures, 6)
        self.assertEqual(upstream.read(archive, now=START + 86400).history, report.history)
        self.assertEqual(current.stat().st_mode & 0o777, 0o644)
        self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("https", current.read_text())
        self.assertEqual(stop.wait.call_count, len(calls))
        stop.wait.assert_called_with(5)
