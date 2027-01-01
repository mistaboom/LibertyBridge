"""Synthetic HTTPS outcomes and sandboxed observer handoff. No external requests."""

import io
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
        self.assertEqual(target.check(), "dns_timeout")
        for _ in range(5):
            self.assertEqual(target.check(), "dns_pending")
        pool.submit.assert_called_once()
        pending.result.assert_called_once_with(timeout=probe.LOOKUP_SECONDS)
        self.assertLessEqual(probe.LOOKUP_SECONDS, probe.TIMEOUT - 1)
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

    def synthetic_peer(self):
        target = self.target()
        # Exercise real HTTPConnection requests, state transitions and response
        # parsing. Both DNS and the underlying sockets are strictly synthetic.
        endpoint = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        resolve = self.enterContext(patch.object(socket, "getaddrinfo", return_value=[endpoint]))
        create = self.enterContext(patch.object(socket, "socket"))
        sock = create.return_value.__enter__.return_value
        tls = self.enterContext(patch.object(target.client._context, "wrap_socket"))
        tls.return_value.makefile.side_effect = lambda *a: io.BufferedReader(
            io.BytesIO(b"HTTP/1.1 204 No Content\r\n\r\n")
        )
        return target, endpoint, resolve, sock, tls

    def test_a_refusal_on_any_address_prevents_an_outage_but_allows_later_success(self):
        target, endpoint, resolve, sock, _ = self.synthetic_peer()
        resolve.return_value = [(*endpoint[:4], ("93.184.216.33", 443)), endpoint]
        for outcomes, expected in (
            ([ConnectionRefusedError, TimeoutError], "peer_reply"),
            ([TimeoutError, ConnectionRefusedError], "peer_reply"),
            ([ConnectionResetError, probe.Deadline], "peer_reply"),
            ([TimeoutError, TimeoutError], "network"),
            ([ConnectionRefusedError, None], "ok"),
        ):
            with self.subTest(outcomes=outcomes):
                sock.connect.side_effect = outcomes
                self.assertEqual(target.check(), expected)
        self.assertEqual(target.saved, endpoint)
        self.assertEqual(sock.connect.call_count, 10)

    def test_fresh_connection_then_a_stalled_handshake_or_response_is_inconclusive(self):
        target, _, _, _, tls = self.synthetic_peer()
        tls.side_effect = probe.Deadline
        self.assertEqual(target.check(), "peer_reply")
        tls.side_effect = None
        with patch.object(target.client, "getresponse", side_effect=TimeoutError):
            self.assertEqual(target.check(), "peer_reply")
        self.assertIsNone(target.saved)
        self.assertIsNone(target.client.sock)
        self.assertEqual(target.check(), "ok")

    def test_reused_socket_needs_new_reply_bytes_even_if_the_headers_stall(self):
        class Stalled(io.BytesIO):
            def readinto(self, buffer):
                size = super().readinto(buffer)
                if not size:
                    raise TimeoutError
                return size

        target, _, _, sock, tls = self.synthetic_peer()
        stream = tls.return_value.makefile
        complete = stream.side_effect
        for prefix, expected in ((b"HTTP/1.", "peer_reply"), (b"", "network")):
            with self.subTest(prefix=prefix):
                stream.side_effect = complete
                self.assertEqual(target.check(), "ok")
                stream.side_effect = lambda *a: io.BufferedReader(Stalled(prefix))
                self.assertEqual(target.check(), expected)
        self.assertEqual(sock.connect.call_count, 2)

    def test_idle_keepalive_close_does_not_mask_a_silent_fresh_attempt(self):
        target, _, _, sock, tls = self.synthetic_peer()
        self.assertEqual(target.check(), "ok")
        tls.return_value.makefile.side_effect = lambda *a: io.BufferedReader(io.BytesIO())
        sock.connect.side_effect = TimeoutError
        self.assertEqual(target.check(), "network")
        self.assertEqual(sock.connect.call_count, 2)

    def test_saved_address_can_refuse_answer_partially_or_remain_silent(self):
        target, endpoint, resolve, sock, tls = self.synthetic_peer()
        self.assertEqual(target.check(), "ok")
        target.client.close()
        resolve.side_effect = socket.gaierror(socket.EAI_AGAIN, "temporary")
        sock.connect.side_effect = ConnectionRefusedError
        self.assertEqual(target.check(), "peer_reply")
        sock.connect.side_effect = None
        tls.side_effect = TimeoutError
        self.assertEqual(target.check(), "peer_reply")
        sock.connect.side_effect = TimeoutError
        self.assertEqual(target.check(), "dns_network")
        self.assertEqual(target.saved, endpoint)

    def test_saved_retry_uses_only_the_successful_tls_peer_then_rechecks_dns(self):
        target, endpoint, resolve, sock, tls = self.synthetic_peer()
        resolve.return_value = [(*endpoint[:4], ("93.184.216.33", 443)), endpoint]
        sock.connect.side_effect = [TimeoutError, None]
        self.assertEqual(target.check(), "ok")
        self.assertEqual(target.saved, endpoint)
        # A healthy keepalive does not add new connections or resolver traffic.
        self.assertEqual(target.check(), "ok")
        self.assertEqual(resolve.call_count, 1)
        target.client.close()
        resolve.side_effect = socket.gaierror(socket.EAI_AGAIN, "temporary")
        sock.reset_mock(side_effect=True)
        tls.reset_mock()
        self.alarm.reset_mock()
        self.assertEqual(target.check(), "dns_ok")
        self.assertIsNone(target.client.sock)
        self.assertIsNone(target.client.resolver)
        self.assertEqual(resolve.call_count, 2)
        sock.connect.assert_called_once_with(endpoint[4])
        sock.setsockopt.assert_called_once_with(
            socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"bridge0"
        )
        tls.assert_called_once_with(sock, server_hostname="one.example.test")
        self.assertEqual([call.args[0] for call in self.alarm.call_args_list], [probe.TIMEOUT, 0])
        sock.connect.side_effect = TimeoutError
        self.assertEqual(target.check(), "dns_network")
        self.assertEqual(resolve.call_count, 3)
        self.assertEqual(sock.connect.call_count, 2)
        resolve.side_effect = None
        sock.connect.side_effect = None
        self.assertEqual(target.check(), "ok")
        self.assertEqual(resolve.call_count, 4)

    def test_cached_retry_expires_and_does_not_extend_itself(self):
        target, _, resolve, sock, _ = self.synthetic_peer()
        with patch.object(probe.time, "monotonic", return_value=1000) as now:
            self.assertEqual(target.check(), "ok")
            resolve.side_effect = socket.gaierror(socket.EAI_AGAIN, "temporary")
            now.return_value += probe.RECHECK
            self.assertEqual(target.check(), "dns_ok")
            now.return_value = 1000 + probe.MAX_AGE
            self.assertEqual(target.check(), "dns")
            self.assertIsNone(target.saved)
            self.assertEqual(sock.connect.call_count, 2)

    def test_attempt_begins_after_lookup_and_is_rounded_inward_on_every_path(self):
        target, endpoint, resolve, sock, _ = self.synthetic_peer()
        with patch.object(probe.time, "time", return_value=START + 0.2) as clock:

            def resolved(*args, **kwargs):
                clock.return_value = START + 1.3
                return [endpoint]

            resolve.side_effect = resolved
            sock.connect.side_effect = TimeoutError
            self.assertEqual(target.check(), "network")
            self.assertEqual(target.attempt, START + 2)
            sock.connect.side_effect = None
            self.assertEqual(target.check(), "ok")
            clock.return_value = START + 5.2
            with patch.object(target.client, "request", side_effect=TimeoutError):
                self.assertEqual(target.check(), "network")
                self.assertEqual(target.attempt, START + 6)

            def unavailable(*args, **kwargs):
                clock.return_value = START + 12.7
                raise socket.gaierror(socket.EAI_AGAIN, "temporary")

            clock.return_value = START + 10.3
            resolve.side_effect = unavailable
            sock.connect.side_effect = TimeoutError
            self.assertEqual(target.check(), "dns_network")
            self.assertEqual(target.attempt, START + 13)
            resolve.side_effect = socket.gaierror(socket.EAI_NONAME, "negative")
            self.assertEqual(target.check(), "dns")
            self.assertIsNone(target.attempt)

    def test_lookup_stall_retries_only_within_the_original_deadline(self):
        target, _, _, sock, _ = self.synthetic_peer()
        self.assertEqual(target.check(), "ok")
        target.client.close()
        pool = MagicMock()
        pending = pool.submit.return_value
        target.client.resolver = probe.Resolver(pool)
        pending.result.side_effect = TimeoutError
        self.assertEqual(target.check(), "dns_ok")
        pending.done.return_value = False
        self.assertEqual(target.check(), "dns_ok")
        pool.submit.assert_called_once()
        pending.done.return_value = True
        pending.result.side_effect = probe.Deadline
        self.assertEqual(target.check(), "dns_timeout")
        self.assertEqual(sock.connect.call_count, 3)

    def test_no_retry_after_private_answer_or_explicit_negative(self):
        target, endpoint, resolve, sock, _ = self.synthetic_peer()
        for explicit in (False, True):
            resolve.side_effect = None
            resolve.return_value = [endpoint]
            self.assertEqual(target.check(), "ok")
            target.client.close()
            sock.reset_mock()
            if explicit:
                resolve.side_effect = socket.gaierror(socket.EAI_NONAME, "negative")
                self.assertEqual(target.check(), "dns")
            else:
                resolve.return_value = [(*endpoint[:4], ("127.0.0.1", 443))]
                self.assertEqual(target.check(), "destination")
            self.assertIsNone(target.saved)
            resolve.side_effect = socket.gaierror(socket.EAI_AGAIN, "temporary")
            self.assertEqual(target.check(), "dns")
            sock.connect.assert_not_called()

    def test_tls_and_response_failures_invalidate_saved_peer(self):
        target, _, resolve, _, tls = self.synthetic_peer()
        self.assertEqual(target.check(), "ok")
        target.client.close()
        resolve.side_effect = socket.gaierror(socket.EAI_AGAIN, "temporary")
        tls.side_effect = ssl.SSLCertVerificationError
        self.assertEqual(target.check(), "tls")
        self.assertIsNone(target.saved)
        tls.side_effect = resolve.side_effect = None
        tls.return_value.makefile.side_effect = lambda *a: io.BytesIO(
            b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n"
        )
        self.assertEqual(target.check(), "response")
        self.assertIsNone(target.saved)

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
            (RemoteDisconnected, "peer_reply"),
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

    def timed(self, result="network", *, wait=5, elapsed=3):
        self.now += wait
        return self.monitor.observe(self.now, result, attempt=self.now - elapsed)

    def test_time_online_uses_elapsed_seconds_and_separates_dns_from_transport(self):
        initial = self.advance("ok")
        self.assertEqual((initial.online_seconds, initial.offline_seconds), (0, 0))
        self.now += 7
        saved = self.monitor.observe(self.now, "dns_ok")
        self.assertEqual((saved.online_seconds, saved.offline_seconds), (7, 0))
        self.advance("dns", "tls", "network", "ok")
        self.timed()
        pair = self.timed("dns_network")
        self.assertEqual((pair.online_seconds, pair.offline_seconds), (12, 0))
        outage = self.timed()
        self.assertEqual((outage.online_seconds, outage.offline_seconds), (12, 13))
        extended = self.timed()
        self.assertEqual((extended.online_seconds, extended.offline_seconds), (12, 18))
        self.now += 3600
        recovered = self.advance("ok", "ok")
        self.assertEqual((recovered.online_seconds, recovered.offline_seconds), (17, 18))
        self.now -= 30
        stepped = self.advance("ok")
        self.assertEqual((stepped.online_seconds, stepped.offline_seconds), (0, 0))

    def test_availability_expires_exactly_at_24_hours_even_mid_interval(self):
        window = probe.Availability()
        window.observe(START + 10, START, online=True)
        window.observe(START + 25, START + 15)
        self.assertEqual(window.observe(START + 86403), (7, 10))
        self.assertEqual(window.observe(START + 86418), (0, 7))
        self.assertEqual(window.observe(START + 86425), (0, 0))
        self.assertIsNone(upstream._availability(0, 0))
        self.assertEqual(upstream._availability(86399, 1), ">99.99%")
        self.assertEqual(upstream._availability(0, 99), "0%")
        self.assertEqual(upstream._availability(1, 0), "100%")

    def test_timed_transport_run_preserves_attempt_after_mixed_results_and_restart(self):
        self.advance("ok", "dns", "dns", "dns")
        self.timed("dns_network", elapsed=1)
        first = self.now
        self.timed()
        report = self.timed()
        event, earlier = report.history
        self.assertEqual((event.first, event.lower, event.upper), (first, first - 1, self.now))
        self.assertTrue(event.outage)
        self.assertIsNone(earlier.attempt)
        self.assertFalse(earlier.outage)
        recovered = self.advance("dns_ok", "ok", "ok")
        self.assertEqual(recovered.outages_only().history, (event,))
        self.assertEqual(recovered.history, report.history)
        path = Path(self.enterContext(TemporaryDirectory())) / "archive"
        path.write_bytes(recovered.encode())
        self.assertEqual(upstream.read(path, now=self.now), recovered)
        path.write_bytes(recovered.encode(archive=True))
        self.now += 7200
        self.assertEqual(upstream.read(path, now=self.now).checked, 0)
        stored = upstream.read(path, now=self.now, archive=True)
        self.assertEqual(stored.checked, recovered.checked)
        self.monitor = probe.Monitor(5, stored.history)
        latest = self.advance("ok", "ok")
        path.write_bytes(latest.encode())
        self.assertEqual(upstream.read(path, now=self.now).history, report.history)

    def test_v2_transport_estimate_keeps_conservative_bounds_without_timing(self):
        report = self.advance("network", "dns_network", "network", "ok")
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        data = json.loads(report.encode())
        data["version"] = 2
        del data["history"][0]["attempt"]
        path.write_text(json.dumps(data))
        legacy = upstream.read(path, now=self.now)
        event = legacy.outages_only().history[0]
        self.assertTrue(event.outage)
        self.assertIsNone(event.attempt)
        self.assertEqual((event.lower, event.upper), (event.first + 1, event.last))
        path.write_bytes(legacy.encode())
        self.assertEqual(upstream.read(path, now=self.now), legacy)
        data["history"][0]["attempt"] = event.first - 2
        path.write_text(json.dumps(data))
        self.assertEqual(upstream.read(path, now=self.now), upstream.Report())

    def test_current_incidents_must_fit_run_counts_together_even_before_the_live_series(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        for _ in range(2):
            for _ in range(3):
                self.timed()
            self.advance("ok", "ok")
        report = self.advance(*["ok"] * upstream.SAMPLE_LIMIT)
        self.assertLess(report.history[0].last, report.samples[0][0])
        for archive in (False, True):
            path.write_bytes(report.encode(archive=archive))
            restored = upstream.read(path, now=self.now, archive=archive)
            self.assertEqual(restored.history, report.history)
            for failures in (0, 3):
                with self.subTest(archive=archive, failures=failures):
                    data = json.loads(report.encode(archive=archive))
                    counts = data["counts"]
                    counts["ok"] += counts.pop("network") - failures
                    if failures:
                        counts["network"] = failures
                    path.write_text(json.dumps(data))
                    self.assertEqual(
                        upstream.read(path, now=self.now, archive=archive), upstream.Report()
                    )
        # Reports restored by a new worker keep the previous run's history only.
        self.monitor = probe.Monitor(5, restored.history)
        restarted = self.advance("ok", "ok")
        path.write_bytes(restarted.encode())
        self.assertEqual(upstream.read(path, now=self.now), restarted)

    def test_live_failures_outside_incidents_cannot_also_support_older_incidents(self):
        for _ in range(3):
            self.timed()
        self.advance(*["ok"] * upstream.SAMPLE_LIMIT)
        report = self.advance("network", "ok", "ok")
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        path.write_bytes(report.encode())
        self.assertEqual(upstream.read(path, now=self.now), report)
        data = json.loads(report.encode())
        data["counts"]["network"] -= 1
        data["counts"]["ok"] += 1
        path.write_text(json.dumps(data))
        self.assertEqual(upstream.read(path, now=self.now), upstream.Report())

    def test_malformed_nested_history_fails_closed(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        self.timed()
        self.timed()
        encoded = self.timed().encode()
        data = json.loads(encoded)
        item = data["history"][0]
        for history in ({}, "", [dict(item, causes={"network": [[3]]})], [dict(item, result={})]):
            path.write_text(json.dumps(dict(data, history=history)))
            self.assertEqual(upstream.read(path, now=self.now), upstream.Report())
        nested = encoded.replace(b'{"network":3}', b"[" * 3000 + b"]" * 3000, 1)
        self.assertLess(len(nested), 16384)
        path.write_bytes(nested)
        self.assertEqual(upstream.read(path, now=self.now), upstream.Report())

    def test_invalid_attempt_duration_shape_and_crossing_an_older_run_are_rejected(self):
        self.advance("dns", "dns", "dns")
        self.timed(wait=2, elapsed=1)
        self.timed()
        report = self.timed()
        path = Path(self.enterContext(TemporaryDirectory())) / "archive"
        valid = json.loads(report.encode(archive=True))
        first = report.history[0].first
        for bad in (False, "bad", [], first + 2, first - 5, first - 2):
            with self.subTest(bad=bad):
                valid["history"][0]["attempt"] = bad
                path.write_text(json.dumps(valid))
                self.assertEqual(upstream.read(path, now=self.now), upstream.Report())
        valid = json.loads(report.encode())
        valid["history"][0]["causes"] = {"network": 2, "dns_network": 1}
        path.write_text(json.dumps(valid))
        self.assertEqual(upstream.read(path, now=self.now), upstream.Report())
        valid = json.loads(report.encode())
        valid["history"][1]["attempt"] = valid["history"][1]["first"]
        path.write_text(json.dumps(valid))
        self.assertEqual(upstream.read(path, now=self.now), upstream.Report())

    def test_missed_checks_clock_steps_and_partial_timing_break_eligibility(self):
        self.timed()
        self.timed()
        self.assertFalse(self.timed(wait=10).history)
        self.timed()
        self.assertFalse(self.timed(elapsed=5).history)
        self.timed()
        event = self.timed().history[0]
        self.assertIsNone(event.attempt)
        self.advance("ok")
        self.timed()
        self.timed()
        self.assertEqual(self.timed(wait=-40).history, ())

    def test_timed_runs_longer_than_the_live_sample_buffer_remain_eligible(self):
        self.advance("ok")
        for _ in range(upstream.SAMPLE_LIMIT + 10):
            report = self.timed()
        self.assertLess(report.history[0].first, report.samples[0][0])
        self.assertEqual(report.history[0].lower, START + 7)
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        path.write_bytes(report.encode())
        self.assertEqual(upstream.read(path, now=self.now), report)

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
            outage.history,
            (upstream.Incident(first, self.now, 6, "unreachable", "network", {"network": 6}),),
        )
        self.assertEqual(self.advance("ok").state, "checking")
        self.assertEqual(self.advance("network", "ok").state, "checking")
        recovered = self.advance("ok")
        self.assertEqual(recovered.state, "online")
        self.assertEqual(recovered.history, outage.history)
        self.assertEqual(recovered.last_ok, self.now)

    def test_one_consistently_failing_destination_is_partial_from_cold_or_online(self):
        for size in (2, 3, 4):
            for warm in (False, True):
                self.monitor = probe.Monitor(5, targets=size)
                if warm:
                    self.advance("ok", "ok")
                run = ["ok"] * (size - 1) + ["dns"]
                report = self.advance(*(run * 5))
                self.assertEqual(report.state, "partial")
                self.assertFalse(report.history)
                self.assertEqual(report.counts["dns"], 5)
                self.assertEqual(report.counts["ok"], (size - 1) * 5 + 2 * warm)
                self.assertEqual(self.advance(*["ok"] * size).state, "online")
                self.assertEqual(report.counts["dns"], 5)

    def test_mixed_reasons_survive_recovery_and_are_separate_from_all_checks(self):
        first = self.advance("ok", "tls", "ok")
        self.assertEqual(first.counts, {"ok": 2, "tls": 1})
        self.advance(*["network"] * 6)
        report = self.advance("dns", "dns", "ok", "ok")
        self.assertEqual(report.history[0].causes, {"network": 6})
        self.assertTrue(report.history[0].outage)
        self.assertEqual(report.history[0].last, self.now - 20)
        self.assertEqual(report.counts, {"ok": 4, "tls": 1, "network": 6, "dns": 2})
        self.assertEqual(first.counts, {"ok": 2, "tls": 1})
        self.now += 3600
        restarted = self.advance("ok")
        self.assertEqual(restarted.counts, {"ok": 1})
        self.assertEqual(restarted.history, report.history)

    def test_dns_failure_with_reachable_https_is_never_an_outage(self):
        self.advance("ok", "ok")
        self.assertEqual(self.advance("dns_ok", "dns_ok").state, "online")
        report = self.advance("dns_ok")
        self.assertEqual(report.state, "dns")
        self.assertEqual(report.short_label, "DNS issue")
        self.assertIn("HTTPS succeeded", report.reason)
        self.assertFalse(report.history[0].outage)
        path = Path(self.enterContext(TemporaryDirectory())) / "report"
        path.write_bytes(report.encode())
        self.assertEqual(upstream.read(path, now=self.now), report)
        self.assertEqual(self.advance("ok", "ok").state, "online")
        self.assertEqual(self.advance(*["ok", "dns_ok"] * 3).state, "dns")

    def test_only_consecutive_transport_outcomes_define_review_bounds(self):
        initial = self.advance("network", "tls", "dns", "dns_pending")
        self.assertFalse(initial.history[0].outage)
        first = self.now + 5
        mixed = self.advance("network", "network")
        self.assertFalse(mixed.history[0].outage)
        report = self.advance("dns_network")
        self.assertEqual(report.state, "suspected")
        self.assertEqual(report.history[1:], initial.history)
        entry = report.history[0]
        self.assertTrue(entry.outage)
        self.assertEqual((entry.first, entry.last), (first, first + 10))
        self.assertEqual(entry.causes, {"network": 2, "dns_network": 1})
        report = self.advance(*["dns_network"] * 3)
        self.assertEqual(report.state, "unreachable")
        self.assertEqual(report.history[0].first, first)
        self.assertEqual(report.history[0].last, self.now)
        after = self.advance("dns_ok", "dns_ok", "dns_ok")
        self.assertEqual(after.state, "dns")
        self.assertFalse(after.history[0].outage)
        self.assertEqual(after.history[1:], report.history)
        self.assertFalse(upstream.Incident(first, self.now, 6, "unreachable", "network").outage)
        legacy = upstream.Incident(
            first, self.now, 6, "unreachable", "network", {"network": 5, "dns": 1}
        )
        self.assertFalse(legacy.outage)

    def test_an_answered_check_breaks_the_timed_run_and_never_extends_an_outage(self):
        self.timed()
        self.timed()
        self.timed("peer_reply")
        self.timed()
        partial = self.timed()
        self.assertFalse(partial.outages_only().history)
        self.assertEqual(partial.offline_seconds, 0)
        event = self.timed()
        self.assertEqual(event.history[0].lower, START + 17)
        after = self.timed("peer_reply")
        self.assertEqual(after.history, event.history)
        self.assertEqual(after.offline_seconds, event.offline_seconds)
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        path.write_bytes(after.encode())
        self.assertEqual(upstream.read(path, now=self.now), after)

    def test_v1_history_has_only_last_result_and_round_trips_with_new_evidence(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "history"
        old = dict(
            version=1,
            checked=START,
            last_ok=START - 30,
            interval=5,
            state="unknown",
            result="dns",
            history=[dict(first=START - 20, last=START, failures=5, state="unknown", result="dns")],
        )
        path.write_text(json.dumps(old))
        archive = upstream.read(path, now=START + 300)
        self.assertIsNone(archive.history[0].causes)
        self.monitor = probe.Monitor(5, archive.history)
        report = self.advance("network", "dns", "dns")
        path.write_bytes(report.encode())
        self.assertEqual(upstream.read(path, now=self.now), report)
        self.assertEqual(report.history[0].causes, {"network": 1, "dns": 2})
        self.assertEqual(report.history[1:], archive.history)
        valid = json.loads(report.encode())
        for bad in ({"ok": 3}, {"dns": -1}, {"dns": True}, {"invalid": 3}, {"dns": 2}, []):
            valid["history"][0]["causes"] = bad
            path.write_text(json.dumps(valid))
            self.assertEqual(upstream.read(path, now=self.now), upstream.Report())

    def test_inconclusive_failures_are_visible_without_confirming_an_outage(self):
        for result in (
            "dns",
            "dns_timeout",
            "dns_pending",
            "tls",
            "peer_reply",
            "response",
            "interface",
            "destination",
        ):
            self.advance("ok", "ok")
            report = self.advance(*[result] * 8)
            self.assertEqual(report.state, "unknown")
            self.assertEqual(report.history[0].result, result)
            self.assertEqual(report.history[0].failures, 8)
        self.assertEqual(len(report.history), 8)

    def test_missing_checks_clock_changes_and_restart_never_join_incidents(self):
        first = self.advance(*["network"] * 6)
        self.now += 3600
        report = self.advance("network", "network")
        self.assertEqual(report.state, "checking")
        self.assertEqual(report.history, first.history)
        self.assertEqual(report.samples, ((self.now - 5, "network"), (self.now, "network")))
        self.monitor = probe.Monitor(5, report.history)
        report = self.advance(*["network"] * 3)
        self.assertEqual(len(report.history), 2)
        self.assertEqual(report.history[0].failures, 3)
        self.assertEqual(len(report.samples), 3)
        self.now = START - 100
        after = self.advance("network")
        self.assertEqual(after.history, ())
        self.assertEqual(after.samples, ((self.now, "network"),))
        self.assertEqual(self.monitor.observe(self.now, "ok").samples, ((self.now, "ok"),))

    def test_samples_are_actual_completion_times_and_include_isolated_failures(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        checks = ((START, "ok"), (START + 9, "network"), (START + 10, "dns_ok"), (START + 16, "ok"))
        for stamp, result in checks:
            report = self.monitor.observe(stamp, result)
        self.assertFalse(report.history)
        self.assertEqual(report.samples, checks)
        path.write_bytes(report.encode())
        self.assertEqual(upstream.read(path, now=report.checked), report)
        legacy = json.loads(report.encode())
        del legacy["samples"]
        path.write_text(json.dumps(legacy))
        old = upstream.read(path, now=report.checked)
        self.assertEqual(old.counts, report.counts)
        self.assertEqual(old.samples, ())

    def test_invalid_sample_order_bounds_results_and_shapes_are_rejected(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        report = self.advance("ok", "dns_pending", "ok")
        valid = json.loads(report.encode())
        first, middle, last = valid["samples"]
        for samples in (
            None,
            {},
            "ok",
            [first] * (upstream.SAMPLE_LIMIT + 1),
            [first, middle],
            [first, [True, "dns_pending"], last],
            [first, [middle[0]], last],
            [first, [middle[0], "missing"], last],
            [first, [middle[0], "ok"], last],
            [first, [middle[0], []], last],
            [first, [middle[0], "dns_pending", 1], last],
            [first, [first[0], "dns_pending"], last],
            [middle, first, last],
            [[first[0] - 1, "ok"], middle, last],
            [first, middle, [last[0] + 1, "ok"]],
        ):
            with self.subTest(samples=samples):
                path.write_text(json.dumps(dict(valid, samples=samples)))
                self.assertEqual(upstream.read(path, now=self.now), upstream.Report())
        # A matching sample count cannot bridge a hole in the worker's clock.
        valid["started"] -= 30
        first[0] = valid["started"]
        path.write_text(json.dumps(valid))
        self.assertEqual(upstream.read(path, now=self.now), upstream.Report())

    def test_maximum_live_series_with_full_history_fits_status_file(self):
        for _ in range(upstream.LIMIT):
            self.advance("ok", "network", "tls", "response", "dns", "dns_pending")
        saved = self.advance("ok")
        count = upstream.SAMPLE_LIMIT
        report = self.advance(*["dns_network"] * count)
        self.assertEqual(len(report.history), upstream.LIMIT)
        self.assertEqual(len(report.samples), 72)
        self.assertEqual(saved.samples[-1], (report.last_ok, "ok"))
        self.assertEqual(report.samples[0], (report.last_ok + 5, "dns_network"))
        self.assertEqual(report.samples[-1], (report.checked, "dns_network"))
        self.assertLessEqual(len(report.encode()), 16_384)
        path = Path(self.enterContext(TemporaryDirectory())) / "check"
        path.write_bytes(report.encode())
        self.assertEqual(upstream.read(path, now=self.now), report)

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
        self.assertFalse(stale.samples)
        valid = json.loads(report.encode())
        for data in (
            b"broken",
            b" " * 16385,
            b"null",
            b"[]",
            b"[" * 1200,
            *(
                json.dumps(dict(valid, **changes)).encode()
                for changes in (
                    dict(version=5),
                    dict(counts={"dns": 0}),
                    dict(counts="invalid"),
                    dict(started=self.now + 1),
                    dict(state="invalid"),
                    dict(checked=True),
                    dict(online_seconds=True),
                    dict(offline_seconds=-1),
                    dict(online_seconds=86400, offline_seconds=1),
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
            targets[i].attempt = START + len(calls) * 5 - 3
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
        self.assertEqual(report.history[0].lower, START + 2)
        self.assertEqual(upstream.read(archive, now=START + 86400).history, report.history)
        self.assertEqual(len(report.samples), len(calls))
        self.assertNotIn("samples", json.loads(archive.read_bytes()))
        self.assertEqual(current.stat().st_mode & 0o777, 0o644)
        self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("https", current.read_text())
        self.assertEqual(stop.wait.call_count, len(calls))
        stop.wait.assert_called_with(5)
