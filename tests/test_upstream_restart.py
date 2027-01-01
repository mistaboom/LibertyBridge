"""Exercise the observer's on-disk handoff without networking or a usage ledger."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from libertybridge import upstream, upstream_probe as probe

START = 1_700_000_000


class RestartTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.saved = directory / "availability.json"
        self.enterContext(patch.object(upstream, "CURRENT", directory / "current"))
        self.enterContext(patch.object(upstream, "ARCHIVE", directory / "history.json"))

    def session(self, start, results, interval=5):
        now = start
        pending = list(results)
        stop = Mock()
        stop.is_set.side_effect = lambda: not pending
        targets = [Mock(), Mock()]

        def check():
            nonlocal now
            now += interval
            for target in targets:
                target.attempt = now - 3
            return pending.pop(0)

        for target in targets:
            target.check.side_effect = check
        with (
            patch.object(probe.time, "time", side_effect=lambda: now),
            patch.object(probe.time, "monotonic", side_effect=lambda: now),
        ):
            probe.run(stop, interval, targets)
        return upstream.read(now=now)

    def test_restart_keeps_elapsed_time_without_reusing_evidence_or_counting_the_gap(self):
        old = self.session(START, ["ok", "ok", "network", "network", "network"])
        self.assertEqual((old.online_seconds, old.offline_seconds), (5, 13))
        self.assertEqual(self.saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(json.loads(self.saved.read_bytes())), {"version", "checked", "spans"})
        current = self.session(START + 120, ["network", "network"])
        self.assertEqual((current.online_seconds, current.offline_seconds), (5, 13))
        self.assertEqual(current.history, old.history)
        self.assertEqual(current.started, START + 125)
        self.assertEqual(current.counts, {"network": 2})
        self.assertEqual(current.state, "checking")
        self.assertNotIn("spans", json.loads(upstream.CURRENT.read_bytes()))
        resumed = self.session(START + 300, ["ok", "dns_ok", "ok"])
        self.assertEqual((resumed.online_seconds, resumed.offline_seconds), (15, 13))
        self.assertEqual(resumed.history, old.history)

    def test_expiry_clips_part_of_a_span_and_rejects_clock_rollback(self):
        self.session(START, ["ok", "ok", "ok", "network", "network", "network"])
        self.assertEqual(probe.Availability.restore(START + 86408).seconds, [13, 7])
        self.assertEqual(probe.Availability.restore(START + 86430).seconds, [0, 0])
        self.assertEqual(probe.Availability.restore(START + 29).seconds, [0, 0])
        self.assertEqual(self.session(START - 200, ["ok", "ok"]).online_seconds, 5)

    def test_bad_checkpoint_loses_no_incidents_and_cannot_produce_false_time(self):
        old = self.session(START, ["network"] * 3)
        good = json.loads(self.saved.read_bytes())
        for change in (
            {"spans": [[START, START + 4, True], [START + 3, START + 8, False]]},
            {"spans": [[START, START + 16, False]]},
            {"spans": [[START, START, True]]},
            {"spans": [[START, START + 1, 1]]},
            {"spans": [[START - 86400, START + 3, True]]},
            {"checked": "invalid"},
            {"version": 2},
        ):
            with self.subTest(change=change), self.assertLogs(level="WARNING"):
                self.saved.write_text(json.dumps(dict(good, **change)))
                self.assertFalse(probe.Availability.restore(START + 100).spans)
        self.saved.write_bytes(b"[" * 4000)
        with self.assertLogs(level="WARNING"):
            new = self.session(START + 30, ["ok", "ok"])
        self.assertEqual((new.online_seconds, new.offline_seconds), (5, 0))
        self.assertEqual(new.history, old.history)
        self.assertEqual(probe.Availability.restore(new.checked).seconds, [0, 5])

    def test_periodic_checkpoint_and_nonfatal_storage_failure(self):
        with patch.object(probe.Availability, "save", autospec=True) as save:
            final = self.session(START, ["ok"] * 12, interval=30)
        self.assertEqual(save.call_count, 2)
        self.assertEqual(save.call_args.args[1], final.checked)
        self.assertLess(save.call_args_list[0].args[1], final.checked)
        publish = probe.worker_files.publish

        def reject_checkpoint(path, blob, *, mode):
            if path == self.saved:
                raise OSError
            publish(path, blob, mode=mode)

        with (
            patch.object(probe.worker_files, "publish", side_effect=reject_checkpoint),
            self.assertLogs(level="WARNING"),
        ):
            result = self.session(START + 400, ["ok", "ok"])
        self.assertEqual(result.state, "online")
        self.assertEqual(result.online_seconds, 5)

    def test_four_targets_require_a_full_rotation_and_preserve_mixed_history(self):
        monitor = probe.Monitor(5, targets=4)
        now = START
        for result in (["network"] * 3 + ["ok"]) * 3:
            now += 5
            report = monitor.observe(now, result, attempt=now - 3)
            self.assertFalse(report.outages_only().history)
            self.assertEqual(report.offline_seconds, 0)
        self.assertEqual(report.state, "partial")
        for result in ["peer_reply"] * 3 + ["network"] * 4:
            now += 5
            report = monitor.observe(now, result, attempt=now - 3)
        self.assertTrue(report.history[0].outage)
        self.assertEqual(report.history[0].failures, 4)
        self.assertEqual(report.history[1].causes, {"peer_reply": 3})
        self.assertEqual(report.offline_seconds, 18)
        upstream.CURRENT.write_bytes(report.encode())
        self.assertEqual(upstream.read(now=now), report)
