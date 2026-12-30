"""Offline checks for the aggregate internet sampling command."""

import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

from isolated_state import fresh_state

from libertybridge import attribution, cli, state, traffic


class CoverageTests(unittest.TestCase):
    def setUp(self):
        fresh_state(self)
        self.clock = self.enterContext(patch.object(traffic, "time"))
        self.clock.time.return_value = 1000
        self.sleep = self.enterContext(patch.object(cli, "time")).sleep
        self.enterContext(patch("sys.argv", ["libertybridge", "coverage"]))
        self.output = self.enterContext(redirect_stdout(StringIO()))
        self.errors = self.enterContext(redirect_stderr(StringIO()))
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET capture=999, controller=999, drops=5, unsupported=4"
            )
            db.execute(
                "INSERT INTO traffic_hours VALUES(1,'a',?,'unassigned','youtube',10,5000)",
                (state.now(),),
            )

    def advance(self, seconds, rows=()):
        # This independent writer must be able to commit while the sampler waits.
        self.clock.time.return_value += seconds
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET capture=1118, controller=1118, drops=7, unsupported=5"
            )
            db.execute("UPDATE traffic_hours SET category='assigned'")
            db.executemany(
                "INSERT INTO traffic_hours VALUES(1,'b',?,?,?,?,?)",
                ((state.now(), *row) for row in rows),
            )

    def test_command_counts_only_new_bytes_and_uses_catalog_labels(self):
        rows = [
            ("assigned", "youtube", 10, 20),
            ("unassigned", "youtube", 1, 9),
            ("infrastructure", "net_aws__tls", 5, 25),
            ("assigned", "proto_tls", 2, 18),
            ("unassigned", "unknown_udp", 1, 4),
            ("assigned", "retired.example", 2, 3),
        ]
        self.sleep.side_effect = lambda seconds: self.advance(seconds, rows)
        cli.main()
        self.sleep.assert_called_once_with(120)
        report = " ".join(self.output.getvalue().split())
        self.assertTrue(report.startswith("Internet sample | 119 seconds | 100 bytes"))
        for text in (
            "App or site 40 bytes 40.00%",
            "Network 30 bytes 30.00%",
            "Protocol only 20 bytes 20.00%",
            "Unclassified 10 bytes 10.00%",
            "Capture drops 2 | Unsupported frames 1",
            "YouTube | 11 up + 29 down = 40 bytes",
            "Unclassified | 2 up + 3 down = 5 bytes",
        ):
            self.assertIn(text, report)
        self.assertNotIn("retired.example", report)
        self.assertIn("Encrypted traffic (TLS) | 50 bytes", report)

    def test_protocol_evidence_groups_all_providers_separately_from_likely_matches(self):
        rows = attribution.entries(
            {
                "net_datacamp__wireguard": (17, 18),
                "proto_wireguard": (3, 5),
                "net_aws__quic": (1, 2),
                "net_meta__quic_likely": (7, 8),
                "net_aws__udp": (5, 4),
                "youtube": (2, 3),
                "unknown_tcp": (6, 3),
            }
        )
        self.assertEqual(
            [(r.key, r.up, r.down) for r in attribution.protocol_totals(rows)],
            [("proto_wireguard", 20, 23), ("proto_quic_likely", 7, 8), ("proto_quic", 1, 2)],
        )
        self.assertEqual(sum(attribution.coverage(rows).values()), sum(row.total for row in rows))

    def test_ranks_ten_but_counts_every_label(self):
        keys = (
            "youtube",
            "netflix",
            "hulu",
            "max",
            "plex",
            "disneyplus",
            "tubi",
            "twitch",
            "vimeo",
            "peacock",
            "primevideo",
        )
        rows = [("assigned", key, i, 0) for i, key in enumerate(keys, 1)]
        self.sleep.side_effect = lambda seconds: self.advance(seconds, rows)
        cli.main()
        report = self.output.getvalue()
        self.assertIn("119 seconds | 66 bytes", report)
        self.assertEqual(report.count(" down = "), 10)
        self.assertLess(report.index("Prime Video"), report.index("Netflix"))
        self.assertNotIn("YouTube", report)

    def test_idle_meter_and_reassignment(self):
        self.sleep.side_effect = self.advance
        cli.main()
        self.assertIn("119 seconds | 0 bytes", self.output.getvalue())
        self.assertEqual(self.output.getvalue().count("n/a"), 4)

    def test_small_unidentified_share_does_not_round_to_complete_coverage(self):
        rows = [("assigned", "youtube", 0, 50000), ("unassigned", "unknown", 1, 0)]
        self.sleep.side_effect = lambda seconds: self.advance(seconds, rows)
        cli.main()
        report = " ".join(self.output.getvalue().split())
        self.assertIn("App or site 50000 bytes >99.99%", report)
        self.assertIn("Unclassified 1 bytes <0.01%", report)

    def test_rejects_stale_start_and_finish(self):
        self.clock.time.return_value = 999 + traffic.STALE
        with self.assertRaises(SystemExit):
            cli.main()
        self.sleep.assert_not_called()
        self.clock.time.side_effect = [1000, 1120]
        with self.assertRaises(SystemExit):
            cli.main()
        self.assertEqual(self.errors.getvalue().count("No recent capture"), 2)
        self.assertFalse(self.output.getvalue())

    def test_capture_alone_cannot_certify_a_coverage_sample(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET counter_fault=1")
        with self.assertRaisesRegex(ValueError, "forwarding counters"):
            traffic.capture_snapshot()

    def test_rejects_changed_period_and_counter_resets_even_if_total_grows(self):
        before = traffic.capture_snapshot()
        patrol, start, end = before["period"]
        for change in (
            dict(period=(patrol + 1, start, end)),
            dict(period=(patrol, end, end)),
            dict(capture=999),
            dict(counter_gaps=1),
            dict(drops=4),
            dict(unsupported=3),
            dict(services=[]),
            dict(services=attribution.entries({"youtube": (9, 6000)})),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                traffic.capture_delta(before, dict(before, capture=1118) | change)
