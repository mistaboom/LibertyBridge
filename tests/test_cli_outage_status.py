"""Check local status against the saved credit mode without contacting an appliance."""

import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from isolated_state import fresh_state

from libertybridge import cli, health, outage_credits, state, upstream


class OutageStatusTests(unittest.TestCase):
    def setUp(self):
        fresh_state(self)
        self.enterContext(patch.object(health, "_clock", return_value=True))
        self.read = self.enterContext(
            patch.object(upstream, "read", return_value=upstream.Report())
        )

    def status(self):
        with redirect_stdout(io.StringIO()) as output:
            cli.status()
        return output.getvalue()

    def test_status_tracks_credit_changes_independently_of_connectivity(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=unixepoch()")
        self.assertIn("Outage credits · Observation only", self.status())
        for mode, label in outage_credits.MODES.items():
            with self.subTest(mode=mode):
                with state.database(write=True) as db:
                    outage_credits.configure(db, state.config(db), mode, "operator")
                lines = self.status().splitlines()
                self.assertIn("Upstream · Unknown · No recent checks", lines)
                self.assertEqual(
                    [line for line in lines if line.startswith("Outage credits")],
                    [f"Outage credits · {label}"],
                )

    def test_preview_omits_upstream_and_credit_status(self):
        output = self.status()
        self.assertIn("| preview |", output)
        self.assertNotIn("Upstream", output)
        self.assertNotIn("Outage credits", output)
        self.read.assert_not_called()

    def test_status_before_credit_settings_migration(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=unixepoch()")
            db.execute("DROP TABLE outage_settings")
            db.execute("PRAGMA user_version=26")
        output = self.status()
        self.assertIn("Upstream", output)
        self.assertNotIn("Outage credits", output)
        self.assertIn("Database check ok", output)
