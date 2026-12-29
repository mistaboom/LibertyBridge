"""Administrator controls with synthetic operator and collector state."""

import re
import unittest

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from libertybridge import state


class TrafficViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = Environment(
            loader=FileSystemLoader(state.HERE / "templates"),
            undefined=StrictUndefined,
            autoescape=True,
        )
        env.filters["volume"] = state.volume
        cls.status = env.get_template("traffic_status.html")

    def render(self, scope="overview", **changes):
        status = dict(
            mode="monitor", requested="monitor", enabled=True, available=True, ready=True,
            error="", updated="1s ago", drops=0, assigned=0, infrastructure=0,
            observed=1000, unassigned=1000, classified=0,
        )
        status.update(changes)
        return self.status.render(traffic=status, session={"csrf": "fixture"}, scope=scope)

    def test_html_fallback_confirms_every_change(self):
        for current in ("monitor", "quota", "block"):
            page = self.render(scope="people", mode=current, requested=current)
            self.assertNotIn('id="traffic-totals"', page)
            forms = re.findall(
                r'<form method="post" action="/admin/traffic-mode".*?</form>', page, re.S
            )
            self.assertEqual(len(forms), 2)
            self.assertEqual(
                set(re.findall(r'name="mode" value="(\w+)"', page)),
                {"monitor", "quota", "block"} - {current},
            )
            for form in forms:
                self.assertIn('name="csrf" value="fixture"', form)
                self.assertIn('name="section" value="people"', form)
                self.assertIn(f'name="previous" value="{current}"', form)
                self.assertIn('type="password" name="password" required', form)

    def test_unconfirmed_request_and_controller_error(self):
        pending = self.render(requested="block")
        self.assertIn('data-mode="monitor"', pending)
        self.assertIn("Waiting for Block all internet", pending)
        error = self.render(mode="unknown", requested="block", ready=False, error="Offline <fault>")
        self.assertIn('role="alert"', error)
        self.assertIn("Offline &lt;fault&gt;", error)
        self.assertEqual(error.count('type="password" name="password" required'), 1)
        self.assertIn('name="mode" value="monitor"', error)

    def test_collector_outage_keeps_monitor_only_available(self):
        for current in ("quota", "block"):
            page = self.render(mode=current, requested=current, available=False, ready=False)
            self.assertEqual(page.count('action="/admin/traffic-mode"'), 1)
            self.assertIn('name="mode" value="monitor"', page)
            self.assertIn('type="password" name="password" required', page)
            self.assertIn("Confirm monitor only", page)

    def test_overview_flags_lost_measurements(self):
        page = self.render(drops=1234)
        self.assertIn('href="/admin/traffic.csv"', page)
        self.assertIn("1,234", page)
        self.assertIn("Usage may be understated", page)
        self.assertNotIn("Usage may be understated", self.render())

    def test_internet_identity_summary_distinguishes_network_and_protocol(self):
        from libertybridge import attribution

        rows = attribution.entries({
            "drive": (110, 290), "net_google": (50, 250), "proto_tls": (80, 120), "unknown": (40, 60)
        })
        html = self.render(services=rows, **attribution.coverage(rows))
        for text in ("App or site", "40.0%", "Network only", "30.0%", "Protocol only", "20.0%",
                     "Unclassified", "10.0%", "Google Drive", "Google network", "Encrypted traffic (TLS)"):
            self.assertIn(text, html)
        self.assertIn('aria-label="Internet traffic identification"', html)
