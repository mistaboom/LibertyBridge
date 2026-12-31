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

    def test_header_can_render_without_reading_traffic_totals(self):
        # Importing the control must not render and discard the ranking or
        # require a full set of meter readings, even on the overview.
        panel = self.status.environment.from_string(
            '{% from "traffic_panels.html" import control with context %}{{control()}}'
        )
        html = panel.render(
            scope="overview",
            traffic=dict(
                mode="monitor",
                requested="monitor",
                available=False,
                ready=False,
                error="",
            ),
        )
        self.assertIn('id="traffic-control"', html)
        self.assertNotIn('id="traffic-totals"', html)

    def render(self, scope="overview", **changes):
        status = dict(
            mode="monitor",
            requested="monitor",
            enabled=True,
            available=True,
            ready=True,
            error="",
            updated="1s ago",
            drops=0,
            counter_gaps=0,
            assigned=0,
            infrastructure=0,
            unsupported=0,
            unsupported_summary="",
            classification_warning="",
            observed=1000,
            unassigned=1000,
            classified=0,
            meter_age=1,
            controller_age=2,
            meter_healthy=True,
            controller_healthy=True,
            grant_state="monitor",
            grant_message="Monitoring",
            healthy=True,
            granted_devices=None,
            granted_infrastructure=None,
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

    def test_verified_permissions_and_heartbeat_ages(self):
        page = self.render(
            mode="quota",
            requested="quota",
            granted_devices=14,
            granted_infrastructure=7,
            grant_state="active",
            grant_message="Verified",
        )
        self.assertIn("Meter · 1s ago", page)
        self.assertIn("Controller · 2s ago", page)
        self.assertIn("14 personal · 7 infrastructure", page)
        stale = self.render(
            mode="quota",
            requested="quota",
            controller_healthy=False,
            grant_state="controller_stale",
            grant_message="Check controller",
        )
        self.assertIn("Unconfirmed", stale)
        self.assertIn("Check controller", stale)
        self.assertIn("Quotas apply to every downstream network", self.render())

    def test_overview_flags_lost_measurements(self):
        page = self.render(drops=1234)
        self.assertIn('href="/admin/traffic.csv"', page)
        self.assertIn("1,234", page)
        self.assertIn("Service estimates or device matches", page)
        self.assertNotIn("Usage may be understated", page)
        self.assertIn("Usage may be understated", self.render(counter_gaps=1))
        self.assertNotIn("Usage may be understated", self.render())

    def test_unsupported_totals_survive_the_recent_warning(self):
        summary = "Unsupported frames · 2 total · Last reported unknown"
        page = self.render(unsupported=2, unsupported_summary=summary)
        self.assertIn(f"<small>{summary}</small>", page)
        self.assertNotIn("Usage may be", page)
        recent = self.render(
            unsupported=3,
            unsupported_summary="3 total",
            classification_warning="Some packet copies were unreadable.",
        )
        self.assertIn('<small class="warning">Some packet copies were unreadable.</small>', recent)
        self.assertNotIn("Check bridge status", recent)

    def test_internet_identity_summary_distinguishes_network_and_protocol(self):
        from libertybridge import attribution

        rows = attribution.entries(
            {
                "drive": (110, 290),
                "net_google": (50, 250),
                "proto_tls": (80, 120),
                "unknown": (40, 60),
            }
        )
        html = self.render(services=rows, **attribution.coverage(rows))
        for text in (
            "App or site",
            "40.0%",
            "Network only",
            "30.0%",
            "Protocol only",
            "20.0%",
            "Unclassified",
            "10.0%",
            "Google Drive",
            "Google network",
            "Encrypted traffic (TLS)",
        ):
            self.assertIn(text, html)
        self.assertIn('aria-label="Internet traffic identification"', html)
