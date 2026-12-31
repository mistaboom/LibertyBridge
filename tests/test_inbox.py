"""Conflict detection uses temporary, synthetic network observations only."""

import re
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from isolated_state import writable_database
from test_portal import PortalCase

from libertybridge import (
    accounts,
    admin_pages,
    device_ownership,
    inbox,
    manual_devices,
    policy_events,
    recent_usage,
    reset_requests,
    state,
    traffic,
    usage_warnings,
)
from libertybridge.billing import GB
from libertybridge.identity import Problem

SERVER = "00:00:5e:00:53:01"
OTHER = "00:00:5e:00:53:02"


class InboxTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)
        self.db.execute(
            "INSERT INTO policy VALUES (1,'infrastructure',?,'Test server')", (SERVER.upper(),)
        )
        self.db.execute("INSERT INTO policy VALUES (2,'network','10.0.0.0/16','Onboard')")
        self.networks, self.bypass = traffic.policy(self.db)
        self.watched = inbox.watch_macs(self.db, {OTHER: (1, 1)}, self.bypass)
        self.clock = self.enterContext(patch.object(state, "now"))
        self.first = datetime.now(UTC).replace(microsecond=0)
        self.clock.return_value = self.first.isoformat()

    def observe(self, *records):
        inbox.observe(self.db, records, self.watched, self.networks)

    def events(self):
        return list(self.db.execute("SELECT * FROM device_conflicts ORDER BY id"))

    def page_context(self, cfg, section="inbox", **info):
        ctx = {"cfg": cfg, "traffic": {"enabled": False, **info}}
        return admin_pages.context(self.db, SimpleNamespace(query_params={}), ctx, section, "")

    def test_counts_include_all_requests_and_distinct_conflicts(self):
        cfg = state.config(self.db)
        self.assertEqual(self.page_context(cfg)["inbox_count"], 0)
        total = inbox.REQUEST_PREVIEW + 2
        self.db.executemany(
            """INSERT INTO accounts(patrol,username,full_name,name_key,created,status)
               VALUES(1,?,'Test Applicant','test applicant',?,'pending')""",
            ((f"crew{index}", state.now()) for index in range(total)),
        )
        for username in ("crew0", "crew1", "crew1"):
            reset_requests.submit(self.db, cfg, {"username": username})
        for _ in range(2):
            self.observe((1, SERVER, "10.0.1.2"), (2, SERVER, "10.0.2.2"))
        ctx = self.page_context(cfg, enabled=True, healthy=False, error="Controller unavailable")
        self.assertEqual(ctx["inbox_count"], total + 5)
        self.assertEqual(
            [(item.key, item.count) for item in ctx["notices"]],
            [
                ("internet-controls", 1),
                ("account-approvals", total),
                ("password-resets", 2),
                ("device-conflicts", 2),
            ],
        )
        health, requests, *_ = ctx["notices"]
        self.assertEqual(health.summary, "Controller unavailable")
        self.assertEqual(len(requests.applicants), inbox.REQUEST_PREVIEW)
        self.assertEqual(requests.review.title, f"{total} accounts pending approval")
        with (
            patch.object(inbox, "_registrations", side_effect=AssertionError),
            patch.object(reset_requests, "pending", side_effect=AssertionError),
        ):
            summary = inbox.summary(self.db, cfg, ctx["traffic"])
        self.assertEqual(inbox.count(summary), ctx["inbox_count"])
        self.assertFalse(any(g.applicants or g.conflicts or g.resets for g in summary))

    def test_domain_count_is_exact_beyond_preview_and_banner_limits(self):
        cfg = state.config(self.db)
        total = inbox.POLICY_BATCH + 3
        client = (1, OTHER, "10.0.1.2")
        events = [(client, "adult", "tls", f"site{n}.test", 81920) for n in range(total)]
        policy_events.record(
            self.db, cfg, events * 2, {}, policy_match=lambda name: ("adult", name.decode("ascii"))
        )
        ctx = self.page_context(cfg)
        (group,) = ctx["notices"]
        self.assertEqual((group.key, group.count), ("policy-reviews", total))
        self.assertEqual(len(group.policy), inbox.POLICY_BATCH)
        self.assertEqual(ctx["inbox_count"], total)
        self.assertEqual(group.review.title, f"{inbox.POLICY_BATCH}+ policy alerts")
        self.assertEqual(inbox.pending_review(self.db, cfg, "alerts"), group.review)
        policy_events.review(self.db, cfg, "operator", dict(group.policy[0], confirm="yes"))
        with patch.object(policy_events, "recent", side_effect=AssertionError):
            self.assertEqual(self.page_context(cfg, "plan")["inbox_count"], total - 1)
        cfg["as_of"] += timedelta(days=31)
        self.assertEqual(self.page_context(cfg)["inbox_count"], 0)

    def test_each_account_and_usage_type_counts_once(self):
        cfg = state.config(self.db)
        self.create_accounts()
        # sqlite3.Row membership checks values, not column names.
        self.db.execute("UPDATE accounts SET full_name='balance'")
        self.db.execute("UPDATE accounts SET quota_mode='custom',custom_bytes=?", (10 * GB,))
        for uid, used in ((1, 8 * GB), (2, 10 * GB)):
            person = self.db.execute("SELECT person FROM accounts WHERE id=?", (uid,)).fetchone()[0]
            device = accounts.bind_browser(self.db, uid, f"browser{uid}", "Tablet")
            self.db.execute(
                "INSERT INTO usage VALUES(?,?,?,0,?)", (person, device, cfg["start"], used)
            )
            recent_usage.record(self.db, cfg, {person: (GB, GB)})
        ctx = self.page_context(cfg)
        self.assertEqual(ctx["inbox_count"], 4)
        self.assertEqual(inbox.count(inbox.summary(self.db, cfg, ctx["traffic"])), 4)
        self.assertEqual(
            [(item.key, item.count) for item in ctx["notices"]],
            [("allowance-reached", 1), ("rapid-use", 2), ("near-limit", 1)],
        )
        reached, rapid, near = ctx["notices"]
        self.assertEqual(reached.link, near.link)
        self.assertEqual(near.link, "/admin/alerts/usage#allowance")
        self.assertEqual(rapid.link, "/admin/alerts/usage#rapid-use")
        self.assertIn("80%", near.summary)
        self.assertEqual(rapid.summary, "2 GB in 60 minutes")
        usage_warnings.review(
            self.db, cfg, "operator", {"id": 1, "kind": "near", "token": near.details[0].token}
        )
        self.assertEqual(self.page_context(cfg, "plan")["inbox_count"], 3)

    def test_simultaneous_address_network_and_shared_ip_warnings(self):
        self.assertEqual(self.watched, {SERVER, OTHER})
        self.observe((1, SERVER, "10.0.1.2"))
        self.observe(
            (1, SERVER, "10.0.1.3"),
            (1, OTHER, "10.0.1.2"),
            (1, SERVER, "203.0.113.1"),
            (1, "00:00:5e:00:53:03", "10.0.1.3"),
        )
        self.assertFalse(self.events())
        self.observe(
            (1, SERVER, "10.0.1.2"),
            (1, SERVER, "10.0.1.3"),
            (1, OTHER, "10.0.1.2"),
            (2, SERVER, "10.0.2.2"),
        )
        self.assertCountEqual(
            [r["kind"] for r in self.events()],
            ["addresses", "networks", "networks", "shared", "shared"],
        )
        self.assertEqual(traffic.policy(self.db)[1], {SERVER})
        self.assertFalse(self.db.execute("SELECT * FROM traffic_links").fetchone())

    def test_review_suppresses_continuing_incident_and_reopens_after_gap(self):
        def conflict():
            self.observe((1, SERVER, "10.0.1.2"), (1, SERVER, "10.0.1.3"))

        conflict()
        conflict()
        (row,) = self.events()
        self.assertEqual(row["occurrences"], 2)
        form = {"id": row["id"], "first_seen": row["first_seen"]}
        inbox.review(self.db, "operator", form)
        conflict()
        self.assertTrue(self.events()[0]["reviewed"])
        self.clock.return_value = (self.first + timedelta(minutes=20)).isoformat()
        conflict()
        (row,) = self.events()
        self.assertFalse(row["reviewed"])
        self.assertEqual(row["occurrences"], 1)
        with self.assertRaises(Problem):
            inbox.review(self.db, "operator", form)
        self.clock.return_value = (self.first + timedelta(days=8)).isoformat()
        self.observe()
        self.assertFalse(self.events())

    def create_accounts(self):
        for uid in (1, 2):
            self.db.execute(
                """INSERT INTO accounts(id,patrol,username,full_name,name_key,created,status)
                               VALUES(?,1,?,'Test User','test user',?,'active')""",
                (uid, f"test{uid}", state.now()),
            )
            self.db.execute(
                "UPDATE accounts SET person=?,approved_at=? WHERE id=?",
                (accounts.create_person(self.db, uid), state.now(), uid),
            )

    def connect(self, account, mac, address="10.0.1.2", browser="test", vlan=1):
        device = accounts.bind_browser(self.db, account, browser, "Test device")
        client = (address, 1234)
        traffic.queue_peer(self.db, device, client)
        traffic.match_peers(self.db, {client: (vlan, mac)}, self.networks, self.bypass)
        return device

    def conflict(self):
        members = [dict(row) for row in self.db.execute("SELECT * FROM crew_accounts")]
        (notice,) = inbox.notices(self.db, state.config(self.db), {"enabled": False}, 0, members)
        (issue,) = notice.conflicts
        return issue

    def removal_form(self):
        issue = self.conflict()
        return {
            "id": issue["id"],
            "first_seen": issue["first_seen"],
            "snapshot": issue["snapshot"],
            "action": "remove",
            "target": "all",
            "confirm": "yes",
        }

    def test_authenticated_owner_change_and_server_sign_in_do_not_grant_bypass(self):
        self.create_accounts()
        self.connect(1, SERVER)
        self.assertIsNone(self.db.execute("SELECT * FROM traffic_links").fetchone())
        self.connect(1, OTHER)
        self.connect(1, OTHER)
        device = self.connect(2, OTHER)
        self.assertEqual([r["kind"] for r in self.events()], ["bypass", "owner"])
        self.assertEqual(self.db.execute("SELECT device FROM traffic_links").fetchone()[0], device)
        self.assertEqual(traffic.policy(self.db)[1], {SERVER})

    def test_released_device_handoff_warns_once_and_records_each_transfer(self):
        self.create_accounts()
        first = self.connect(1, OTHER)
        device_ownership.remove(self.db, first)
        self.assertFalse(self.db.execute("SELECT * FROM traffic_links").fetchone())
        self.connect(2, OTHER, "10.0.1.3")
        self.connect(2, OTHER, "10.0.1.3")
        (warning,) = self.events()
        self.assertEqual((warning["kind"], warning["occurrences"]), ("owner", 1))
        issue = self.conflict()
        self.assertEqual(issue["previous"]["username"], "test1")
        self.assertEqual(issue["current"]["username"], "test2")
        form = {
            "action": "keep",
            "id": warning["id"],
            "first_seen": warning["first_seen"],
            "snapshot": issue["snapshot"],
        }
        inbox.review(self.db, "operator", form)
        self.connect(1, OTHER, browser="second")
        (latest,) = self.events()
        self.assertEqual(
            (latest["previous_account"], latest["new_account"], latest["occurrences"]), (2, 1, 2)
        )
        self.assertFalse(latest["reviewed"])
        with self.assertRaises(Problem):
            inbox.review(self.db, "operator", form)
        events = [
            row[0]
            for row in self.db.execute("SELECT event FROM audit WHERE actor='bridge' ORDER BY id")
        ]
        self.assertEqual(len(events), 2)
        self.assertIn("account #1 to account #2", events[0])
        self.assertIn("account #2 to account #1", events[1])
        self.assertNotIn(OTHER, "".join(events))

    def test_same_account_in_another_browser_does_not_warn(self):
        self.create_accounts()
        self.connect(1, OTHER)
        self.connect(1, OTHER, browser="second")
        self.assertFalse(self.events())
        self.assertFalse(self.db.execute("SELECT 1 FROM audit WHERE actor='bridge'").fetchone())

    def test_manual_handoff_warns_on_observation_only(self):
        self.create_accounts()
        first = self.connect(1, OTHER)
        device_ownership.remove(self.db, first)
        account = self.db.execute("SELECT * FROM accounts WHERE id=2").fetchone()
        phone = self.connect(2, "00:00:5e:00:53:03")
        manual_devices.register(
            self.db, account, phone, "10.0.1.2", {"name": "Console", "mac": OTHER}
        )
        watched = manual_devices.watch(self.db)
        self.assertFalse(self.events())
        for _ in range(2):
            manual_devices.match(
                self.db, watched, [(1, OTHER, "10.0.1.4")], self.networks, self.bypass
            )
        (warning,) = self.events()
        self.assertEqual(
            (warning["previous_account"], warning["new_account"], warning["occurrences"]), (1, 2, 1)
        )
        inbox.review(self.db, "operator", self.removal_form())
        self.assertFalse(manual_devices.watch(self.db))
        self.assertEqual(self.db.execute("SELECT device FROM traffic_links").fetchone()[0], phone)

    def test_multi_network_removal_requires_fresh_confirmation_and_a_current_target(self):
        self.create_accounts()
        past = self.connect(1, OTHER)
        current = self.connect(2, OTHER)
        first_view = self.removal_form()
        second = self.connect(1, OTHER, browser="second", vlan=2)
        # A new registration changes the scope of "all" without changing the event ID.
        with self.assertRaises(Problem) as error:
            inbox.review(self.db, "operator", first_view)
        self.assertEqual(error.exception.status, 409)
        form = self.removal_form()
        unrelated = self.connect(1, "00:00:5e:00:53:07", address="10.0.1.7", browser="other")
        for invalid in (
            {"confirm": ""},
            {"target": str(past)},
            {"target": str(unrelated)},
            {"snapshot": ""},
        ):
            with self.assertRaises(Problem):
                inbox.review(self.db, "operator", form | invalid)
        self.assertFalse(self.events()[0]["reviewed"])
        self.assertCountEqual(
            (r[0] for r in self.db.execute("SELECT device FROM traffic_links")),
            (current, second, unrelated),
        )
        inbox.review(self.db, "operator", form | {"target": str(second)})
        self.assertTrue(self.events()[0]["reviewed"])
        self.assertCountEqual(
            (r[0] for r in self.db.execute("SELECT device FROM traffic_links")),
            (current, unrelated),
        )
        with self.assertRaises(Problem):
            inbox.review(self.db, "operator", form)

    def test_same_owner_new_login_and_expiry_invalidate_old_resolution(self):
        self.create_accounts()
        self.connect(1, OTHER)
        current = self.connect(2, OTHER)
        form = self.removal_form()
        self.connect(2, OTHER, browser="new")
        for choice in ("keep", "remove"):
            with self.assertRaises(Problem):
                inbox.review(self.db, "operator", form | {"action": choice})
        form = self.removal_form()
        self.clock.return_value = (self.first + timedelta(days=8)).isoformat()
        with self.assertRaises(Problem):
            inbox.review(self.db, "operator", form)
        self.assertFalse(self.events()[0]["reviewed"])
        self.assertEqual(self.db.execute("SELECT device FROM traffic_links").fetchone()[0], current)

    def test_non_ownership_warning_cannot_revoke_a_device(self):
        self.create_accounts()
        current = self.connect(1, OTHER)
        self.observe((1, OTHER, "10.0.1.2"), (1, OTHER, "10.0.1.3"))
        with self.assertRaises(Problem):
            inbox.review(self.db, "operator", self.removal_form())
        self.assertFalse(self.events()[0]["reviewed"])
        self.assertEqual(self.db.execute("SELECT device FROM traffic_links").fetchone()[0], current)

    def test_bounded_conflicts_and_failed_log_write_do_not_change_policy(self):
        self.create_accounts()
        self.connect(1, OTHER)
        with patch.object(inbox, "MAX_CONFLICTS", 1):
            self.observe((1, SERVER, "10.0.1.2"), (2, SERVER, "10.0.2.2"))
            self.assertEqual(len(self.events()), 1)
        self.db.execute("""CREATE TEMP TRIGGER failed_notice BEFORE INSERT ON device_conflicts
                           BEGIN SELECT RAISE(ABORT, 'failed notice'); END""")
        with self.assertLogs(inbox.LOG, "WARNING"):
            self.observe((1, SERVER, "10.0.1.2"), (1, SERVER, "10.0.1.3"))
            second = self.connect(2, OTHER)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(self.db.execute("SELECT device FROM traffic_links").fetchone()[0], second)
        self.assertIsNotNone(self.db.execute("SELECT 1 FROM audit WHERE actor='bridge'").fetchone())
        self.assertEqual(traffic.policy(self.db)[1], {SERVER})


class InboxBadgeTests(PortalCase):
    def test_admin_navigation_repeats_live_inbox_count_but_no_details(self):
        pages = ("/dashboard", "/tips")
        for path in pages:
            self.assertNotIn('class="pending-count', self.get(self.admin, path).text)
        uid = self.join(self.member)
        for path in pages:
            self.assertIn(
                'href="/admin">Administration<span class="pending-count admin-count" '
                'aria-label="1 pending alert">1</span></a>',
                self.get(self.admin, path).text,
            )
        with state.database(write=True) as db:
            reset_requests.submit(db, state.config(db), {"username": "morgan"})
        with patch.object(admin_pages, "_roster", side_effect=AssertionError):
            for path in pages:
                page = self.get(self.admin, path).text
                self.assertIn('aria-label="2 pending alerts">2</span>', page)
                self.assertNotIn("Morgan Stone", page)
        self.assertIn('aria-label="2 pending alerts">2</span>', self.get(self.admin, "/admin").text)
        self.approve(uid)
        self.assertIn(
            'aria-label="1 pending alert">1</span>', self.get(self.admin, "/dashboard").text
        )

    def test_no_badge_lookup_for_crew_guests_or_status_fragments(self):
        with patch.object(inbox, "summary", side_effect=AssertionError):
            self.get(self.admin, "/admin/traffic-status?section=dashboard")
            self.assertNotIn("pending-count", self.get(self.member, "/tips").text)
            self.join(self.member)
            for path in ("/tips", "/dashboard"):
                page = self.get(self.member, path).text
                self.assertNotIn('href="/admin"', page)
                self.assertNotIn("pending-count", page)
            with patch.object(self.portal, "CREW_ONLY", True):
                client = self.browser()
                self.post(client, "/login", "/dashboard", **self.admin_login)
                page = self.get(client, "/dashboard").text
                self.assertNotIn('href="/admin"', page)
                self.assertNotIn("pending-count", page)


class ConflictPortalTests(PortalCase):
    path = "/admin/inbox"

    def setUp(self):
        super().setUp()
        self.previous = self.join(self.member)
        self.approve(self.previous)
        self.other = self.browser()
        self.current = self.join(
            self.other,
            first_name="Robin",
            last_name="Sample",
            typed="Robin Sample",
            username="robin",
        )
        person = self.approve(self.current)
        self.device = self.session(self.other)["device"]
        with state.database(write=True) as db:
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)", (person, self.device, state.now(), 47, 53)
            )
            db.execute("UPDATE devices SET name='Shared tablet' WHERE id=?", (self.device,))
            self.attach(db, self.device, 0)
            inbox.owner_change(db, 0, OTHER, self.previous, self.current)

    @staticmethod
    def attach(db, device, vlan):
        endpoint = ("10.0.1.2", 14334)
        traffic.queue_peer(db, device, endpoint)
        traffic.match_peers(db, {endpoint: (vlan, OTHER)}, *traffic.policy(db))

    def test_details_and_historical_owner_when_current_registration_signed_out(self):
        page = self.get(self.admin, self.path).text
        self.assertIn("Previous owner", page)
        self.assertIn("Current owner · Untagged", page)
        self.assertIn("MORGAN STONE", page)
        self.assertIn("ROBIN SAMPLE", page)
        self.assertIn(f"robin · #{self.current}", page)
        for uid in (self.previous, self.current):
            self.assertIn(f'/admin/people?account={uid}#user-{uid}">View account', page)
        self.assertIn("Shared tablet", page)
        self.assertIn("Likely hardware MAC", page)
        self.assertIn("Keep current owner", page)
        self.assertIn("Remove device from all accounts", page)
        self.assertNotIn('<select name="target"', page)
        self.post(self.other, "/logout", "/")
        updated = self.get(self.admin, self.path).text
        self.assertIn("No current registration", updated)
        self.assertIn(f"robin · #{self.current}", updated)
        self.assertNotIn("Remove device", updated)
        self.assertNotIn("Keep current owner", updated)

    def test_authorized_confirmed_removal_signs_out_only_registered_devices_and_keeps_usage(self):
        team_device = self.session(self.member)["device"]
        with state.database(write=True) as db:
            self.attach(db, team_device, 3)
        page = self.get(self.admin, self.path).text
        self.assertIn('<select name="target"', page)
        self.assertIn("VLAN 3", page)
        form = dict(self.row("SELECT id,first_seen FROM device_conflicts"))
        form.update(
            snapshot=re.search(r'name="snapshot" value="([^"]+)"', page)[1],
            action="remove",
            target="all",
        )
        review = self.path + "/review"
        self.post(self.member, review, 403, confirm="yes", **form)
        self.post(self.admin, review, 403, csrf="stale", confirm="yes", **form)
        retry = self.post(self.admin, review, 400, **form).text
        self.assertIn('id="review-error"', retry)
        self.assertIn('value="all" selected', retry)
        self.assertTrue(self.session(self.other))
        self.post(self.admin, review, self.path + "?saved=1", confirm="yes", **form)
        self.assertFalse(self.session(self.other))
        self.assertFalse(self.session(self.member))
        self.assertTrue(self.session(self.admin))
        self.assertEqual(
            self.row("SELECT uploaded+downloaded FROM usage WHERE device=?", self.device)[0], 100
        )
        self.assertEqual(self.row("SELECT mode FROM traffic_state")[0], "monitor")
        self.assertFalse(self.row("SELECT device FROM traffic_links WHERE mac=?", OTHER))
        self.assertFalse(
            self.row("SELECT device FROM device_owners WHERE mac=? AND released<seq", OTHER)
        )
        self.assertEqual(
            self.row("SELECT count(*) FROM audit WHERE event LIKE 'Removed device %'")[0], 2
        )
        self.assertNotIn(OTHER.upper(), self.get(self.admin, self.path).text)
