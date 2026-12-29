"""Conflict detection uses temporary, synthetic network observations only."""

import os
import unittest
from datetime import UTC, datetime, timedelta
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import (
    accounts,
    device_ownership,
    inbox,
    manual_devices,
    state,
    traffic,
)
from libertybridge.identity import Problem

SERVER = "00:00:5e:00:53:01"
OTHER = "00:00:5e:00:53:02"


class InboxTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=self.enterContext(TemporaryDirectory())))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.db.execute("INSERT INTO policy VALUES (1,'infrastructure',?,'Test server')", (SERVER.upper(),))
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

    def test_simultaneous_address_network_and_shared_ip_warnings(self):
        self.assertEqual(self.watched, {SERVER, OTHER})
        self.observe((1, SERVER, "10.0.1.2"))
        self.observe((1, SERVER, "10.0.1.3"), (1, OTHER, "10.0.1.2"),
                     (1, SERVER, "203.0.113.1"), (1, "00:00:5e:00:53:03", "10.0.1.3"))
        self.assertFalse(self.events())
        self.observe((1, SERVER, "10.0.1.2"), (1, SERVER, "10.0.1.3"),
                     (1, OTHER, "10.0.1.2"), (2, SERVER, "10.0.2.2"))
        self.assertCountEqual([r["kind"] for r in self.events()],
                              ["addresses", "networks", "networks", "shared", "shared"])
        self.assertEqual(traffic.policy(self.db)[1], {SERVER})
        self.assertFalse(self.db.execute("SELECT * FROM traffic_links").fetchone())

    def test_review_suppresses_continuing_incident_and_reopens_after_gap(self):
        def conflict():
            self.observe((1, SERVER, "10.0.1.2"), (1, SERVER, "10.0.1.3"))

        conflict()
        conflict()
        row, = self.events()
        self.assertEqual(row["occurrences"], 2)
        form = {"id": row["id"], "first_seen": row["first_seen"]}
        inbox.review(self.db, "operator", form)
        conflict()
        self.assertTrue(self.events()[0]["reviewed"])
        self.clock.return_value = (self.first + timedelta(minutes=20)).isoformat()
        conflict()
        row, = self.events()
        self.assertFalse(row["reviewed"])
        self.assertEqual(row["occurrences"], 1)
        with self.assertRaises(Problem):
            inbox.review(self.db, "operator", form)
        self.clock.return_value = (self.first + timedelta(days=8)).isoformat()
        self.observe()
        self.assertFalse(self.events())

    def create_accounts(self):
        for uid in (1, 2):
            self.db.execute("""INSERT INTO accounts(id,patrol,username,full_name,name_key,created,status)
                               VALUES(?,1,?,'Test User','test user',?,'pending')""",
                            (uid, f"test{uid}", state.now()))

    def connect(self, account, mac, address="10.0.1.2", browser="test"):
        device = accounts.bind_browser(self.db, account, browser, "Test device")
        client = (address, 1234)
        traffic.queue_peer(self.db, device, client)
        traffic.match_peers(self.db, {client: (1, mac)}, self.networks, self.bypass)
        return device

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
        warning, = self.events()
        self.assertEqual((warning["kind"], warning["occurrences"]), ("owner", 1))
        notice, = inbox.notices(self.db, state.config(self.db), {"enabled": False}, 0, [])
        self.assertIn("account #1 to account #2", notice.conflicts[0]["reason"])
        form = {"id": warning["id"], "first_seen": warning["first_seen"]}
        inbox.review(self.db, "operator", form)
        self.connect(1, OTHER, browser="second")
        latest, = self.events()
        self.assertEqual((latest["previous_account"], latest["new_account"], latest["occurrences"]),
                         (2, 1, 2))
        self.assertFalse(latest["reviewed"])
        with self.assertRaises(Problem):
            inbox.review(self.db, "operator", form)
        events = [row[0] for row in self.db.execute(
            "SELECT event FROM audit WHERE actor='bridge' ORDER BY id")]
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
        self.db.execute("UPDATE accounts SET person=?,approved_at=?,status='active' WHERE id=2",
                        (accounts.create_person(self.db, 2), state.now()))
        account = self.db.execute("SELECT * FROM accounts WHERE id=2").fetchone()
        phone = self.connect(2, "00:00:5e:00:53:03")
        manual_devices.register(self.db, account, phone, "10.0.1.2", {"name": "Console", "mac": OTHER})
        watched = manual_devices.watch(self.db)
        self.assertFalse(self.events())
        for _ in range(2):
            manual_devices.match(self.db, watched, [(1, OTHER, "10.0.1.4")], self.networks, self.bypass)
        warning, = self.events()
        self.assertEqual((warning["previous_account"], warning["new_account"], warning["occurrences"]),
                         (1, 2, 1))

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
