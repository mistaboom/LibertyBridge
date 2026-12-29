"""Conflict detection uses temporary, synthetic network observations only."""

import os
import unittest
from datetime import UTC, datetime, timedelta
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import inbox, state, traffic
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

    def test_authenticated_owner_change_and_server_sign_in_do_not_grant_bypass(self):
        for uid in (1, 2):
            self.db.execute("""INSERT INTO accounts(id,patrol,username,full_name,name_key,created,status)
                               VALUES(?,1,?,'Test User','test user',?,'pending')""",
                            (uid, f"test{uid}", state.now()))
            self.db.execute("""INSERT INTO devices(id,account,browser_key,name,last_login)
                               VALUES(?,?,'test','Test device',?)""", (uid, uid, state.now()))
        def connect(uid, mac):
            client = ("10.0.1.2", 1234)
            traffic.queue_peer(self.db, uid, client)
            traffic.match_peers(self.db, {client: (1,mac)}, self.networks, self.bypass)

        connect(1, SERVER)
        self.assertIsNone(self.db.execute("SELECT * FROM traffic_links").fetchone())
        connect(1, OTHER)
        connect(1, OTHER)
        connect(2, OTHER)
        self.assertEqual([r["kind"] for r in self.events()], ["bypass", "owner"])
        self.assertEqual(self.db.execute("SELECT device FROM traffic_links").fetchone()[0], 2)
        self.assertEqual(traffic.policy(self.db)[1], {SERVER})

    def test_bounded_conflicts_and_failed_log_write_do_not_change_policy(self):
        with patch.object(inbox, "MAX_CONFLICTS", 1):
            self.observe((1, SERVER, "10.0.1.2"), (2, SERVER, "10.0.2.2"))
            self.assertEqual(len(self.events()), 1)
        self.db.execute("""CREATE TEMP TRIGGER failed_notice BEFORE INSERT ON device_conflicts
                           BEGIN SELECT RAISE(ABORT, 'failed notice'); END""")
        with self.assertLogs(inbox.LOG, "WARNING"):
            self.observe((1, SERVER, "10.0.1.2"), (1, SERVER, "10.0.1.3"))
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(traffic.policy(self.db)[1], {SERVER})
