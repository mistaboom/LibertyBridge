"""Explicit operator transfer of current-cycle usage previously counted as unassigned."""

import os
import unittest
from datetime import datetime, timedelta
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import attribution, live_meter, pace, state, traffic, unassigned
from libertybridge.identity import Problem

MAC = "02:00:00:00:0a:03"
OTHER = "02:00:00:00:0a:04"
IP = "10.0.0.3"


class UnassignedTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=folder))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.cfg = state.config(self.db)
        # Use a timestamp before approval, within this same provider cycle.
        start = datetime.fromisoformat(self.cfg["start"])
        self.first = start + timedelta(minutes=5)
        self.last = start + timedelta(hours=26)
        if self.last >= self.cfg["as_of"]:
            span = self.cfg["as_of"] - start
            self.first, self.last = start + span/4, start + span/2
        self.db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Test')")
        for uid in (1, 2):
            name = f"Test User {uid}"
            self.db.execute("INSERT INTO people(id,full_name,name_key) VALUES(?,?,?)",
                            (uid, name, name.lower()))
            self.db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,
                   created,status,approved_at,approved_by) VALUES(?,1,?,?,?,?,?,'active',?,?)""",
                (uid, uid, f"crew{uid}", name, name.lower(), state.now(), state.now(), "test"),
            )
            self.db.execute("INSERT INTO acceptance VALUES(?,1,?,'typed',?,NULL)",
                            (uid, state.now(), name))
            self.db.execute("INSERT INTO devices(id,account,browser_key,name,last_login) VALUES(?,?,?,?,?)",
                            (uid, uid, "browser", "Sample", state.now()))
        self.cfg = state.config(self.db)

    def links(self, uid=1, mac=MAC, vlan=7):
        endpoint = (IP, 54321)
        traffic.queue_peer(self.db, uid, endpoint)
        traffic.match_peers(self.db, {endpoint:(vlan, mac)}, *traffic.policy(self.db))

    def capture(self, stamp, chunks):
        live_meter.record(self.db, dict(self.cfg, as_of=stamp), dict(chunks),
                          *traffic.policy(self.db), {})

    def report(self):
        return pace.report(self.db, self.cfg, sample=False, now=self.cfg["as_of"])

    def offers(self):
        return unassigned.candidates(self.db, self.cfg)

    def apply(self, offer):
        return unassigned.assign(self.db, self.cfg, "operator", str(offer["device"]), offer["confirmation"])

    def test_previous_usage_moves_once_including_services_and_both_directions(self):
        self.capture(self.first, [
            ((7, MAC, IP, "steam"), (1, 20)),
            ((7, MAC, IP, "unknown"), (10, 15)),
            ((7, OTHER, IP, "steam"), (2, 3)),
            ((8, MAC, IP, "steam"), (1, 4)),
        ])
        self.capture(self.last, [((7, MAC, "10.0.0.5","steam"), (2, 7))])
        before = self.report()
        self.assertEqual(before.used, 65)
        self.assertFalse(self.offers())
        self.links()
        (item,) = self.offers()
        self.assertEqual((item["up"], item["down"], item["total"]), (13, 42, 55))
        self.assertEqual((item["first"], item["last"]), (self.first.isoformat(), self.last.isoformat()))
        self.assertEqual(item["username"], "crew1")
        self.assertEqual(self.report(), before)
        self.assertEqual(self.apply(item), 55)
        after = self.report()
        self.assertEqual(after.points, before.points)
        self.assertEqual((after.used, after.crew, after.unassigned), (65, 55, 10))
        self.assertEqual(state.totals(self.db, self.cfg, 1), {"up":13, "down":42})
        services = attribution.breakdown(self.db, self.cfg, 1)[None]
        self.assertEqual([(e.key,e.up,e.down) for e in services], [("steam",3,27), ("unknown",10,15)])
        self.assertFalse(self.offers())
        with self.assertRaises(Problem):
            self.apply(item)
        self.assertEqual(self.report(), after)
        self.assertEqual(self.db.execute("SELECT count(*) FROM audit WHERE actor='operator'").fetchone()[0], 1)
        live = traffic.status(self.db, self.cfg, totals=True)
        self.assertEqual((live["observed"], live["assigned"], live["unassigned"]), (65, 55, 10))

    def test_current_owner_eligibility_and_exact_confirmation_required(self):
        self.capture(self.first, [((7, MAC, IP, "steam"), (1, 20))])
        self.links()
        (item,) = self.offers()
        self.capture(self.last, [((7, MAC, IP, "steam"), (3, 8))])
        with self.assertRaises(Problem):
            self.apply(item)
        (item,) = self.offers()
        with self.assertRaises(Problem):
            self.apply({**item, "confirmation":"invalid"})
        self.db.execute("UPDATE devices SET paused=1")
        self.assertFalse(self.offers())
        self.db.execute("UPDATE devices SET paused=0")
        self.db.execute("INSERT INTO policy VALUES(2,'infrastructure',?,'Server')", (MAC,))
        self.assertFalse(self.offers())
        self.db.execute("DELETE FROM policy WHERE id=2")
        self.links(uid=2)
        self.assertFalse(self.offers())
        self.links(uid=1)
        self.assertFalse(self.offers())
        with self.assertRaises(Problem):
            self.apply(item)
        self.assertEqual(self.report().unassigned, 32)

    def test_bad_source_rolls_back_even_if_caller_commits(self):
        self.capture(self.first, [
            ((7, MAC, IP, "steam"), (1, 20)),
            ((7, MAC, IP, "youtube"), (3, 40)),
        ])
        self.links()
        (item,) = self.offers()
        self.db.execute("UPDATE traffic_hours SET uploaded=0 WHERE service='youtube'")
        with self.assertRaises(Problem):
            self.apply(item)
        self.assertEqual(self.report().crew, 0)
        self.assertEqual(self.report().unassigned, 61)
        self.assertEqual(self.offers(), [item])
        self.assertEqual(self.db.execute("SELECT count(*) FROM service_usage").fetchone()[0], 0)

    def test_existing_usage_does_not_change_owner_when_a_device_is_shared(self):
        self.capture(self.first, [((7, MAC, IP, "steam"), (1, 7))])
        self.links()
        owners = traffic.bindings(self.db, self.cfg, *traffic.policy(self.db))
        live_meter.record(self.db, self.cfg, {(7, MAC, IP, "steam"): (4, 50)},
                          *traffic.policy(self.db), owners)
        (offer,) = self.offers()
        self.assertEqual(self.report().used, 62)
        self.assertEqual(self.apply(offer), 8)
        self.assertEqual(self.report().used, 62)
        self.assertEqual(self.report().crew, 62)
        self.capture(self.last, [((7, MAC, IP, "steam"), (1, 3))])
        self.links(uid=2)
        self.links(uid=1)
        self.assertFalse(self.offers())
        self.assertEqual(state.totals(self.db, self.cfg, 1), dict(up=5, down=57))
        self.assertEqual(state.totals(self.db, self.cfg, 2), dict(up=0, down=0))
        self.assertEqual(self.report().unassigned, 4)

    def test_legacy_aggregate_counts_but_cannot_be_attached(self):
        window = live_meter._window(self.cfg, self.first)
        self.db.execute("INSERT INTO traffic_hours VALUES(1,?,?,'unassigned','steam',17,19)",
                        (window, self.first.isoformat()))
        self.links()
        self.assertFalse(self.offers())
        self.capture(self.first, [((7, MAC, IP, "steam"), (10, 11))])
        (offer,) = self.offers()
        self.assertEqual(self.apply(offer), 21)
        report = self.report()
        self.assertEqual((report.used, report.crew, report.unassigned), (57, 21, 36))

    def test_new_cycle_destroys_earlier_matches_without_backfill(self):
        self.capture(self.first, [((7, MAC, IP, "steam"), (2, 12))])
        self.links()
        (offer,) = self.offers()
        start = datetime.fromisoformat(self.cfg["end"])
        other = dict(self.cfg, start=start.isoformat(), end=(start+timedelta(days=30)).isoformat())
        self.assertFalse(unassigned.candidates(self.db, other))
        unassigned.record(self.db, other, "next", start, [])
        with self.assertRaises(Problem):
            self.apply(offer)
        self.assertFalse(self.offers())
        self.assertEqual(self.report().unassigned, 14)

    def test_private_bounded_index_expires_without_erasing_plan_usage(self):
        with patch.object(unassigned, "_MAX_DEVICES", 1), patch.object(unassigned, "_MAX_ROWS", 1):
            self.capture(self.first, [
                ((7, MAC, IP, "steam"), (1, 20)),
                ((7, MAC, IP, "youtube"), (1, 40)),
                ((7, OTHER, IP, "steam"), (1, 10)),
            ])
            self.capture(self.first, [((7, MAC, IP, "steam"), (1, 4))])
        self.assertEqual(self.report().used, 78)
        for table in ("unassigned_scope", "unassigned_devices", "unassigned_hours"):
            (row,) = self.db.execute(f"SELECT * FROM {table}").fetchall()
            self.assertNotIn(IP, str(tuple(row)))
            self.assertNotIn(MAC, str(tuple(row)))
        self.links()
        (item,) = self.offers()
        self.assertEqual(item["total"], 26)
        old_key = self.db.execute("SELECT secret FROM unassigned_scope").fetchone()[0]
        other = dict(self.cfg, patrol=22)
        self.assertFalse(unassigned.candidates(self.db, other))
        unassigned.record(self.db, other, "different", self.last, [])
        self.assertFalse(self.offers())
        self.assertNotEqual(old_key, self.db.execute("SELECT secret FROM unassigned_scope").fetchone()[0])
        unassigned.clear(self.db)
        self.assertEqual(self.report().used, 78)
