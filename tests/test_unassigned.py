"""Automatic, current-cycle assignment of earlier usage on verified hardware links."""

import sqlite3
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

from isolated_state import writable_database

from libertybridge import (
    attribution,
    kernel_meter,
    live_meter,
    pace,
    state,
    traffic,
    unassigned,
)
from libertybridge.kernel_counters import Snapshot

MAC = "00:00:5e:00:53:ab"
OTHER = "00:00:5e:00:53:ac"
PRIVATE = "02:00:00:00:0a:03"
IP = "10.0.0.3"


class UnassignedTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)
        self.cfg = state.config(self.db)
        # Use a timestamp before approval, within this same provider cycle.
        start = datetime.fromisoformat(self.cfg["start"])
        self.first = start + timedelta(minutes=5)
        self.last = start + timedelta(hours=26)
        if self.last >= self.cfg["as_of"]:
            span = self.cfg["as_of"] - start
            self.first, self.last = start + span / 4, start + span / 2
        self.db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Test')")
        for uid in (1, 2):
            name = f"Test User {uid}"
            self.db.execute(
                "INSERT INTO people(id,full_name,name_key) VALUES(?,?,?)", (uid, name, name.lower())
            )
            self.db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,
                   created,status,approved_at,approved_by) VALUES(?,1,?,?,?,?,?,'active',?,?)""",
                (uid, uid, f"crew{uid}", name, name.lower(), state.now(), state.now(), "test"),
            )
            self.db.execute(
                "INSERT INTO acceptance VALUES(?,1,?,'typed',?,NULL)", (uid, state.now(), name)
            )
            self.db.execute(
                "INSERT INTO devices(id,account,browser_key,name,last_login) VALUES(?,?,?,?,?)",
                (uid, uid, "browser", "Sample", state.now()),
            )
        self.cfg = state.config(self.db)

    def links(self, uid=1, mac=MAC, vlan=7, address=IP):
        endpoint = (address, 54321)
        traffic.queue_peer(self.db, uid, endpoint)
        traffic.match_peers(self.db, {endpoint: (vlan, mac)}, *traffic.policy(self.db))

    def capture(self, stamp, chunks):
        live_meter.record(
            self.db, dict(self.cfg, as_of=stamp), dict(chunks), *traffic.policy(self.db), {}
        )

    def report(self):
        return pace.report(self.db, self.cfg, sample=False, now=self.cfg["as_of"])

    def poll(self, readings=None, cfg=None):
        cfg = cfg or self.cfg
        sample = Snapshot("test", datetime.fromisoformat(cfg["start"]), readings or {})
        kernel_meter.commit(self.db, cfg, (sample,), *traffic.policy(self.db))

    def settle(self):
        # Establish a stable owner even if approval happens on an idle link.
        self.poll()
        self.poll()

    def test_previous_usage_moves_once_including_services_and_both_directions(self):
        self.capture(
            self.first,
            [
                ((7, MAC.upper().replace(":", "-"), IP, "steam"), (1, 20)),
                ((7, MAC, IP, "unknown"), (10, 15)),
                ((7, OTHER, IP, "steam"), (2, 3)),
                ((8, MAC, IP, "steam"), (1, 4)),
            ],
        )
        self.capture(self.last, [((7, MAC, "10.0.0.5", "steam"), (2, 7))])
        before = self.report()
        self.assertEqual(before.used, 65)
        self.links()
        self.poll()
        self.assertEqual(self.report(), before)
        self.poll()
        after = self.report()
        self.assertEqual(after.points, before.points)
        self.assertEqual((after.used, after.crew, after.unassigned), (65, 55, 10))
        self.assertEqual(state.totals(self.db, self.cfg, 1), {"up": 13, "down": 42})
        services = attribution.breakdown(self.db, self.cfg, 1)[None]
        self.assertEqual(
            [(e.key, e.up, e.down) for e in services], [("steam", 3, 27), ("unknown", 10, 15)]
        )
        self.poll()
        self.assertEqual(self.report(), after)
        (event,) = self.db.execute("SELECT event FROM audit WHERE actor='bridge'").fetchall()
        self.assertIn("Automatically assigned earlier usage to account #1, device #1", event[0])
        self.assertIn("13 bytes up, 42 bytes down", event[0])
        self.assertNotIn(MAC, event[0])
        live = traffic.status(self.db, self.cfg, totals=True)
        self.assertEqual(
            (live["mode"], live["observed"], live["assigned"], live["unassigned"]),
            ("monitor", 65, 55, 10),
        )

    def test_private_addresses_never_match_even_after_upgrade_or_when_permitted(self):
        link = (7, PRIVATE, IP)
        self.capture(self.first, [((*link, "steam"), (1, 20))])
        self.assertEqual(self.db.execute("SELECT entries FROM unassigned_scope").fetchone()[0], 0)
        # Reproduce a private match already indexed and pinned before upgrading.
        secret = self.db.execute("SELECT secret FROM unassigned_scope").fetchone()[0]
        self.db.execute(
            "INSERT INTO unassigned_devices VALUES(1,?,1)", (unassigned._tag(secret, 7, PRIVATE),)
        )
        self.db.execute("""INSERT INTO unassigned_hours
                           SELECT 1,window,service,stamp,stamp,uploaded,downloaded FROM traffic_hours""")
        self.db.execute("UPDATE unassigned_scope SET entries=1")
        self.links(mac=PRIVATE)
        self.settle()
        self.db.execute("UPDATE traffic_settings SET hardware_only=0")
        self.poll({link: (2, 5)})
        self.assertEqual(state.totals(self.db, self.cfg, 1), {"up": 2, "down": 5})
        self.assertEqual(self.report().unassigned, 21)
        self.assertFalse(self.db.execute("SELECT 1 FROM audit").fetchone())

    def test_approval_signature_pause_and_bypass_checked_before_idle_assignment(self):
        self.capture(self.first, [((7, MAC, IP, "steam"), (1, 20))])
        self.db.execute("UPDATE accounts SET status='pending' WHERE id=1")
        self.links()
        self.settle()
        self.assertEqual(self.report().crew, 0)
        self.assertIsNone(self.db.execute("SELECT account FROM unassigned_devices").fetchone()[0])
        self.db.execute("UPDATE accounts SET status='active' WHERE id=1")
        self.db.execute("DELETE FROM acceptance WHERE account=1")
        traffic.match_peers(self.db, {(IP, 54321): (7, MAC)}, *traffic.policy(self.db))
        self.settle()
        self.assertEqual(self.report().crew, 0)
        self.db.execute(
            "INSERT INTO acceptance VALUES(1,1,?,'typed','Test User 1',NULL)",
            (self.cfg["as_of"].isoformat(),),
        )
        self.db.execute("UPDATE devices SET paused=1")
        self.settle()
        self.assertEqual(self.report().crew, 0)
        self.db.execute("UPDATE devices SET paused=0")
        self.db.execute("INSERT INTO policy VALUES(2,'infrastructure',?,'Server')", (MAC,))
        self.settle()
        self.assertEqual(self.report().unassigned, 21)
        self.db.execute("DELETE FROM policy WHERE id=2")
        self.settle()
        self.assertEqual(self.report().crew, 21)

    def test_bad_source_rolls_back_one_device_without_stopping_the_meter(self):
        self.capture(
            self.first,
            [
                ((7, MAC, IP, "steam"), (1, 20)),
                ((7, MAC, IP, "youtube"), (3, 40)),
                ((7, OTHER, "10.0.0.4", "steam"), (1, 2)),
            ],
        )
        self.links()
        self.links(uid=2, mac=OTHER, address="10.0.0.4")
        self.poll()
        self.db.execute("UPDATE traffic_hours SET uploaded=0 WHERE service='youtube'")
        with self.assertLogs("libertybridge.traffic", level="WARNING"):
            self.poll({(7, OTHER, "10.0.0.4"): (11, 12)})
        self.assertEqual(state.totals(self.db, self.cfg, 1), {"up": 0, "down": 0})
        self.assertEqual(state.totals(self.db, self.cfg, 2), {"up": 12, "down": 14})
        self.assertEqual(self.report().unassigned, 61)
        self.assertEqual(self.db.execute("SELECT entries FROM unassigned_scope").fetchone()[0], 2)
        self.assertFalse(self.db.execute("SELECT 1 FROM service_usage WHERE person=1").fetchone())

    def test_existing_usage_does_not_change_owner_when_a_device_is_shared(self):
        self.capture(self.first, [((7, MAC, IP, "steam"), (1, 7))])
        self.links()
        self.poll()
        self.poll({(7, MAC, IP): (4, 50)})
        self.assertEqual(self.report().crew, 62)
        self.capture(self.last, [((7, MAC, IP, "steam"), (1, 3))])
        self.links(uid=2)
        self.db.execute("DELETE FROM device_conflicts")
        self.poll({(7, MAC, IP): (4, 50)})
        self.poll({(7, MAC, IP): (4, 50)})
        self.assertEqual(state.totals(self.db, self.cfg, 1), {"up": 5, "down": 57})
        self.assertEqual(state.totals(self.db, self.cfg, 2), {"up": 0, "down": 0})
        self.assertEqual(self.report().unassigned, 4)

    def test_handoff_before_first_unassigned_interval_stays_ambiguous(self):
        self.links()
        self.links(uid=2)
        self.capture(self.last, [((7, MAC, IP, "steam"), (1, 3))])
        self.db.execute("DELETE FROM device_conflicts")
        self.settle()
        self.assertEqual(self.report().unassigned, 4)
        self.assertEqual(self.report().crew, 0)

    def test_second_ip_is_batched_without_duplicate_charges_or_audit_flood(self):
        self.links()
        # Simulate a minute inside the cycle even when the real clock is near reset.
        base = datetime.fromisoformat(self.cfg["start"]) + timedelta(hours=1)
        self.db.execute("UPDATE accounts SET approved_at=?", (base.isoformat(),))
        self.db.execute("UPDATE acceptance SET accepted_at=?", (base.isoformat(),))
        self.poll(cfg=dict(self.cfg, as_of=base))
        second = (7, MAC, "2001:db8::1")
        for i in range(1, 22):
            cfg = dict(self.cfg, as_of=base + timedelta(seconds=i * 3))
            self.poll({second: (i, i * 2)}, cfg)
        self.assertEqual(self.report().unassigned, 0)
        self.assertEqual(state.totals(self.db, self.cfg, 1), {"up": 21, "down": 42})
        self.assertEqual(self.db.execute("SELECT count(*) FROM audit").fetchone()[0], 1)

    def test_aborted_transfer_cannot_commit_a_checkpoint(self):
        self.capture(self.first, [((7, MAC, IP, "steam"), (1, 7))])
        self.links()
        self.poll()
        self.db.execute("""CREATE TEMP TRIGGER abort_transfer BEFORE INSERT ON audit
                           BEGIN SELECT RAISE(ROLLBACK, 'abort transfer'); END""")
        with self.assertRaisesRegex(sqlite3.Error, "abort transfer"):
            self.poll()
        self.assertFalse(self.db.in_transaction)

    def test_legacy_aggregate_counts_but_cannot_be_attached(self):
        window = live_meter._window(self.cfg, self.first)
        self.db.execute(
            "INSERT INTO traffic_hours VALUES(1,?,?,'unassigned','steam',17,19)",
            (window, self.first.isoformat()),
        )
        self.links()
        self.settle()
        self.assertEqual(self.report().unassigned, 36)
        self.capture(self.first, [((7, MAC, IP, "steam"), (10, 11))])
        self.poll()
        report = self.report()
        self.assertEqual((report.used, report.crew, report.unassigned), (57, 21, 36))

    def test_new_cycle_destroys_earlier_matches_without_backfill(self):
        self.capture(self.first, [((7, MAC, IP, "steam"), (2, 12))])
        self.links()
        start = datetime.fromisoformat(self.cfg["end"])
        other = dict(
            self.cfg, start=start.isoformat(), end=(start + timedelta(days=30)).isoformat()
        )
        unassigned.record(self.db, other, "next", start, [])
        self.settle()
        self.assertEqual(self.report().unassigned, 14)
        self.assertEqual(self.report().crew, 0)

    def test_bounded_index_expires_without_erasing_plan_usage(self):
        with patch.object(unassigned, "_MAX_DEVICES", 1), patch.object(unassigned, "_MAX_ROWS", 1):
            self.capture(
                self.first,
                [
                    ((7, MAC, IP, "steam"), (1, 20)),
                    ((7, MAC, IP, "youtube"), (1, 40)),
                    ((7, OTHER, IP, "steam"), (1, 10)),
                ],
            )
            self.capture(self.first, [((7, MAC, IP, "steam"), (1, 4))])
        self.assertEqual(self.report().used, 78)
        for table in ("unassigned_scope", "unassigned_devices", "unassigned_hours"):
            (row,) = self.db.execute(f"SELECT * FROM {table}").fetchall()
            self.assertNotIn(IP, str(tuple(row)))
            self.assertNotIn(MAC, str(tuple(row)))
        self.links()
        old_key = self.db.execute("SELECT secret FROM unassigned_scope").fetchone()[0]
        other = dict(self.cfg, patrol=22)
        unassigned.record(self.db, other, "different", self.last, [])
        self.assertNotEqual(
            old_key, self.db.execute("SELECT secret FROM unassigned_scope").fetchone()[0]
        )
        unassigned.clear(self.db)
        self.settle()
        self.assertEqual(self.report().unassigned, 78)
