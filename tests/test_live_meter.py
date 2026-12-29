"""Offline reconciliation with interchangeable accounts, service estimates and modes."""

import os
import time
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import attribution, live_meter, pace, state, traffic, traffic_runtime as runtime

CLIENT = "10.0.0.9"
DEVICE = (7, "00:00:00:00:00:01", CLIENT)
SERVER = (7, "02:00:00:00:00:02", "10.0.0.8")
PORTS = runtime.Ports("lan", "wan", (), "10.0.0.1")


class AccountingTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=work))
        state.init()
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Lab')")
            db.execute("INSERT INTO policy VALUES(2,'infrastructure',?,'Server')", (SERVER[1],))
            db.execute("INSERT INTO people(id,full_name,name_key) VALUES(1,'Test User','test user')")
            db.execute("""INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,
                          status,approved_at,approved_by,quota_mode,custom_bytes)
                          VALUES(4,1,1,'test','Test User','test user',?,'active',?,'test','custom',100)""",
                       (state.now(), state.now()))
            db.execute("INSERT INTO acceptance VALUES(4,1,?,'typed','Test User',NULL)", (state.now(),))
            db.execute("""INSERT INTO devices(id,account,browser_key,name,last_login)
                          VALUES(3,4,'browser','Sample',?)""", (state.now(),))
            self.policy = traffic.policy(db)
            traffic.queue_peer(db, 3, (CLIENT, 35173))
            traffic.match_peers(db, {(CLIENT, 35174): DEVICE[:2]}, *self.policy)
            self.assertFalse(traffic.bindings(db, state.config(db), *self.policy))
            traffic.match_peers(db, {(CLIENT, 35173): DEVICE[:2]}, *self.policy)
            self.owners = traffic.bindings(db, state.config(db), *self.policy)
            self.assertEqual(list(self.owners), [DEVICE])

    def test_hourly_reconciliation_and_exact_labels(self):
        readings = {
            (*DEVICE, "youtube"): (5, 18), (*DEVICE, "unknown"): (4, 5),
            (*SERVER, "youtube"): (10, 50), (8, *DEVICE[1:], "unknown"): (1, 2),
        }
        for _ in range(2):
            with state.database(write=True) as db:
                live_meter.record(db, state.config(db), readings, *self.policy, self.owners)
        with state.database() as db:
            cfg = state.config(db)
            report = pace.report(db, cfg, sample=False, now=cfg["as_of"])
            self.assertEqual((report.used, report.crew, report.infrastructure, report.unassigned),
                             (190,64,120,6))
            totals = traffic.status(db, cfg, totals=True)
            self.assertEqual((totals["observed"],totals["classified"]), (190,166))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM usage").fetchone()[0], 1)
            self.assertEqual(state.totals(db, cfg, 1), dict(up=18, down=46))
            self.assertEqual([(x.key,x.total) for x in attribution.breakdown(db,cfg,1)[None]],
                             [("youtube",46),("unknown",18)])
            self.assertNotIn(DEVICE[1], traffic.export(db, cfg))
            self.assertNotIn(CLIENT, traffic.export(db, cfg))

    def test_no_retrospective_credit_or_bypass_on_revocation(self):
        readings = {(*DEVICE,"unknown"): (99,1)}
        with state.database(write=True) as db:
            cfg = state.config(db)
            live_meter.record(db, cfg, readings, *self.policy, {})
            self.assertEqual(list(traffic.allowed(db,cfg,*self.policy)), [DEVICE])
            live_meter.record(db, cfg, readings, *self.policy, self.owners)
            self.assertFalse(list(traffic.allowed(db,cfg,*self.policy)))
            db.execute("UPDATE devices SET revoked=1")
            live_meter.record(db, cfg, readings, *self.policy, self.owners)
            self.assertEqual(traffic.status(db,cfg,totals=True)["unassigned"],200)
            self.assertEqual(state.totals(db,cfg,1), dict(up=99,down=1))

    def test_private_mac_is_measured_but_never_granted_when_required(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_links SET mac='02:11:22:33:44:55'")
            cfg = state.config(db)
            self.assertEqual(traffic.device_status(db,3,CLIENT),"private")
            self.assertFalse(list(traffic.allowed(db,cfg,*self.policy)))
            self.assertTrue(traffic.bindings(db,cfg,*self.policy))
            db.execute("UPDATE traffic_settings SET hardware_only=0")
            self.assertEqual(len(list(traffic.allowed(db,cfg,*self.policy))),1)
            self.assertEqual(traffic.device_status(db,3,"10.0.0.43"),"waiting")

    def test_controller_never_installs_monitor_hooks(self):
        gate = self.enterContext(patch.object(runtime, "traffic_rules"))
        gate.current.return_value = "monitor"
        runtime.reconcile(PORTS)
        gate.apply.assert_not_called()
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?, requested='quota'", (int(time.time()),))
        gate.current.side_effect = ["monitor", "quota", "quota", "quota", "quota", "monitor"]
        runtime.reconcile(PORTS)
        self.assertEqual(gate.apply.call_args.args[4], (DEVICE,))
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=0")
        runtime.reconcile(PORTS)
        self.assertEqual(gate.apply.call_args.args[4:], ((), ()))
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET requested='monitor'")
        runtime.reconcile(PORTS)
        self.assertEqual(gate.apply.call_args.args[0], "monitor")
