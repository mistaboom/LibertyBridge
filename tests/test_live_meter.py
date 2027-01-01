"""Offline reconciliation with interchangeable accounts, service estimates and modes."""

import os
import time
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from isolated_state import fresh_state

from libertybridge import attribution, live_meter, manual_devices, pace, state, traffic
from libertybridge import traffic_runtime as runtime

CLIENT = "10.0.0.9"
DEVICE = (7, "00:00:00:00:00:01", CLIENT)
SERVER = (7, "02:00:00:00:00:02", "10.0.0.8")
PORTS = runtime.Ports("lan", "wan", (), "10.0.0.1")


class AccountingTests(unittest.TestCase):
    def setUp(self):
        fresh_state(self)
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Lab')")
            db.execute("INSERT INTO policy VALUES(2,'infrastructure',?,'Server')", (SERVER[1],))
            db.execute(
                "INSERT INTO people(id,full_name,name_key) VALUES(1,'Test User','test user')"
            )
            db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,
                          status,approved_at,approved_by,quota_mode,custom_bytes)
                          VALUES(4,1,1,'test','Test User','test user',?,'active',?,'test','custom',100)""",
                (state.now(), state.now()),
            )
            db.execute(
                "INSERT INTO acceptance VALUES(4,1,?,'typed','Test User',NULL)", (state.now(),)
            )
            db.execute(
                """INSERT INTO devices(id,account,browser_key,name,last_login)
                          VALUES(3,4,'browser','Sample',?)""",
                (state.now(),),
            )
            self.policy = traffic.policy(db)
            traffic.queue_peer(db, 3, (CLIENT, 35173))
            traffic.match_peers(db, {(CLIENT, 35174): DEVICE[:2]}, *self.policy)
            self.assertFalse(traffic.bindings(db, state.config(db), *self.policy))
            traffic.match_peers(db, {(CLIENT, 35173): DEVICE[:2]}, *self.policy)
            self.owners = traffic.bindings(db, state.config(db), *self.policy)
            self.assertEqual(list(self.owners), [DEVICE])

    def test_hourly_reconciliation_and_exact_labels(self):
        readings = {
            (*DEVICE, "youtube"): (5, 18),
            (*DEVICE, "unknown"): (4, 5),
            (*SERVER, "youtube"): (10, 50),
            (8, *DEVICE[1:], "unknown"): (1, 2),
        }
        for _ in range(2):
            with state.database(write=True) as db:
                live_meter.record(db, state.config(db), readings, *self.policy, self.owners)
        with state.database() as db:
            cfg = state.config(db)
            report = pace.report(db, cfg, sample=False, now=cfg["as_of"])
            self.assertEqual(
                (report.used, report.crew, report.infrastructure, report.unassigned),
                (190, 64, 120, 6),
            )
            totals = traffic.status(db, cfg, totals=True)
            self.assertEqual((totals["observed"], totals["classified"]), (190, 166))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM usage").fetchone()[0], 1)
            self.assertEqual(state.totals(db, cfg, 1), dict(up=18, down=46))
            self.assertEqual(
                [(x.key, x.total) for x in attribution.breakdown(db, cfg, 1)[None]],
                [("youtube", 46), ("unknown", 18)],
            )
            self.assertNotIn(DEVICE[1], traffic.export(db, cfg))
            self.assertNotIn(CLIENT, traffic.export(db, cfg))

    def test_no_retrospective_credit_or_bypass_on_revocation(self):
        readings = {(*DEVICE, "unknown"): (99, 1)}
        with state.database(write=True) as db:
            cfg = state.config(db)
            live_meter.record(db, cfg, readings, *self.policy, {})
            self.assertEqual(list(traffic.allowed(db, cfg, *self.policy)), [DEVICE])
            live_meter.record(db, cfg, readings, *self.policy, self.owners)
            self.assertFalse(list(traffic.allowed(db, cfg, *self.policy)))
            db.execute("UPDATE devices SET revoked=1")
            live_meter.record(db, cfg, readings, *self.policy, self.owners)
            self.assertEqual(traffic.status(db, cfg, totals=True)["unassigned"], 200)
            self.assertEqual(state.totals(db, cfg, 1), dict(up=99, down=1))

    def test_partial_evidence_reconciles_with_legacy_owner_and_unknown_bytes(self):
        import csv
        from io import StringIO

        legacy = {"net_aws": (1, 9), "unknown": (6, 54)}
        current = {
            "net_aws__tls": (2, 18),
            "net_aws__udp": (3, 27),
            "unknown_tcp": (4, 36),
            "unknown_udp": (5, 45),
            "proto_tls": (7, 63),
            "youtube": (8, 72),
        }
        with state.database(write=True) as db:
            cfg = state.config(db)
            # An upgrade can change the available labels inside an existing hour.
            for batch in (legacy, current):
                readings = {(*DEVICE, key): pair for key, pair in batch.items()}
                live_meter.record(db, cfg, readings, *self.policy, self.owners)

        with state.database() as db:
            totals = traffic.status(db, cfg, totals=True)
            expected = {"classified": 80, "network": 60, "protocol": 70, "unidentified": 150}
            self.assertEqual({key: totals[key] for key in expected}, expected)
            self.assertEqual(totals["observed"], sum(expected.values()))
            self.assertEqual(state.totals(db, cfg, 1), {"up": 36, "down": 324})
            amounts = legacy | current
            for rows in (
                totals["services"],
                attribution.usage_month(db, cfg, 1),
                attribution.breakdown(db, cfg, 1)[None],
            ):
                self.assertEqual(attribution.coverage(rows), expected)
                self.assertCountEqual(
                    ((row.key, (row.up, row.down)) for row in rows), amounts.items()
                )
            exported = csv.DictReader(StringIO(traffic.export(db, cfg)))
            self.assertCountEqual(
                (
                    (
                        row["category"],
                        row["service_estimate"],
                        int(row["upload_bytes"]),
                        int(row["download_bytes"]),
                    )
                    for row in exported
                ),
                (("assigned", key, up, down) for key, (up, down) in amounts.items()),
            )

    def test_private_mac_is_measured_but_never_granted_when_required(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_links SET mac='02:11:22:33:44:55'")
            cfg = state.config(db)
            self.assertEqual(traffic.device_status(db, 3, CLIENT), "private")
            self.assertFalse(list(traffic.allowed(db, cfg, *self.policy)))
            self.assertTrue(traffic.bindings(db, cfg, *self.policy))
            db.execute("UPDATE traffic_settings SET hardware_only=0")
            self.assertEqual(len(list(traffic.allowed(db, cfg, *self.policy))), 1)
            self.assertEqual(traffic.device_status(db, 3, "10.0.0.43"), "waiting")

    def test_only_explicit_unlimited_bypasses_the_balance_read(self):
        with state.database(write=True) as db:
            cfg = state.config(db)
            db.execute("UPDATE accounts SET custom_bytes=NULL")
            self.assertFalse(list(traffic.allowed(db, cfg, *self.policy)))
            db.execute("UPDATE accounts SET quota_mode='unlimited'")
            with patch.object(state, "balance", side_effect=AssertionError):
                self.assertEqual(list(traffic.allowed(db, cfg, *self.policy)), [DEVICE])

    def add_manual(self, db, mac):
        account = db.execute("SELECT * FROM accounts WHERE id=4").fetchone()
        return manual_devices.register(db, account, 3, CLIENT, {"name": "Console", "mac": mac})

    def test_manual_device_requires_observation_and_shares_one_quota(self):
        console = (7, "00:00:00:00:00:4a", "10.0.0.71")
        with state.database(write=True) as db:
            cfg = state.config(db)
            device = self.add_manual(db, console[1])
            watched = manual_devices.match(db, {}, {console}, *self.policy)
            self.assertEqual(list(traffic.allowed(db, cfg, *self.policy)), [DEVICE])
            for wrong in (
                (0, *console[1:]),
                (7, console[1], "198.51.100.1"),
                (7, console[1], CLIENT),
                (7, console[1], "2001:db8::1"),
            ):
                manual_devices.match(db, watched, {wrong}, *self.policy)
                self.assertEqual(list(traffic.allowed(db, cfg, *self.policy)), [DEVICE])
            manual_devices.match(db, watched, {console}, *self.policy)
            self.assertCountEqual(traffic.allowed(db, cfg, *self.policy), [DEVICE, console])
            readings = {(*console, "unknown"): (5, 35)}
            live_meter.record(db, cfg, readings, *self.policy, self.owners)
            self.assertEqual(traffic.status(db, cfg, totals=True)["unassigned"], 40)
            self.assertEqual(state.totals(db, cfg, 1), {"up": 0, "down": 0})
            owners = traffic.bindings(db, cfg, *self.policy)
            readings[(*DEVICE, "unknown")] = (10, 50)
            live_meter.record(db, cfg, readings, *self.policy, owners)
            self.assertEqual(state.device_totals(db, cfg, 1), {3: 60, device: 40})
            self.assertFalse(list(traffic.allowed(db, cfg, *self.policy)))
            live_meter.sites(
                db,
                cfg,
                {(console, "example.org"): (5, 35), (DEVICE, "example.com"): (10, 50)},
                owners,
            )
            self.assertEqual(
                [row[0] for row in db.execute("SELECT domain FROM personal_sites")], ["example.com"]
            )

    def test_unlisted_private_subnet_supports_login_and_manual_grants_on_new_vlan(self):
        browser = (4094, DEVICE[1], "172.20.45.14")
        console = (4094, "00:00:00:00:00:4a", "172.20.45.19")
        with state.database(write=True) as db:
            cfg = state.config(db)
            endpoint = browser[2], 42424
            traffic.queue_peer(db, 3, endpoint)
            traffic.match_peers(db, {endpoint: browser[:2]}, *self.policy)
            account = db.execute("SELECT * FROM accounts WHERE id=4").fetchone()
            manual_devices.register(db, account, 3, browser[2], {"name": "TV", "mac": console[1]})
            manual_devices.match(db, manual_devices.watch(db), {console}, *self.policy)
            self.assertCountEqual(traffic.allowed(db, cfg, *self.policy), [browser, console])
            self.assertEqual(traffic.policy(db), self.policy)

    def test_pending_registration_withholds_manual_grant_without_revoking_registration(self):
        from libertybridge import accounts

        console = (7, "00:00:5e:00:53:4a", "10.0.0.71")
        with state.database(write=True) as db:
            cfg = state.config(db)
            self.add_manual(db, console[1])
            watched = manual_devices.watch(db)
            manual_devices.match(db, watched, {console}, *self.policy)
            self.assertIn(console, traffic.allowed(db, cfg, *self.policy))
            applicant = accounts.insert_pending(
                db,
                cfg,
                {
                    "username": "new",
                    "first_name": "Alex",
                    "last_name": "Example",
                },
                None,
            )
            device = accounts.bind_browser(db, applicant["id"], "browser", "Tablet")
            client = (console[2], 12345)
            traffic.queue_peer(db, device, client)
            pending = traffic.match_peers(db, {client: console[:2]}, *self.policy)
            manual_devices.match(db, watched, {console}, *self.policy, pending=pending)
            self.assertEqual(list(traffic.allowed(db, cfg, *self.policy)), [DEVICE])
            self.assertEqual(manual_devices.watch(db), watched)
            self.assertIsNone(db.execute("SELECT 1 FROM device_conflicts").fetchone())

    def test_manual_dhcp_and_browser_precedence(self):
        mac = "00:00:00:00:00:4a"
        old, new = (7, mac, "10.0.0.3"), (7, mac, "10.0.0.4")
        with state.database(write=True) as db:
            cfg = state.config(db)
            device = self.add_manual(db, mac)
            watched = manual_devices.watch(db)
            for seen, expected in [
                ({old}, [old]),
                ({new}, [new]),
                (set(), [new]),
                ({new, old}, []),
            ]:
                manual_devices.match(db, watched, seen, *self.policy)
                self.assertCountEqual(traffic.allowed(db, cfg, *self.policy), [DEVICE, *expected])
            manual_devices.match(db, watched, {new}, *self.policy)
            endpoint = (new[2], 35173)
            traffic.queue_peer(db, 3, endpoint)
            traffic.match_peers(db, {endpoint: new[:2]}, *self.policy)
            manual_devices.match(db, watched, {old}, *self.policy)
            self.assertFalse(manual_devices.watch(db))
            self.assertTrue(
                db.execute("SELECT revoked FROM devices WHERE id=?", (device,)).fetchone()[0]
            )
            self.assertEqual(traffic.bindings(db, cfg, *self.policy)[new][0], 3)

    def test_manual_private_address_pause_and_revocation(self):
        link = (7, "02:00:00:00:00:4a", "10.0.0.4")
        with state.database(write=True) as db:
            cfg = state.config(db)
            db.execute("UPDATE traffic_settings SET hardware_only=0")
            device = self.add_manual(db, link[1])
            watched = manual_devices.watch(db)
            manual_devices.match(db, watched, {link}, *self.policy)
            self.assertIn(link, traffic.allowed(db, cfg, *self.policy))
            db.execute("UPDATE traffic_settings SET hardware_only=1")
            self.assertIn(link, traffic.bindings(db, cfg, *self.policy))
            self.assertNotIn(link, traffic.allowed(db, cfg, *self.policy))
            db.execute("UPDATE traffic_settings SET hardware_only=0")
            db.execute("UPDATE devices SET paused=1 WHERE id=?", (device,))
            self.assertNotIn(link, traffic.allowed(db, cfg, *self.policy))
            db.execute("UPDATE devices SET revoked=1 WHERE id=?", (device,))
            self.assertFalse(manual_devices.watch(db))
            self.assertNotEqual(self.add_manual(db, link[1]), device)
            manual_devices.match(db, watched, {link}, *self.policy)
            self.assertNotIn(link, traffic.bindings(db, cfg, *self.policy))

    def test_v9_upgrade_preserves_browser_links_and_signatures(self):
        with state.database(write=True) as db:
            db.execute("DROP TRIGGER release_manual_device")
            db.execute("DROP TABLE manual_devices")
            db.execute("PRAGMA user_version=9")
            receipt = db.execute("SELECT * FROM acceptance").fetchone()
        state.init()
        state.init()
        with state.database() as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            self.assertEqual(db.execute("SELECT * FROM acceptance").fetchone(), receipt)
            self.assertEqual(list(traffic.allowed(db, state.config(db), *self.policy)), [DEVICE])
            self.assertFalse(manual_devices.watch(db))

    def test_controller_never_installs_monitor_access_gate(self):
        gate = self.enterContext(patch.object(runtime, "traffic_rules"))
        gate.current.return_value = "monitor"
        runtime.reconcile(PORTS)
        gate.apply.assert_not_called()
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?, requested='quota'", (int(time.time()),))
        gate.current.side_effect = ["monitor", "quota", "quota", "quota", "quota", "monitor"]
        runtime.reconcile(PORTS)
        self.assertEqual(gate.apply.call_args_list[0].args[0], "block")
        self.assertTrue(gate.apply.call_args_list[0].kwargs["install_only"])
        self.assertEqual(gate.apply.call_args.args[4], (DEVICE,))
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=0")
        runtime.reconcile(PORTS)
        self.assertEqual(gate.apply.call_args.args[4:], ((), ()))
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET requested='monitor'")
        runtime.reconcile(PORTS)
        self.assertEqual(gate.apply.call_args.args[0], "monitor")

    def test_startup_requires_new_meter_and_counters_in_every_mode(self):
        gate = self.enterContext(patch.object(runtime, "traffic_rules"))
        for mode in ("monitor", "quota", "block"):
            with self.subTest(mode=mode):
                gate.reset_mock()
                gate.current.side_effect = None
                gate.current.return_value = "startup"
                with state.database(write=True) as db:
                    db.execute(
                        "UPDATE traffic_state SET capture=unixepoch(), capture_seq=5, requested=?",
                        (mode,),
                    )
                runtime.reconcile(PORTS, started=5)
                runtime.reconcile(PORTS, started=4, counters_ok=False)
                gate.apply.assert_not_called()
                gate.current.side_effect = ["startup", mode]
                runtime.reconcile(PORTS, started=4)
                self.assertEqual(gate.apply.call_count, 1)
                self.assertEqual(gate.apply.call_args.args[0], mode)

    def test_default_monitor_row_without_policy_cannot_release_a_boot_block(self):
        gate = self.enterContext(patch.object(runtime, "traffic_rules"))
        gate.current.return_value = "block"
        with state.database(write=True) as db:
            db.execute("DELETE FROM policy")
        with self.assertRaises(ValueError):
            runtime.reconcile(PORTS)
        gate.apply.assert_not_called()

    def test_new_controller_requires_a_new_meter_sample_and_blocks_on_stop(self):
        from threading import Event

        gate = self.enterContext(patch.object(runtime, "traffic_rules"))
        gate.current.return_value = "quota"
        start = 12
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET capture=unixepoch(),capture_seq=?,requested='quota'",
                (start,),
            )
        runtime.reconcile(PORTS, started=start)
        self.assertEqual(gate.apply.call_args.args[4:], ((), ()))
        with state.database() as db:
            info = traffic.status(db, None)
            self.assertFalse(info["healthy"])
            self.assertEqual(info["grant_state"], "meter_wait")
            self.assertEqual((info["granted_devices"], info["granted_infrastructure"]), (0, 0))
        stop = Event()
        stop.set()
        runtime.control(PORTS, stop)
        self.assertEqual(gate.apply.call_args.args[0], "block")
        self.assertEqual(gate.apply.call_args.args[4:], ((), ()))

    def test_new_sample_after_clock_correction_and_expired_grant_report(self):
        gate = self.enterContext(patch.object(runtime, "traffic_rules"))
        gate.current.return_value = "quota"
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET capture=unixepoch()+3600,capture_seq=9,requested='quota'"
            )
        runtime.reconcile(PORTS, started=9)
        self.assertEqual(gate.apply.call_args.args[4:], ((), ()))
        with state.database(write=True) as db:
            self.assertEqual(traffic.status(db, None)["grant_state"], "meter_stale")
            db.execute("UPDATE traffic_state SET capture=unixepoch(),capture_seq=capture_seq+1")
        runtime.reconcile(PORTS, started=9)
        gate.verify_grants.assert_called_with(PORTS.lan, PORTS.router, (DEVICE,), {SERVER[1]})
        with state.database(write=True) as db:
            info = traffic.status(db, None)
            self.assertTrue(
                info["healthy"] and info["meter_healthy"] and info["controller_healthy"]
            )
            self.assertEqual((info["granted_devices"], info["granted_infrastructure"]), (1, 1))
            self.assertEqual(
                db.execute("SELECT management_address FROM traffic_state").fetchone()[0],
                PORTS.address,
            )
            db.execute("UPDATE traffic_state SET controller=unixepoch()-7")
            info = traffic.status(db, None)
            self.assertFalse(info["healthy"] or info["controller_healthy"])
            self.assertEqual(info["grant_state"], "controller_stale")
            self.assertIsNone(info["granted_devices"])
            self.assertIsNone(info["granted_infrastructure"])

    def test_failed_readback_installs_block_and_suppresses_grant_counts(self):
        gate = self.enterContext(patch.object(runtime, "traffic_rules"))
        gate.current.side_effect = ["quota", "block"]
        gate.verify_grants.side_effect = RuntimeError("incomplete snapshot")
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=unixepoch(),requested='quota'")
            info = traffic.status(db, None)
            self.assertFalse(info["healthy"] or info["controller_healthy"])
            self.assertIsNone(info["controller_age"])
            self.assertTrue(info["meter_healthy"])
        runtime.reconcile(PORTS)
        self.assertEqual(gate.apply.call_args.args[0], "block")
        with state.database() as db:
            info = traffic.status(db, None)
            self.assertFalse(info["healthy"] or info["ready"])
            self.assertEqual(info["grant_state"], "fault")
            self.assertIsNone(info["granted_devices"])

    def test_restored_database_and_stale_or_pending_modes_are_degraded(self):
        with state.database(write=True) as db:
            self.assertFalse(traffic.status(db, None)["enabled"])
            for change in ("mode='block'", "mode='monitor',management_address='10.0.0.1'"):
                db.execute(f"UPDATE traffic_state SET {change}")
                info = traffic.status(db, None)
                self.assertTrue(info["enabled"] and info["error"])
                self.assertFalse(info["healthy"])
            db.execute("UPDATE traffic_state SET controller=unixepoch()")
            self.assertIn("meter", traffic.status(db, None)["error"])
            db.execute("UPDATE traffic_state SET capture=unixepoch(),requested='quota'")
            info = traffic.status(db, None)
            self.assertIn("Waiting", info["error"])
            self.assertFalse(info["healthy"])

    def test_unsupported_timestamp_advances_only_on_new_copies(self):
        import socket
        from threading import Event
        from unittest.mock import Mock

        from test_observe import packet

        from libertybridge import policy_index
        from libertybridge.observe import Observer

        stop = Event()
        with patch("libertybridge.observe.socket.socket"):
            source = Observer("lan", router="wan")
        frame, *_ = packet()
        short = frame[:-7]  # Strip padding and one byte of the declared IP datagram.
        clock = self.enterContext(patch.object(runtime, "time"))
        clock.monotonic.return_value = 0
        samples = iter([(1000, 0), (1001, 1), (1002, 0), (1003, 2), (1004, 0)])
        reports = []

        def poll(networks, delay, *, changed):
            clock.time.return_value, copies = next(samples)
            for _ in range(copies):
                source._frame({}, None, "wan", socket.PACKET_OUTGOING, short, None, 0)
            with state.database() as db:
                reports.append(
                    tuple(
                        db.execute(
                            "SELECT unsupported,last_unsupported FROM traffic_state"
                        ).fetchone()
                    )
                )
            if clock.time.return_value == 1002:
                clock.monotonic.return_value = 301
            if clock.time.return_value == 1004:
                stop.set()
            return ()

        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET unsupported=2")
        source.poll_billing = Mock(side_effect=poll)
        source.refresh = Mock()
        self.enterContext(patch.object(policy_index, "Index"))
        self.enterContext(patch.object(runtime.Ports, "load", return_value=PORTS))
        self.enterContext(patch.object(runtime, "ParallelObserver", return_value=source))
        with self.assertLogs(runtime.LOG, "INFO") as logs:
            runtime.observe(PORTS, stop)
        source.refresh.assert_called_once()
        self.assertIn("unsupported=1 short_ipv4=1", logs.output[-3])
        # One periodic report, then the remaining two copies at shutdown.
        detail = "short_ipv4 port=router direction=egress vlan=no declared_ip=40 available_ip=39"
        self.assertIn(f"sampled=1/1 | {detail} protocol=TCP copies=1", logs.output[-2])
        self.assertIn(f"sampled=2/2 | {detail} protocol=TCP copies=2", logs.output[-1])
        self.assertEqual(reports, [(2, 0), (2, 0), (3, 1001), (3, 1001), (5, 1003)])
        with state.database() as db:
            row = db.execute(
                "SELECT unsupported,last_unsupported,capture FROM traffic_state"
            ).fetchone()
            self.assertEqual(tuple(row), (5, 1003, 1004))

    def test_port_identity_includes_both_adapter_indices_and_bridge_index(self):
        from pathlib import Path

        work = Path(self.enterContext(TemporaryDirectory()))
        interfaces = work / "links"
        bridge = interfaces / "br-test"
        (bridge / "brif").mkdir(parents=True)
        (bridge / "ifalias").write_text("LibertyBridge")
        (bridge / "address").write_text(SERVER[1])
        (bridge / "ifindex").write_text("3")
        for index, (role, mac) in enumerate((("lan", DEVICE[1]), ("router", SERVER[1])), 4):
            (work / role).write_text(f"{role} {mac}")
            adapter = interfaces / role
            (adapter / "brport").mkdir(parents=True)
            (adapter / "ifindex").write_text(str(index))
            (adapter / "address").write_text(mac)
            (bridge / "brif" / role).symlink_to(adapter / "brport")
        self.enterContext(
            patch.dict(
                os.environ,
                CREDENTIALS_DIRECTORY=str(work),
                LB_INTERFACE=bridge.name,
                LB_CREW_HOST=PORTS.address,
            )
        )
        self.enterContext(
            patch.object(
                runtime,
                "Path",
                side_effect=lambda path: interfaces if path == "/sys/class/net" else Path(path),
            )
        )
        before = runtime.Ports.load()
        self.assertEqual(before.indices, (4, 5, 3))
        (interfaces / "router" / "ifindex").write_text("6")
        self.assertNotEqual(before, runtime.Ports.load())
        (interfaces / "router" / "address").write_text(DEVICE[1])
        with self.assertRaisesRegex(ValueError, "identity"):
            runtime.Ports.load()

    def test_reenumerated_adapter_reopens_sockets_without_billing_packet_copies(self):
        from dataclasses import replace
        from datetime import UTC, datetime
        from threading import Event
        from unittest.mock import Mock

        from libertybridge import policy_index
        from libertybridge.observe import Interval

        original = replace(PORTS, indices=(3, 4, 5))
        restored = replace(PORTS, indices=(7, 4, 5))
        stop = Event()
        first = Mock(drops=2, unsupported=0, attachments=set())
        second = Mock(drops=1, unsupported=0, attachments=set())
        first.take_frame_details.return_value = second.take_frame_details.return_value = ""
        second.peers.return_value = {}
        first.poll_billing.return_value = (
            Interval(datetime.now(UTC), {(*DEVICE, "unknown"): (84, 0)}),
        )

        def recovered(networks, delay, *, changed):
            first.close.assert_called_once()
            first.peers.assert_not_called()
            with state.database() as db:
                self.assertEqual(
                    tuple(db.execute("SELECT capture,capture_seq FROM traffic_state").fetchone()),
                    (0, 8),
                )
            stop.set()
            return (Interval(datetime.now(UTC), {(*DEVICE, "unknown"): (84, 84)}),)

        second.poll_billing.side_effect = recovered
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=unixepoch(),capture_seq=8")
        self.enterContext(patch.object(policy_index, "Index"))
        self.enterContext(patch.object(runtime.Ports, "load", return_value=restored))
        factory = self.enterContext(
            patch.object(runtime, "ParallelObserver", side_effect=[first, second])
        )
        with self.assertLogs(runtime.LOG, "WARNING"):
            runtime.observe(original, stop)
        self.assertEqual(factory.call_count, 2)
        second.close.assert_called_once()
        self.assertIn(DEVICE[1], second.watch_macs)
        with state.database() as db:
            cfg = state.config(db)
            self.assertEqual(state.totals(db, cfg, 1), dict(up=0, down=0))
            self.assertTrue(traffic.status(db, cfg)["meter_healthy"])
            row = db.execute(
                "SELECT drops,capture_seq,management_address FROM traffic_state"
            ).fetchone()
            self.assertEqual(tuple(row), (3, 9, PORTS.address))

    def test_prompt_requires_live_quota_and_failure_blocks_external_access(self):
        ports = runtime.Ports("lan", "wan", (), "10.0.0.1", "br-test", "02:00:00:00:00:03")
        gate = runtime.traffic_rules
        mode = self.enterContext(patch.object(gate, "current", return_value="monitor"))
        apply = self.enterContext(patch.object(gate, "apply"))
        self.enterContext(patch.object(gate, "verify_grants"))
        with state.database(write=True) as db:
            db.execute("UPDATE portal_settings SET mode='on'")
            db.execute("UPDATE traffic_state SET capture=unixepoch()")
        runtime.reconcile(ports)
        apply.assert_not_called()
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET requested='quota'")
        mode.return_value = "quota"
        apply.side_effect = [RuntimeError(), None, None]
        runtime.reconcile(ports)
        attempt, fallback = apply.call_args_list
        self.assertEqual(
            attempt.kwargs["prompt"], gate.Prompt(ports.bridge, ports.address, ports.bridge_mac)
        )
        self.assertEqual(attempt.args[4], (DEVICE,))
        self.assertEqual(fallback.args[0], "block")
        self.assertEqual(fallback.args[4:], ((), ()))
        self.assertFalse(fallback.kwargs.get("prompt"))
        with state.database() as db:
            self.assertFalse(traffic.status(db, None)["ready"])
        runtime.reconcile(ports)
        self.assertEqual(apply.call_args, attempt)
        apply.side_effect = None
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=0")
        runtime.reconcile(ports)
        self.assertIsNone(apply.call_args.kwargs["prompt"])

    def test_app_site_and_fallbacks_reconcile_without_exposing_domains(self):
        import sqlite3
        from contextlib import closing

        from libertybridge import cli

        readings = {
            (*DEVICE, "netflix"): (4, 80),
            (*DEVICE, "net_aws"): (3, 40),
            (*DEVICE, "proto_quic"): (2, 20),
            (*DEVICE, "site"): (10, 100),
            (*DEVICE, "unknown"): (1, 10),
        }
        for _ in range(2):
            with state.database(write=True) as db:
                cfg = state.config(db)
                live_meter.record(db, cfg, readings, *self.policy, self.owners)
                # Missing details remain in the generic bucket, e.g. after a site cap.
                live_meter.sites(db, cfg, {(DEVICE, "example.org"): (8, 90)}, self.owners)
        with state.database(write=True) as db:
            cfg = state.config(db)
            rows = attribution.usage_month(db, cfg, 1)
            self.assertEqual(
                {row.key: (row.up, row.down) for row in rows},
                {
                    "netflix": (8, 160),
                    "net_aws": (6, 80),
                    "proto_quic": (4, 40),
                    "example.org": (16, 180),
                    "site": (4, 20),
                    "unknown": (2, 20),
                },
            )
            info = traffic.status(db, cfg, totals=True)
            expected = {"classified": 388, "network": 86, "protocol": 44, "unidentified": 22}
            self.assertEqual(attribution.coverage(rows), expected)
            self.assertEqual({k: info[k] for k in expected}, expected)
            self.assertEqual(info["observed"], sum(expected.values()))
            self.assertNotIn("example.org", str(info))
            self.assertNotIn("example.org", traffic.export(db, cfg))
            self.assertEqual(state.totals(db, cfg, 1), {"up": 40, "down": 500})
            db.execute("UPDATE personal_sites SET site_up=21")
            rows = attribution.usage_month(db, cfg, 1)
            self.assertNotIn("example.org", {row.key for row in rows})
            self.assertEqual(attribution.coverage(rows), expected)
        with closing(sqlite3.connect(cli.backup())) as snapshot:
            self.assertIsNone(snapshot.execute("SELECT * FROM personal_sites").fetchone())

    def test_legacy_site_data_survives_migration_separately_from_new_measurements(self):
        with state.database(write=True) as db:
            cfg = state.config(db)
            db.execute("ALTER TABLE personal_sites DROP COLUMN site_up")
            db.execute("ALTER TABLE personal_sites DROP COLUMN site_down")
            db.execute(
                "INSERT INTO personal_sites VALUES(1,?,1,'example.org',2,4)", (cfg["start"],)
            )
            db.execute("PRAGMA user_version=8")
            live_meter.record(db, cfg, {(*DEVICE, "unknown"): (2, 4)}, *self.policy, self.owners)
        state.init()
        state.init()
        with state.database(write=True) as db:
            cfg = state.config(db)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            self.assertEqual(attribution.usage_month(db, cfg, 1)[0].key, "example.org")
            live_meter.record(db, cfg, {(*DEVICE, "site"): (3, 5)}, *self.policy, self.owners)
            live_meter.sites(db, cfg, {(DEVICE, "example.org"): (3, 5)}, self.owners)
            self.assertEqual(
                tuple(
                    db.execute(
                        "SELECT uploaded,downloaded,site_up,site_down FROM personal_sites"
                    ).fetchone()
                ),
                (2, 4, 3, 5),
            )
            self.assertEqual(
                [(row.key, row.total) for row in attribution.usage_month(db, cfg, 1)],
                [("example.org", 8), ("unknown", 6)],
            )

    def test_site_details_never_cross_attachment_or_cycle_changes(self):
        with state.database(write=True) as db:
            cfg = state.config(db)
            counts = {(DEVICE, "example.org"): (1, 10)}
            live_meter.sites(db, cfg, counts, {})
            self.assertFalse(live_meter.site_report(db, cfg, 1))
            live_meter.sites(db, cfg, counts, self.owners)
            self.assertTrue(live_meter.site_report(db, cfg, 1))
            live_meter.sites(db, dict(cfg, start=cfg["end"]), {}, {})
            self.assertFalse(live_meter.site_report(db, cfg, 1))
            db.execute("UPDATE devices SET revoked=1")
            live_meter.sites(db, cfg, counts, self.owners)
            self.assertFalse(live_meter.site_report(db, cfg, 1))

    def test_counter_transaction_recovery_capacity_and_lost_table(self):
        from datetime import datetime

        from libertybridge import kernel_meter
        from libertybridge.kernel_counters import Snapshot

        with state.database(write=True) as db:
            cfg = state.config(db)
            start = datetime.fromisoformat(cfg["start"])
            # Existing counters at installation or restore are a baseline.
            baseline = Snapshot("a", start, {DEVICE: (1000, 2000)})
            self.assertTrue(kernel_meter.commit(db, cfg, (baseline,), *self.policy))
            self.assertEqual(state.totals(db, cfg, 1), {"up": 0, "down": 0})

        changed = Snapshot("a", start, {DEVICE: (1012, 2020), SERVER: (4, 6)})
        with self.assertRaisesRegex(RuntimeError, "restart"):
            with state.database(write=True) as db:
                kernel_meter.commit(db, cfg, (changed,), *self.policy)
                raise RuntimeError("restart")
        with state.database(write=True) as db:
            for _ in range(2):
                self.assertTrue(kernel_meter.commit(db, cfg, (changed,), *self.policy))
            self.assertEqual(state.totals(db, cfg, 1), {"up": 12, "down": 20})
            self.assertEqual(traffic.status(db, cfg, totals=True)["observed"], 42)
        for values in ({DEVICE: (1011, 2020), SERVER: (4, 6)}, {DEVICE: (1012, 2020)}):
            with self.assertRaises(ValueError), state.database(write=True) as db:
                kernel_meter.commit(db, cfg, (Snapshot("a", start, values),), *self.policy)
        with state.database(write=True) as db:
            full = Snapshot("a", start, changed.readings, overflow=True, unattributed=(5, 9))
            following = Snapshot("b", start, {DEVICE: (7, 8)})
            self.assertFalse(kernel_meter.commit(db, cfg, (full, following), *self.policy))
            self.assertTrue(kernel_meter.commit(db, cfg, (full, following), *self.policy))
            self.assertTrue(kernel_meter.commit(db, cfg, (following,), *self.policy))
            info = traffic.status(db, cfg, totals=True)
            self.assertEqual(
                (
                    info["observed"],
                    info["assigned"],
                    info["infrastructure"],
                    info["unassigned"],
                    info["counter_gaps"],
                ),
                (71, 47, 10, 14, 1),
            )
            self.assertEqual(state.totals(db, cfg, 1), {"up": 19, "down": 28})
            self.assertIsNone(
                db.execute("SELECT 1 FROM kernel_checkpoints WHERE generation='a'").fetchone()
            )
            replacement = Snapshot("c", start, {DEVICE: (2, 1)})
            self.assertFalse(kernel_meter.commit(db, cfg, (replacement,), *self.policy))
            self.assertEqual(traffic.status(db, cfg, totals=True)["observed"], 74)

    def test_verified_final_read_and_new_boot_preserve_usage_and_owners(self):
        from datetime import datetime

        from libertybridge import boot_guard, cli, kernel_counters, kernel_meter
        from libertybridge.kernel_counters import Snapshot

        with state.database(write=True) as db:
            cfg = state.config(db)
            start = datetime.fromisoformat(cfg["start"])
            kernel_meter.commit(db, cfg, (Snapshot("old", start, {}),), *self.policy)
            db.execute("DROP TABLE kernel_shutdown")
            db.execute("PRAGMA user_version=28")
        state.init()
        state.init()
        tail = Snapshot("old", start, {DEVICE: (9, 14), SERVER: (3, 5)})
        with (
            patch.object(boot_guard, "detached", return_value=True),
            patch.object(boot_guard, "boot_id", return_value="old-boot"),
            patch.object(kernel_counters, "final_sample", return_value=(tail,)),
        ):
            kernel_meter.drain(PORTS)
            kernel_meter.drain(PORTS)
        import sqlite3
        from contextlib import closing

        with closing(sqlite3.connect(cli.backup())) as copy:
            self.assertFalse(copy.execute("SELECT * FROM kernel_shutdown").fetchall())
            self.assertFalse(copy.execute("PRAGMA foreign_key_check").fetchall())
        with state.database(write=True) as db:
            self.assertEqual(state.totals(db, cfg, 1), {"up": 9, "down": 14})
            self.assertEqual(
                db.execute("SELECT boot FROM kernel_shutdown").fetchone()[0], "old-boot"
            )
            replacement = Snapshot("new", start, {DEVICE: (2, 3)})
            with patch.object(boot_guard, "boot_id", return_value="new-boot"):
                for _ in range(2):
                    self.assertTrue(
                        kernel_meter.commit(db, state.config(db), (replacement,), *self.policy)
                    )
            self.assertEqual(state.totals(db, cfg, 1), {"up": 11, "down": 17})
            self.assertEqual(traffic.status(db, cfg, totals=True)["observed"], 36)
            self.assertIsNone(db.execute("SELECT 1 FROM kernel_shutdown").fetchone())
            self.assertEqual(list(traffic.allowed(db, cfg, *self.policy)), [DEVICE])
            # A later unexpected replacement must still raise the gap warning.
            lost = Snapshot("lost", start, {})
            self.assertFalse(kernel_meter.commit(db, state.config(db), (lost,), *self.policy))

    def test_shutdown_proof_requires_isolation_and_a_different_boot(self):
        from datetime import datetime

        from libertybridge import boot_guard, kernel_counters, kernel_meter
        from libertybridge.kernel_counters import Snapshot

        with state.database(write=True) as db:
            cfg = state.config(db)
            start = datetime.fromisoformat(cfg["start"])
            kernel_meter.commit(db, cfg, (Snapshot("active", start, {}),), *self.policy)
        tail = Snapshot("active", start, {DEVICE: (7, 2)})
        with (
            patch.object(boot_guard, "detached", return_value=False) as detached,
            patch.object(boot_guard, "boot_id", return_value="same-boot"),
            patch.object(kernel_counters, "final_sample", return_value=(tail,)) as read,
        ):
            kernel_meter.drain(PORTS)
            read.assert_not_called()
            detached.side_effect = [True, False, True, True]
            kernel_meter.drain(PORTS)
            with state.database() as db:
                self.assertIsNone(db.execute("SELECT 1 FROM kernel_shutdown").fetchone())
                self.assertEqual(state.totals(db, cfg, 1), {"up": 7, "down": 2})
            kernel_meter.drain(PORTS)
            with state.database(write=True) as db:
                lost = Snapshot("lost", start, {})
                self.assertFalse(kernel_meter.commit(db, state.config(db), (lost,), *self.policy))
                self.assertEqual(traffic.status(db, cfg, totals=True)["counter_gaps"], 1)

    def test_failed_counters_remove_all_grants_without_changing_monitor_policy(self):
        gate = self.enterContext(patch.object(runtime, "traffic_rules"))
        gate.current.return_value = "monitor"
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=unixepoch()")
        runtime.reconcile(PORTS, counters_ok=False)
        gate.apply.assert_not_called()
        with state.database(write=True) as db:
            info = traffic.status(db, state.config(db))
            self.assertFalse(info["ready"] or info["healthy"])
            self.assertEqual(info["grant_state"], "counter_fault")
            db.execute("UPDATE traffic_state SET requested='quota'")
        gate.current.return_value = "quota"
        runtime.reconcile(PORTS, counters_ok=False)
        gate.verify_grants.assert_called_once_with(PORTS.lan, PORTS.router, (), ())
        runtime.reconcile(PORTS, counters_ok=True)
        gate.verify_grants.assert_called_with(PORTS.lan, PORTS.router, (DEVICE,), {SERVER[1]})
        with state.database() as db:
            self.assertTrue(traffic.status(db, state.config(db))["healthy"])

    def test_new_login_keeps_live_and_earlier_hardware_usage_separate(self):
        from datetime import datetime, timedelta

        from libertybridge import kernel_meter, recent_usage
        from libertybridge.kernel_counters import Snapshot

        with state.database(write=True) as db:
            cfg = state.config(db)
            start = datetime.fromisoformat(cfg["start"])
            db.execute("DELETE FROM traffic_links")
            kernel_meter.commit(db, cfg, (Snapshot("a", start, {}),), *self.policy)
            db.execute("INSERT INTO traffic_links VALUES(3,?,?,?)", DEVICE)
            for amount in (30, 40):
                sample = Snapshot("a", start, {DEVICE: (amount, amount)})
                kernel_meter.commit(db, cfg, (sample,), *self.policy)
            self.assertEqual(state.totals(db, cfg, 1), {"up": 10, "down": 10})
            self.assertEqual(traffic.status(db, cfg, totals=True)["unassigned"], 60)
            later = dict(cfg, as_of=cfg["as_of"] + timedelta(seconds=7))
            kernel_meter.commit(db, later, (sample,), *self.policy)
            self.assertEqual(state.totals(db, cfg, 1), {"up": 40, "down": 40})
            self.assertEqual(traffic.status(db, cfg, totals=True)["unassigned"], 0)
            self.assertEqual(recent_usage.totals(db, later, 5), {1: 20})
