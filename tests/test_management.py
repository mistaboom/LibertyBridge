"""Exercise management protection with isolated SQLite, network profiles and link reports."""

import io
import json
import os
import sqlite3
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import appliance, cli, settings, state, traffic
from libertybridge.identity import Problem
from libertybridge.ipconfig import IPConfig


class ManagementTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=str(self.work)))
        for key in ("LB_CREW_HOST", "LB_ENABLE_NETWORK"):
            os.environ.pop(key, None)
        state.init()

    def save(self, db, action, **fields):
        settings.save(db, state.config(db), "Test operator", dict(action=action, **fields))

    def add(self, db, address):
        self.save(db, "network", address=address, label="Lab")
        row = db.execute("SELECT id FROM policy WHERE address=?", (address,)).fetchone()
        return {"id": row[0], "category": "network", "previous_label": "Lab"}

    def test_protect_last_covering_rule_before_edit_or_removal(self):
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET management_address='10.0.1.2',mode='quota',requested='quota'"
            )
            prefix = "10.0.1.0/24"
            rule = self.add(db, prefix)
            self.add(db, "10.0.2.0/24")
            count = db.execute("SELECT count(*) FROM audit").fetchone()[0]
            for replacement in ("10.0.1.128/25", "2001:db8::/64"):
                with self.assertRaisesRegex(Problem, "10.0.1.2") as failure:
                    self.save(
                        db,
                        "edit",
                        **rule,
                        previous_address=prefix,
                        label="Lab",
                        address=replacement,
                    )
                self.assertEqual(failure.exception.status, 409)
            with self.assertRaises(Problem):
                self.save(db, "remove", address=prefix, **rule)
            self.assertEqual(db.execute("SELECT count(*) FROM audit").fetchone()[0], count)
            self.save(
                db, "edit", **rule, previous_address=prefix, label="Lab", address="10.0.1.0/25"
            )
            self.add(db, "10.0.1.2/32")
            self.save(db, "remove", address="10.0.1.0/25", **rule)

    def test_lan_address_and_worker_address_are_both_protected(self):
        with state.database(write=True) as db, patch.dict(os.environ, LB_CREW_HOST="192.168.5.10"):
            db.execute("UPDATE traffic_state SET management_address='10.0.1.2'")
            for prefix in ("192.168.5.0/24", "10.0.1.0/24"):
                rule = self.add(db, prefix)
                with self.assertRaises(Problem):
                    self.save(db, "remove", address=prefix, **rule)

    def test_upgrade_without_heartbeat_can_add_coverage_before_narrowing(self):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=1")
            rule = self.add(db, "10.0.1.0/24")
            with self.assertRaisesRegex(Problem, "Cannot verify"):
                self.save(db, "remove", address="10.0.1.0/24", **rule)
            self.add(db, "10.0.0.0/16")
            self.save(db, "remove", address="10.0.1.0/24", **rule)

    def test_static_apply_and_next_boot_protection_ignore_unapplied_drafts(self):
        target = IPConfig(mode="static", address="172.20.1.7", prefix=24)
        with state.database(write=True) as db:
            settings.check_management_target(
                db, target
            )  # Fresh preview supports setup before policy.
            db.execute("UPDATE traffic_state SET management_address='192.168.5.10'")
            self.add(db, "192.168.5.0/24")
            self.save(db, "ipconfig", mode="static", address=target.address, prefix="24")
            with self.assertRaisesRegex(Problem, "Unmetered networks"):
                settings.check_management_target(db, target)
            with self.assertRaisesRegex(Problem, "private IPv4"):
                settings.check_management_target(
                    db, IPConfig(mode="static", address="192.0.2.1", prefix=24)
                )
            settings.check_management_target(db, IPConfig())  # DHCP has no proposed host address.
            rule = self.add(db, "172.20.1.0/24")
            settings.check_management_target(db, target)
            with (
                patch.dict(os.environ, LB_ENABLE_NETWORK="1"),
                patch.object(appliance, "inspect_host") as host,
            ):
                host.return_value = appliance.Host("bridge", target, "")
                with self.assertRaisesRegex(Problem, target.address):
                    self.save(db, "remove", address="172.20.1.0/24", **rule)
                host.return_value = appliance.Host("bridge", IPConfig(), "")
                self.save(db, "remove", address="172.20.1.0/24", **rule)

    def test_live_lookup_identifies_one_managed_bridge_and_one_private_address(self):
        root = self.work / "links"
        for name, alias in (("lab", "LibertyBridge"), ("other", "Unrelated")):
            (root / name / "bridge").mkdir(parents=True)
            (root / name / "ifalias").write_text(alias)
        address = {"family": "inet", "scope": "global", "local": "172.20.1.10"}
        link = {"ifname": "lab", "flags": ["UP"], "addr_info": [address]}
        with (
            patch.object(cli, "Path", return_value=root),
            patch.object(cli.subprocess, "check_output") as ip,
        ):
            ip.return_value = json.dumps([link])
            self.assertEqual(cli._bridge_address(), address["local"])
            for report in ([], [dict(link, addr_info=[address, address])], [dict(link, flags=[])]):
                ip.return_value = json.dumps(report)
                with self.assertRaises(ValueError):
                    cli._bridge_address()
            (root / "other" / "ifalias").write_text("LibertyBridge")
            ip.return_value = json.dumps([link])
            with self.assertRaises(ValueError):
                cli._bridge_address()

    def console(self):
        self.enterContext(patch.object(cli.sys.stdin, "isatty", return_value=True))
        self.enterContext(patch.object(traffic, "worker_update_active", return_value=False))
        self.enterContext(redirect_stdout(io.StringIO()))
        return self.enterContext(patch.object(cli, "_bridge_address", return_value="10.1.0.5"))

    def test_console_recovery_adds_only_the_reviewed_host_and_keeps_settings_and_mode(self):
        self.console()
        with state.database(write=True) as db:
            self.add(db, "192.168.5.0/24")
            db.execute("UPDATE traffic_state SET requested='quota',mode='block'")
            before = tuple(db.execute("SELECT * FROM settings").fetchone())
        with patch("builtins.input", return_value="10.1.0.5/32") as answer:
            cli.repair_management()
            cli.repair_management()
            answer.assert_called_once()
        with state.database() as db:
            self.assertEqual(tuple(db.execute("SELECT * FROM settings").fetchone()), before)
            self.assertEqual(
                tuple(db.execute("SELECT requested,mode FROM traffic_state").fetchone()),
                ("quota", "block"),
            )
            self.assertEqual(
                {r[0] for r in db.execute("SELECT address FROM policy")},
                {"192.168.5.0/24", "10.1.0.5/32"},
            )
            self.assertEqual(
                db.execute("SELECT count(*) FROM audit WHERE actor='Local console'").fetchone()[0],
                1,
            )

    def test_cancel_or_change_during_confirmation_writes_no_policy(self):
        address = self.console()
        with patch("builtins.input", return_value="10.1.0.0/24"):
            cli.repair_management()
        with patch("builtins.input", return_value="10.1.0.5/32"):
            address.side_effect = ["10.1.0.5", "10.1.0.6"]
            with self.assertRaisesRegex(ValueError, "changed"):
                cli.repair_management()
        with state.database() as db:
            self.assertIsNone(db.execute("SELECT * FROM policy").fetchone())
            self.assertIsNone(db.execute("SELECT * FROM audit").fetchone())

    def test_snapshot_resets_transient_worker_state_without_touching_live_database(self):
        query = "SELECT capture_seq, granted_devices, granted_infrastructure, grant_state FROM traffic_state"
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET capture_seq=123, granted_devices=2, "
                "granted_infrastructure=1, grant_state='active'"
            )
            db.execute(
                "INSERT INTO device_conflicts(kind,vlan,mac,first_seen,last_seen,occurrences) "
                "VALUES('test',1,'00:00:5e:00:53:01','2026','2026',1)"
            )
        with closing(sqlite3.connect(cli.backup())) as copy:
            self.assertEqual(copy.execute(query).fetchone(), (0, 0, 0, "unknown"))
            self.assertIsNone(copy.execute("SELECT * FROM device_conflicts").fetchone())
        with state.database() as db:
            self.assertEqual(tuple(db.execute(query).fetchone()), (123, 2, 1, "active"))
            self.assertIsNotNone(db.execute("SELECT * FROM device_conflicts").fetchone())

    def test_status_withholds_stale_permission_counts(self):
        self.enterContext(patch.object(cli.health, "_clock", return_value=True))
        with state.database(write=True) as db:
            db.execute(
                "UPDATE traffic_state SET requested='quota',mode='quota',capture=unixepoch(),"
                "controller=unixepoch(),granted_devices=2,granted_infrastructure=1,grant_state='active'"
            )
        with redirect_stdout(io.StringIO()) as output:
            cli.status()
        self.assertIn("traffic controls healthy", output.getvalue())
        self.assertIn("2 personal · 1 infrastructure", output.getvalue())
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET controller=0")
        with redirect_stdout(io.StringIO()) as output:
            cli.status()
        self.assertIn("traffic controls unconfirmed", output.getvalue())
        self.assertIn("Controller heartbeat unknown", output.getvalue())
        self.assertNotIn("2 personal", output.getvalue())

    def test_old_database_backup_before_upgrade(self):
        with state.database(write=True) as db:
            db.execute("DROP TABLE device_conflicts")
            for field in (
                "capture_seq",
                "management_address",
                "granted_devices",
                "granted_infrastructure",
                "grant_state",
            ):
                db.execute(f"ALTER TABLE traffic_state DROP COLUMN {field}")
            db.execute("PRAGMA user_version=11")
        with closing(sqlite3.connect(cli.backup())) as copy:
            self.assertEqual(copy.execute("PRAGMA user_version").fetchone()[0], 11)
        state.init()
        with state.database() as db:
            self.assertEqual(
                db.execute("SELECT management_address FROM traffic_state").fetchone()[0], ""
            )
