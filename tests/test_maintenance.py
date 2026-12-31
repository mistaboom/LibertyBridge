import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from isolated_state import fresh_state

from libertybridge import (
    accounts,
    cli,
    device_ownership,
    portal_settings,
    state,
    traffic,
    web,
)


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        fresh_state(self)

    def test_waiting_writer_retries_only_begin_and_restores_timeout(self):
        with state.database(write=True) as other:
            # Simulate the first writer finishing between reservation attempts.
            with patch.object(state.time, "sleep", side_effect=lambda _: other.commit()) as retry:
                with state.database(write=True) as db:
                    self.assertTrue(db.in_transaction)
                    self.assertEqual(db.execute("PRAGMA busy_timeout").fetchone()[0], 8000)
                retry.assert_called_once()

    def test_busy_writer_stops_at_deadline_without_replaying_a_transaction(self):
        with state.database(write=True), patch.object(state, "LOCK_SECONDS", 0):
            with self.assertRaises(sqlite3.OperationalError) as error:
                with state.database(write=True):
                    self.fail("Entered a transaction with no write lock")
            self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_BUSY)

    def test_snapshot_strips_sessions_and_setup_codes_only_in_copy(self):
        with state.database(write=True) as db:
            db.execute("INSERT INTO sessions VALUES('hash','csrf',NULL,NULL,'admin',3000000000)")
            db.execute(
                "INSERT INTO accounts(id,patrol,username,full_name,name_key,created,status) VALUES(1,1,'alex','Alex Smith','alex smith','2026','pending')"
            )
            db.execute("INSERT INTO password_setup VALUES(1,'testhash',123)")
            db.execute("UPDATE settings SET patrol=5")
        copy = cli.backup()
        self.assertEqual(copy.stat().st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(copy)) as db:
            self.assertEqual(db.execute("SELECT patrol FROM settings").fetchone()[0], 5)
            for table in ["sessions", "password_setup"]:
                self.assertIsNone(db.execute("SELECT * FROM " + table).fetchone())
        with state.database() as db:
            for table in ["sessions", "password_setup"]:
                self.assertIsNotNone(db.execute("SELECT * FROM " + table).fetchone())

    def crew_devices(self, db, *names):
        cfg = state.config(db)
        user = accounts.insert_pending(
            db,
            cfg,
            {
                "username": "alex",
                "first_name": "Alex",
                "last_name": "Example",
            },
            None,
        )
        accounts.accept(
            db,
            user,
            cfg["terms"],
            {
                "version": str(cfg["terms"]["version"]),
                "agree": "yes",
                "method": "typed",
                "typed": user["full_name"],
            },
        )
        accounts.review(
            db, cfg, "operator", {"id": user["id"], "action": "approve", "verified": "yes"}
        )
        return user["id"], [
            accounts.bind_browser(db, user["id"], state.digest(web.ticket()), name)
            for name in names
        ]

    def test_v21_upgrade_preserves_links_without_guessing_registration_addresses(self):
        link = (4, "00:00:5e:00:53:01", "10.0.0.10")
        with state.database(write=True) as db:
            uid, (linked, waiting) = self.crew_devices(db, "Laptop", "Tablet")
            client = (link[2], 41000)
            traffic.queue_peer(db, linked, client)
            traffic.match_peers(db, {client: link[:2]}, *traffic.policy(db))
            traffic.queue_peer(db, waiting, ("10.0.0.11", 41001))
            db.execute("DROP TRIGGER forget_approval_device")
            db.execute("DROP TABLE approval_devices")
            db.execute("ALTER TABLE traffic_requests DROP COLUMN pending")
            db.execute("PRAGMA user_version=21")
        cli.backup()
        state.init()
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            self.assertTrue(accounts.signed(db, uid, 1))
            self.assertEqual(db.execute("SELECT pending FROM traffic_requests").fetchone()[0], 1)
            self.assertIsNone(db.execute("SELECT 1 FROM approval_devices").fetchone())
            self.assertEqual(
                list(traffic.allowed(db, state.config(db), *traffic.policy(db))), [link]
            )
            self.assertIsNone(db.execute("PRAGMA foreign_key_check").fetchone())

    def test_v15_upgrade_preserves_sessions_and_seeds_only_verified_owners(self):
        link = (4, "00:00:5e:00:53:01", "10.0.0.10")
        with state.database(write=True) as db:
            db.execute("DROP TRIGGER revoke_browser_sessions")
            db.execute("DROP INDEX sessions_by_device")
            for table in ("device_signins", "device_signouts", "device_owners"):
                db.execute(f"DROP TABLE {table}")
            for column in ("previous_account", "new_account"):
                db.execute(f"ALTER TABLE device_conflicts DROP COLUMN {column}")
            db.execute("PRAGMA user_version=15")
            uid, (verified, waiting) = self.crew_devices(db, "Laptop", "Phone")
            req = web.Request({"type": "http", "headers": []})
            tokens = [
                web.rotate(db, req, web.Response(), uid=uid, device=device)
                for device in (verified, waiting)
            ]
            sessions = [web.session(db, token) for token in tokens]
            self.assertEqual([session["device"] for session in sessions], [verified, waiting])
            db.execute("INSERT INTO traffic_links VALUES(?,?,?,?)", (verified, *link))
            db.execute(
                """INSERT INTO device_conflicts(kind,vlan,mac,first_seen,last_seen,occurrences,reviewed)
                          VALUES('owner',?,?,?,?,3,1)""",
                (*link[:2], state.now(), state.now()),
            )
        cli.backup()  # Installation snapshots the old schema before migrating.
        state.init()
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            self.assertEqual([web.session(db, token) for token in tokens], sessions)
            self.assertEqual(
                list(traffic.allowed(db, state.config(db), *traffic.policy(db))), [link]
            )
            (owner,) = db.execute("SELECT * FROM device_owners")
            self.assertEqual((owner["device"], owner["vlan"], owner["mac"]), (verified, *link[:2]))
            self.assertLess(owner["released"], owner["seq"])
            signin = db.execute(
                "SELECT seq FROM device_signins WHERE device=?", (verified,)
            ).fetchone()
            self.assertEqual(signin["seq"], owner["seq"])
            (conflict,) = db.execute(
                "SELECT occurrences,reviewed,previous_account,new_account FROM device_conflicts"
            )
            self.assertEqual(tuple(conflict), (3, 1, None, None))

            traffic.queue_peer(db, verified, (link[2], 41000), authenticated=False)
            self.assertIsNotNone(db.execute("SELECT 1 FROM traffic_requests").fetchone())
            db.execute("UPDATE devices SET revoked=1 WHERE id=?", (verified,))
            self.assertIsNone(web.session(db, tokens[0]))
            self.assertEqual(web.session(db, tokens[1]), sessions[1])
            for table in ("traffic_links", "traffic_requests"):
                self.assertIsNone(db.execute(f"SELECT 1 FROM {table}").fetchone())
            self.assertIsNotNone(
                db.execute("SELECT 1 FROM device_owners WHERE released>=seq").fetchone()
            )

    def test_snapshot_keeps_active_ownership_without_released_or_pending_signouts(self):
        with state.database(write=True) as db:
            _, (active, former, pending) = self.crew_devices(db, "Laptop", "Tablet", "Phone")
            peers = {}
            for index, device in enumerate((active, former), 1):
                client = (f"10.0.0.{index}", 41000)
                peers[client] = (4, f"00:00:5e:00:53:{index:02x}")
                traffic.queue_peer(db, device, client)
            traffic.match_peers(db, peers, *traffic.policy(db))
            device_ownership.remove(db, former)
            traffic.queue_peer(db, pending, ("10.0.0.3", 41000))
            device_ownership.remove(db, pending)
        with closing(sqlite3.connect(cli.backup())) as copy, state.database() as live:
            self.assertEqual(
                live.execute("SELECT device FROM device_owners WHERE released>=seq").fetchone()[0],
                former,
            )
            self.assertEqual(
                live.execute("SELECT device FROM device_signouts").fetchone()[0], pending
            )
            self.assertIsNone(copy.execute("SELECT 1 FROM device_signouts").fetchone())
            (owner,) = copy.execute("SELECT * FROM device_owners")
            current = live.execute(
                "SELECT * FROM device_owners WHERE device=?", (active,)
            ).fetchone()
            self.assertEqual(owner, tuple(current))
            self.assertEqual(
                copy.execute("SELECT device FROM traffic_links").fetchall(), [(active,)]
            )

    def test_rotation_and_daily_replacement(self):
        first = cli.backup()
        for day in range(1, 10):
            (first.parent / f"libertybridge-2001-01-{day:02d}.sqlite3").touch()
        unrelated = first.parent / "preserve.sqlite3"
        unrelated.touch()
        self.assertEqual(first, cli.backup())
        self.assertTrue(unrelated.exists())
        self.assertEqual(len(list(first.parent.glob("libertybridge-*.sqlite3"))), 7)
        self.assertFalse((first.parent / "libertybridge-2001-01-03.sqlite3").exists())

    def test_captive_portal_upgrade_is_inert_and_backup_resets_only_the_copy(self):
        with state.database(write=True) as db:
            db.execute("DROP TABLE portal_settings")
            db.execute("DROP TABLE portal_peers")
            db.execute("PRAGMA user_version=10")
            db.execute("UPDATE traffic_state SET mode='quota',requested='quota'")
            db.execute("UPDATE traffic_settings SET hardware_only=0")
        cli.backup()  # A pre-migration backup must still work.
        state.init()
        with state.database(write=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], state.SCHEMA_VERSION)
            self.assertEqual(portal_settings.read(db), portal_settings.Settings())
            self.assertEqual(db.execute("SELECT mode FROM traffic_state").fetchone()[0], "quota")
            self.assertEqual(
                db.execute("SELECT hardware_only FROM traffic_settings").fetchone()[0], 0
            )
            mac = "00:00:5e:00:53:aa"
            db.execute("UPDATE portal_settings SET mode='on'")
            db.execute("INSERT INTO portal_peers VALUES('10.0.0.2',4321,0,?,123)", (mac,))
        state.init()
        with closing(sqlite3.connect(cli.backup())) as copy:
            self.assertEqual(portal_settings.read(copy), portal_settings.Settings())
            self.assertEqual(
                copy.execute("SELECT requested,mode FROM traffic_state").fetchone(),
                ("block", "block"),
            )
            self.assertIsNone(copy.execute("SELECT * FROM portal_peers").fetchone())
        with state.database() as db:
            self.assertEqual(
                tuple(db.execute("SELECT requested,mode FROM traffic_state").fetchone()),
                ("quota", "quota"),
            )
            self.assertEqual(portal_settings.read(db), portal_settings.Settings("on"))
            self.assertIsNotNone(db.execute("SELECT * FROM portal_peers").fetchone())

    def test_retired_single_device_prompt_never_expands_on_upgrade(self):
        mac = "00:00:5e:00:53:ab"
        for version in (11, 12):
            for mode, expected in (("off", "off"), ("test", "off"), ("on", "on")):
                with self.subTest(version=version, mode=mode):
                    with state.database(write=True) as db:
                        db.execute("DROP TABLE portal_settings")
                        db.execute("""CREATE TABLE portal_settings (
                            id INTEGER PRIMARY KEY CHECK(id=1),
                            mode TEXT NOT NULL DEFAULT 'off' CHECK(mode IN ('off','test','on')),
                            mac TEXT NOT NULL DEFAULT '',
                            CHECK((mode='test' AND length(mac)=17) OR (mode<>'test' AND mac=''))
                        )""")
                        db.execute(
                            "INSERT INTO portal_settings VALUES(1,?,?)",
                            (mode, mac if mode == "test" else ""),
                        )
                        db.execute(
                            "INSERT INTO portal_peers VALUES('10.0.0.2',4321,0,?,123)", (mac,)
                        )
                        db.execute("UPDATE traffic_state SET mode='quota',requested='quota'")
                        db.execute(f"PRAGMA user_version={version}")
                    with closing(sqlite3.connect(cli.backup())) as copy:
                        self.assertEqual(
                            copy.execute("SELECT mode,mac FROM portal_settings").fetchone(),
                            ("off", ""),
                        )
                    state.init()
                    state.init()
                    with state.database(write=True) as db:
                        self.assertEqual(
                            portal_settings.read(db), portal_settings.Settings(expected)
                        )
                        self.assertEqual(
                            [r[1] for r in db.execute("PRAGMA table_info(portal_settings)")],
                            ["id", "mode"],
                        )
                        self.assertIsNone(db.execute("SELECT * FROM portal_peers").fetchone())
                        self.assertEqual(
                            tuple(
                                db.execute("SELECT requested,mode FROM traffic_state").fetchone()
                            ),
                            ("quota", "quota"),
                        )
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute("UPDATE portal_settings SET mode='test'")

    def test_no_snapshot_of_missing_store(self):
        state.location().unlink()
        with self.assertRaises(FileNotFoundError):
            cli.backup()
        self.assertFalse(state.location().exists())

    def test_snapshot_cannot_replay_live_kernel_counts_or_connection_labels(self):
        from datetime import datetime

        from libertybridge import kernel_meter, service_estimates
        from libertybridge.kernel_counters import Snapshot
        from libertybridge.observe import Interval

        device = (3, "00:00:5e:00:53:ab", "10.0.0.1")
        with state.database(write=True) as db:
            cfg = state.config(db)
            start = datetime.fromisoformat(cfg["start"])
            for value in (10, 15):
                snapshot = Snapshot("g", start, {device: (value, 0)})
                kernel_meter.commit(db, cfg, [snapshot], (), ())
            batch = Interval(cfg["as_of"], {(*device, "youtube"): (1, 5)})
            service_estimates.stage(db, cfg, [batch])
        with closing(sqlite3.connect(cli.backup())) as copy, state.database() as live:
            for table in ("kernel_meter", "kernel_checkpoints", "service_estimates"):
                self.assertIsNotNone(live.execute(f"SELECT 1 FROM {table}").fetchone())
                self.assertIsNone(copy.execute(f"SELECT 1 FROM {table}").fetchone())
            self.assertEqual(
                copy.execute("SELECT sum(uploaded) FROM traffic_hours").fetchone()[0], 5
            )
