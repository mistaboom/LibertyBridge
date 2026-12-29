"""Exercise the offline patrol format without opening an operational database."""

import csv
import hashlib
import io
import json
import os
import secrets
import sqlite3
import tempfile
import unittest
import zipfile
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from libertybridge import __version__, accounts, archive, collector, state
from libertybridge.agreements import render_pdf

STAMP = "2026-12-10T18:00:00+00:00"
CLOSED = "2026-12-26T18:00:00+00:00"
LABEL = "Test deployment / Δ"


class PatrolExportTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=folder))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.db.execute("UPDATE settings SET patrol=31, patrol_started=?", (STAMP,))
        self.db.execute(
            "INSERT INTO policy(category, address, label) VALUES('network', '192.0.2.0/24', 'Local')"
        )

    def populate(self):
        db = self.db
        self.marker = secrets.token_hex(24)
        # Extra fields on a future live schema must not silently enter an export.
        db.execute("ALTER TABLE accounts ADD COLUMN new_private_field TEXT")
        db.executemany(
            "INSERT INTO terms(version,vessel,body,published) VALUES(?, 'Test vessel', ?, ?)",
            [(2, "Signed terms", STAMP), (3, "Revised terms", STAMP), (4, "Current terms", STAMP)],
        )
        db.execute(
            """INSERT INTO people (id,name_key,full_name,first_name,last_name,is_sample)
            VALUES (6,'alex river','Alex River','Alex','River',1),
                   (7,'previous person','Previous Person','Previous','Person',0)"""
        )
        for uid, patrol, person, username, name, status in (
            (11, 18, 6, "earlier", "Alex River", "archived"),
            (12, 18, 7, "earlier2", "Previous Person", "archived"),
            (23, 31, 6, "river", "Alex River", "active"),
            (24, 31, None, "stone", "Casey Stone", "pending"),
        ):
            db.execute(
                """INSERT INTO accounts (id,patrol,person,username,full_name,name_key,status,
                        created,first_name,last_name)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (uid, patrol, person, username, name, name.lower(), status, STAMP, *name.split()),
            )
        db.execute(
            "UPDATE accounts SET password_hash=?, new_private_field=? WHERE patrol=31",
            (self.marker, self.marker),
        )
        db.execute(
            """UPDATE accounts SET is_sample=1, approved_by='reviewer', approved_at=?,
            quota_mode='custom',custom_bytes=1234 WHERE id=23""",
            (STAMP,),
        )
        db.executemany(
            "INSERT INTO devices (id,account,browser_key,name,last_login) VALUES(?,?,?,?,?)",
            [
                (40, 11, self.marker, "Old device", STAMP),
                (55, 23, self.marker, "Test phone", STAMP),
            ],
        )
        db.executemany(
            "INSERT INTO usage VALUES(6,?,?,?,?)", [(40, STAMP, 123, 456), (55, STAMP, 12, 34)]
        )
        db.executemany(
            "INSERT INTO service_usage VALUES(6,?,?,?,?,?)",
            [(40, STAMP, "youtube", 12, 45), (55, STAMP, "instagram", 3, 4)],
        )
        db.executemany(
            "INSERT INTO audit(patrol,stamp,actor,event) VALUES(?,?,'reviewer',?)",
            [(18, STAMP, "Older event"), (31, STAMP, "Current event")],
        )
        self.saved = render_pdf(
            "Test vessel",
            2,
            "Signed terms",
            dict(
                username="river",
                full_name="Alex River",
                accepted_at=STAMP,
                method="typed",
                signature="Alex River",
                approved_at=STAMP,
                approved_by="reviewer",
            ),
        )
        db.executemany(
            """INSERT INTO acceptance(account,version,accepted_at,method,signature,document)
               VALUES(?,?,?,?,?,?)""",
            [
                (11, 1, STAMP, "typed", "Alex River", None),
                (23, 2, STAMP, "typed", "Alex River", self.saved),
                (23, 3, STAMP, "drawn", "[[[0,0],[0.1,0.2]]]", None),
                (24, 3, STAMP, "typed", "Casey Stone", None),
            ],
        )
        db.execute(
            "INSERT INTO sessions(session_hash,csrf,expires) VALUES(?,?,0)",
            (self.marker, self.marker),
        )
        db.execute(
            "INSERT INTO password_setup(account,token_hash,expires) VALUES(?,?,0)",
            (24, self.marker),
        )
        db.execute(
            """INSERT INTO administrators(username,first_name,last_name,full_name,password_hash,created)
               VALUES('testadmin','Test','Admin','Test Admin',?,?)""",
            (self.marker, STAMP),
        )
        db.execute("CREATE TABLE other_patrol_files(data BLOB)")
        db.execute("INSERT INTO other_patrol_files VALUES (?)", (self.marker.encode(),))

    def read(self, patrol=31):
        output = io.BytesIO()
        before = self.db.total_changes
        count = archive.build_patrol(self.db, output, patrol, LABEL, CLOSED, "reviewer")
        self.assertEqual(output.tell(), 0)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(self.db.total_changes, before)
        with zipfile.ZipFile(output) as packed:
            self.assertIsNone(packed.testzip())
            self.assertEqual(len(packed.namelist()), count + 3)
            files = {name: packed.read(name) for name in packed.namelist()}
        manifest = json.loads(files.pop("manifest.json"))
        self.assertEqual(manifest["counts"]["acceptance"], count)
        self.assertEqual(
            manifest["sha256"],
            {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
        )
        snapshot = sqlite3.connect(":memory:")
        self.addCleanup(snapshot.close)
        snapshot.deserialize(files["patrol.sqlite3"])
        self.assertEqual(snapshot.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
        self.assertEqual(snapshot.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(
            snapshot.execute("PRAGMA user_version").fetchone()[0], manifest["schema_version"]
        )
        return manifest, files, snapshot

    def test_archive_retains_every_signed_version_and_prior_pdf(self):
        self.populate()
        pending = accounts.document(self.db, 24, 3)
        manifest, files, db = self.read()
        self.assertEqual(manifest["label"], LABEL)
        self.assertEqual(manifest["app_version"], __version__)
        self.assertEqual(manifest["started_at"], STAMP)
        self.assertEqual(manifest["closed_at"], CLOSED)
        self.assertEqual(manifest["operator"], "reviewer")
        self.assertFalse(manifest["legacy"])
        self.assertEqual(manifest["counts"]["acceptance"], 3)
        self.assertEqual(manifest["counts"]["policy"], 1)
        self.assertEqual(manifest["counts"]["settings"], 1)
        self.assertEqual(files["agreements/account-000023-v0002.pdf"], self.saved)
        self.assertEqual(files["agreements/account-000024-v0003.pdf"], pending)
        rows = list(csv.DictReader(io.StringIO(files["index.csv"].decode())))
        self.assertEqual(
            [(r["account"], r["version"]) for r in rows], [("23", "2"), ("23", "3"), ("24", "3")]
        )
        for row in rows:
            path = row["filename"]
            self.assertTrue(files[path].startswith(b"%PDF-"))
            self.assertEqual(row["pdf_sha256"], manifest["sha256"][path])
        self.assertEqual(
            db.execute("SELECT version FROM terms ORDER BY version").fetchall(), [(2,), (3,), (4,)]
        )
        self.assertEqual(
            db.execute("SELECT signature FROM acceptance WHERE method='drawn'").fetchone(),
            ("[[[0,0],[0.1,0.2]]]",),
        )

    def test_scope_tracks_devices_and_excludes_all_authentication_data(self):
        self.populate()
        self.db.executemany(
            "INSERT INTO traffic_hours VALUES(?,?,?,?,?,?,?)",
            [(p, "window", STAMP, "unassigned", "unknown", p, 2) for p in (18,31)]
        )
        manifest, files, db = self.read()
        for data in (*files.values(), json.dumps(manifest).encode()):
            self.assertNotIn(self.marker.encode(), data)
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        self.assertEqual(
            tables,
            {
                "settings",
                "policy",
                "terms",
                "people",
                "accounts",
                "devices",
                "usage",
                "service_usage",
                "infrastructure_usage",
                "traffic_hours",
                "acceptance",
                "audit",
            },
        )
        self.assertEqual(db.execute("PRAGMA freelist_count").fetchone(), (0,))
        self.assertEqual(db.execute("SELECT uploaded FROM traffic_hours").fetchall(), [(31,)])
        self.assertEqual(db.execute("SELECT event FROM audit").fetchall(), [("Current event",)])
        self.assertEqual(db.execute("SELECT id FROM people").fetchall(), [(6,)])
        self.assertEqual(db.execute("SELECT id FROM devices").fetchall(), [(55,)])
        self.assertEqual(db.execute("SELECT uploaded,downloaded FROM usage").fetchall(), [(12, 34)])
        self.assertEqual(
            db.execute("SELECT service,uploaded,downloaded FROM service_usage").fetchall(),
            [("instagram", 3, 4)],
        )
        self.assertEqual(
            db.execute(
                "SELECT username,status,custom_bytes,is_sample FROM accounts ORDER BY id"
            ).fetchall(),
            [("river", "active", 1234, 1), ("stone", "pending", None, 0)],
        )

    def test_legacy_reconstruction_omits_current_settings(self):
        self.populate()
        manifest, _, db = self.read(18)
        self.assertTrue(manifest["legacy"])
        self.assertIsNone(manifest["started_at"])
        self.assertEqual(manifest["counts"]["settings"], 0)
        self.assertEqual(manifest["counts"]["policy"], 0)
        self.assertEqual(db.execute("SELECT version FROM terms").fetchall(), [(1,)])
        self.assertEqual(
            db.execute("SELECT uploaded,downloaded FROM usage").fetchall(), [(123, 456)]
        )
        self.assertEqual(db.execute("SELECT event FROM audit").fetchall(), [("Older event",)])

    def test_empty_patrol_has_settings_and_empty_index(self):
        manifest, files, _ = self.read()
        self.assertEqual(manifest["counts"]["accounts"], 0)
        self.assertEqual(len(files["index.csv"].splitlines()), 1)

    def test_infrastructure_scope_uses_collector_patrol_and_excludes_unassigned_history(self):
        self.populate()
        db = self.db
        start = datetime(2024, 2, 2, tzinfo=UTC)
        first = start + timedelta(seconds=1)
        second = first + timedelta(seconds=1)
        db.execute("UPDATE settings SET patrol=18")
        collector.begin(db, "first", {}, start)
        collector.finish(db, "first", {}, first, infrastructure=(31, 37))
        db.execute("UPDATE settings SET patrol=31")
        collector.begin(db, "second", {}, first)
        collector.finish(db, "second", {}, second, infrastructure=(2, 3))
        # An old, unassigned reading inside the patrol dates cannot be assumed to belong.
        db.execute("INSERT INTO infrastructure_usage VALUES(?,?,?)", (STAMP, 101, 203))
        for patrol, expected in (
            (18, (first.isoformat(), 31, 37)),
            (31, (second.isoformat(), 2, 3)),
        ):
            with self.subTest(patrol=patrol):
                manifest, _, snapshot = self.read(patrol)
                self.assertEqual(manifest["counts"]["infrastructure_usage"], 1)
                self.assertEqual(
                    snapshot.execute(
                        "SELECT stamp,uploaded,downloaded FROM infrastructure_usage"
                    ).fetchall(),
                    [expected],
                )

    def test_partial_cached_pdf_aborts_export(self):
        self.populate()
        self.db.execute("UPDATE acceptance SET document=? WHERE account=23", (b"%PDF-1.4",))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            archive.build_patrol(self.db, io.BytesIO(), 31, LABEL, CLOSED, "reviewer")

    def test_failed_readback_is_detected(self):
        with patch.object(zipfile.ZipFile, "read", return_value=b"corrupt"):
            with self.assertRaisesRegex(RuntimeError, "contents changed"):
                archive.build_patrol(self.db, io.BytesIO(), 31, LABEL, CLOSED, "reviewer")
