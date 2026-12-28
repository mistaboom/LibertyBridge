import csv
import hashlib
import io
import sqlite3
import tempfile
import unittest
import zipfile

from libertybridge.agreements import render_pdf
from libertybridge.archive import export_zip
from libertybridge.state import HERE

STAMP = "2026-11-04T14:12:09+00:00"


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript((HERE / "schema.sql").read_text())
        self.db.executemany(
            "INSERT INTO terms VALUES (?, ?, ?, ?)",
            [
                (1, "Test vessel", "Original terms\r\nLine two.", STAMP),
                (2, "Test vessel II", "New terms", STAMP),
            ],
        )
        self.db.executemany(
            """
            INSERT INTO accounts (id,patrol,username,full_name,name_key,created,status)
            VALUES (?,?,?,?,?,?,?)
        """,
            [
                (9, 1, "user01", "Example, Zoë", "example zoe", STAMP, "archived"),
                (12, 2, "user01", "Example Two", "example two", STAMP, "pending"),
            ],
        )

    def accept(self, account, version, signature, method="typed", document=None):
        self.db.execute(
            "INSERT INTO acceptance VALUES (?,?,?,?,?,?)",
            (account, version, STAMP, method, signature, document),
        )

    def export(self):
        output = io.BytesIO()
        count = export_zip(self.db, output)
        with zipfile.ZipFile(output) as archive:
            self.assertIsNone(archive.testzip())
            names = archive.namelist()
            self.assertEqual(len(names), count + 1)
            self.assertEqual(len(set(names)), len(names))
            files = {name: archive.read(name) for name in names}
        index = io.StringIO(files.pop("index.csv").decode("utf-8"), newline="")
        rows = list(csv.DictReader(index))
        self.assertEqual(len(rows), count)
        self.assertEqual([r["filename"] for r in rows], list(files))
        return files, rows

    def test_empty_export_has_index_only(self):
        with tempfile.TemporaryFile("w+b") as target:
            self.assertEqual(export_zip(self.db, target), 0)
            with zipfile.ZipFile(target) as archive:
                self.assertEqual(archive.namelist(), ["index.csv"])
                lines = archive.read("index.csv").splitlines()
                self.assertEqual(len(lines), 1)
                self.assertIn(b"pdf_sha256", lines[0])

    def test_all_patrols_versions_and_hashes_in_read_only_snapshot(self):
        self.db.execute(
            "UPDATE accounts SET approved_at=?, approved_by=? WHERE id=9",
            (STAMP, "Example operator"),
        )
        original = "Original terms\r\nLine two."
        stored = render_pdf(
            "Test vessel",
            1,
            original,
            {
                "username": "user01",
                "full_name": "Example, Zoë",
                "accepted_at": STAMP,
                "method": "typed",
                "signature": "Example, Zoë",
                "approved_at": STAMP,
                "approved_by": "Example operator",
            },
        )
        self.accept(12, 2, "Example Two")
        self.accept(9, 2, "[[[0,0],[1,1]]]", "drawn")
        self.accept(9, 1, "Example, Zoë", document=stored)
        self.db.execute("PRAGMA query_only = ON")
        files, rows = self.export()
        self.assertEqual(
            list(files),
            [
                "patrol-0001/account-000009-v0001.pdf",
                "patrol-0001/account-000009-v0002.pdf",
                "patrol-0002/account-000012-v0002.pdf",
            ],
        )
        self.assertEqual(list(self.export()[0]), list(files))
        self.assertEqual(files[rows[0]["filename"]], stored)
        self.assertEqual(rows[0]["full_name"], "Example, Zoë")
        self.assertEqual(rows[0]["account_status"], "archived")
        self.assertEqual(rows[0]["approved_by"], "Example operator")
        self.assertEqual(rows[1]["method"], "drawn")
        self.assertEqual(rows[2]["account_status"], "pending")
        self.assertEqual(rows[2]["approved_at"], "")
        for row in rows:
            pdf = files[row["filename"]]
            self.assertTrue(pdf.startswith(b"%PDF-"))
            body = original if row["version"] == "1" else "New terms"
            self.assertEqual(row["text_sha256"], hashlib.sha256(body.encode()).hexdigest())
            self.assertEqual(row["pdf_sha256"], hashlib.sha256(pdf).hexdigest())
            self.assertNotIn("signature", row)
            self.assertNotIn("password_hash", row)

    def test_user_text_never_becomes_a_path_or_spreadsheet_formula(self):
        self.accept(12, 2, "[[[0,0],[1,1]]]", "drawn")
        self.db.execute("UPDATE terms SET vessel=? WHERE version=2", ('../../ship,"a"',))
        for prefix in ("=", "-", "+", "@", "＝", "\t=", " \r\n +", "\ufeff@"):
            with self.subTest(prefix=prefix):
                value = prefix + 'SUM(1,2),"abc"'
                self.db.execute("UPDATE accounts SET full_name=? WHERE id=12", (value,))
                files, rows = self.export()
                self.assertEqual(list(files), ["patrol-0002/account-000012-v0002.pdf"])
                self.assertEqual(rows[0]["vessel"], '../../ship,"a"')
                self.assertEqual(rows[0]["full_name"], "'" + value.lstrip(" \t\r\n\ufeff"))

    def test_invalid_uncached_record_stops_export(self):
        self.accept(12, 2, "Wrong name")
        with self.assertRaises(ValueError):
            export_zip(self.db, io.BytesIO())
