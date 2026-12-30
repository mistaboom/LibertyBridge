"""The directory preserves agreement evidence and separates the two roles."""

import csv
import io
import zipfile

from test_portal import APPLICATION, PASSWORD, REVIEWED, PortalCase

from libertybridge import accounts, archive, patrols, state


class EditorTests(PortalCase):
    path = "/admin/review"

    def setUp(self):
        super().setUp()
        self.uid = self.join(self.member)
        self.person = self.approve(self.uid)
        device = self.session(self.member)["device"]
        with state.database(write=True) as db:
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)", (self.person, device, state.now(), 13, 29)
            )

    def fields(self, **changes):
        row = self.row("SELECT * FROM accounts WHERE id=?", self.uid)
        form = {k: row[k] for k in ("first_name", "middle_name", "last_name")}
        form.update(
            action="edit", id=self.uid, revision=self.revision(self.uid), mode=row["quota_mode"]
        )
        if row["administrator"]:
            form["administrator"] = "yes"
        return form | changes

    def edit(self, expected=REVIEWED, **changes):
        return self.post(self.admin, self.path, expected, **self.fields(**changes))

    def test_name_and_quota_preserve_past_signatures_and_identity(self):
        pdf = self.get(self.member, f"/record/{self.uid}/1.pdf").content
        original = self.fields()
        self.edit(middle_name="Lee", username="different", mode="custom", amount="1.25")
        self.post(self.admin, self.path, 409, **original)
        account = self.row("SELECT * FROM accounts WHERE id=?", self.uid)
        self.assertEqual(
            (account["username"], account["person"], account["custom_bytes"]),
            ("morgan", self.person, 1_250_000_000),
        )
        self.assertEqual(self.get(self.member, f"/record/{self.uid}/1.pdf").content, pdf)
        self.assertIn("Morgan Lee Stone", self.get(self.member, "/dashboard").text)
        with state.database(write=True) as db:
            db.execute(
                "INSERT INTO terms SELECT 2,vessel,body,published FROM terms WHERE version=1"
            )
        self.post(
            self.member,
            "/accept",
            "/dashboard",
            typed="Morgan Lee Stone",
            method="typed",
            agree="yes",
            version="2",
        )
        self.edit(last_name="River", mode="standard")
        with state.database(write=True) as db:
            self.assertEqual(
                tuple(
                    db.execute(
                        "SELECT full_name,name_key FROM people WHERE id=?", (self.person,)
                    ).fetchone()
                ),
                ("Morgan Lee River", "morgan river"),
            )
            self.assertEqual(
                state.totals(db, state.config(db), self.person), {"up": 13, "down": 29}
            )
            db.execute("UPDATE acceptance SET document=NULL WHERE version=1")
            self.assertEqual(
                [r["full_name"] for r in patrols.receipts(db, 1)],
                ["Morgan Lee Stone", "Morgan Stone"],
            )
            out = io.BytesIO()
            archive.export_zip(db, out)
            with zipfile.ZipFile(out) as bundle:
                records = csv.DictReader(io.StringIO(bundle.read("index.csv").decode()))
                self.assertEqual(
                    [row["full_name"] for row in records], ["Morgan Stone", "Morgan Lee Stone"]
                )
            self.assertTrue(accounts.document(db, self.uid, 1).startswith(b"%PDF"))

    def test_invalid_edit_is_atomic_and_does_not_expose_credentials(self):
        page = self.edit(
            400, first_name="", middle_name="Lee", administrator="yes", current_password=PASSWORD
        )
        self.assertIn('id="edit-error"', page.text)
        self.assertIn('value="Lee"', page.text)
        self.assertNotIn(PASSWORD, page.text)
        self.edit(400, administrator="yes", current_password=PASSWORD, mode="custom", amount="-5")
        self.edit(401, administrator="yes", last_name="River", mode="unlimited")
        self.post(
            self.member,
            self.path,
            403,
            **self.fields(administrator="yes", current_password=PASSWORD),
        )
        self.assertEqual(
            tuple(
                self.row(
                    "SELECT full_name,quota_mode,administrator FROM accounts WHERE id=?", self.uid
                )
            ),
            ("Morgan Stone", "standard", None),
        )
        self.assertIsNotNone(self.session(self.member))

    def test_role_change_signs_out_preserves_credential_and_cancels_setup(self):
        before = self.revision(self.uid)
        self.post(self.admin, "/admin/setup", 200, id=self.uid, action="recover", verified="yes")
        self.edit(middle_name="Lee", administrator="yes", current_password=PASSWORD)
        self.assertIsNone(self.session(self.member))
        self.assertIsNone(self.row("SELECT * FROM password_setup"))
        self.assertEqual(
            tuple(
                self.row(
                    "SELECT password_hash,quota_mode,person FROM accounts WHERE id=?", self.uid
                )
            ),
            (None, "standard", self.person),
        )
        self.assertEqual(
            self.row("SELECT full_name FROM administrators WHERE username='morgan'")[0],
            "Morgan Lee Stone",
        )
        self.post(
            self.admin,
            self.path,
            409,
            action="delete",
            removal="erase-agreements",
            password=PASSWORD,
            previous="active",
            confirm="morgan",
            id=self.uid,
            revision=before,
        )
        self.get(self.member, "/")
        self.post(self.member, "/login", "/dashboard", **APPLICATION)
        self.get(self.member, "/admin")
        demote = self.fields(current_password=PASSWORD)
        del demote["administrator"]
        self.post(self.member, self.path, 409, **demote)
        self.post(self.admin, self.path, 401, **dict(demote, current_password=""))
        self.post(self.admin, self.path, REVIEWED, **demote)
        self.assertIsNone(self.session(self.member))
        self.get(self.member, "/")
        self.post(self.member, "/login", "/dashboard", **APPLICATION)
        self.get(self.member, "/admin", 403)
        self.assertEqual(self.session(self.member)["account"], self.uid)
        self.assertEqual(self.row("SELECT person FROM usage")[0], self.person)
        self.assertIsNone(self.row("SELECT * FROM admin_people WHERE username='morgan'"))

    def test_admin_deletion_cannot_target_self_or_leave_credentials(self):
        self.edit(administrator="yes", middle_name="Lee", current_password=PASSWORD)
        self.get(self.admin, "/admin/people")
        own = self.session(self.admin)["account"]
        delete = dict(
            action="delete", previous="active", password=PASSWORD, removal="erase-agreements"
        )
        self.post(
            self.admin,
            self.path,
            409,
            id=own,
            revision=self.revision(own),
            confirm=self.admin_login["username"],
            **delete,
        )
        self.post(
            self.admin,
            self.path,
            REVIEWED,
            id=self.uid,
            revision=self.revision(self.uid),
            confirm="morgan",
            **delete,
        )
        self.assertIsNone(self.row("SELECT * FROM administrators WHERE username='morgan'"))
        self.assertIsNone(self.row("SELECT * FROM agreement_names"))
        self.assertIsNone(self.row("SELECT * FROM acceptance"))
        self.assertEqual(self.row("SELECT uploaded+downloaded FROM usage")[0], 42)
        self.get(self.member, "/")
        self.post(self.member, "/login", 401, **APPLICATION)
        self.assertGreater(self.join(self.member), self.uid)
        self.assertIsNone(self.row("PRAGMA foreign_key_check"))

    def test_legacy_conflict_does_not_merge_or_block_other_accounts(self):
        with state.database(write=True) as db:
            db.execute(
                "UPDATE accounts SET username=? WHERE id=?",
                (self.admin_login["username"], self.uid),
            )
        page = self.get(self.admin, "/admin/people")
        self.assertIn("No accounts were merged", page.text)
        self.assertIn("MORGAN STONE", page.text)
        self.assertIsNone(self.row("SELECT * FROM admin_people"))
        self.assertIsNone(self.row("SELECT administrator FROM accounts WHERE id=?", self.uid)[0])

    def test_disabled_admin_and_previously_suspended_personal_access_are_distinct(self):
        self.edit(administrator="yes", current_password=PASSWORD)
        with state.database(write=True) as db:
            db.execute("UPDATE administrators SET enabled=0 WHERE username='morgan'")
            db.execute("PRAGMA user_version=17")
        state.init()
        self.assertEqual(
            self.row("SELECT status FROM accounts WHERE id=?", self.uid)[0], "suspended"
        )
        self.get(self.admin, "/admin/people")
        with state.database(write=True) as db:
            db.execute("UPDATE administrators SET enabled=1 WHERE username='morgan'")
        self.assertIn("Administrator access active", self.get(self.admin, "/admin/people").text)
        self.post(
            self.admin,
            self.path,
            REVIEWED,
            action="suspend",
            current_password=PASSWORD,
            id=self.uid,
            revision=self.revision(self.uid),
        )
        self.assertEqual(
            self.row("SELECT enabled FROM administrators WHERE username='morgan'")[0], 0
        )
