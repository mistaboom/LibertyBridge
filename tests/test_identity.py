"""Reusable identity fields, credentials and crew name matching."""

import os
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from libertybridge import accounts, admins, identity, state

PROFILE = dict(first_name="Zoë", last_name="O'Neil", username="zoe")


class IdentityTests(unittest.TestCase):
    def test_shared_registration_and_login_controls(self):
        templates = Environment(
            loader=FileSystemLoader(state.HERE / "templates"), undefined=StrictUndefined
        )
        fields = templates.get_template("identity.html").module
        crew = fields.identity_fields(own=True)
        admin = fields.identity_fields()
        manual = fields.identity_fields(include_password=False)
        for markup in (crew, admin, manual):
            self.assertRegex(markup, r'name="first_name"[^>]* required')
            self.assertRegex(markup, r'name="last_name"[^>]* required')
            self.assertIn('name="middle_name"', markup)
            self.assertNotRegex(markup, r'name="middle_name"[^>]* required')
            self.assertEqual(markup.count('name="username"'), 1)
            self.assertNotIn('name="full_name"', markup)
        self.assertIn('autocomplete="given-name"', crew)
        self.assertNotIn('autocomplete="given-name"', admin)
        self.assertIn('autocomplete="new-password"', admin)
        self.assertNotIn('type="password"', manual)
        self.assertIn('autocomplete="current-password"', fields.login_fields())

    def test_combines_only_validated_fields(self):
        form = dict(PROFILE, first_name=" Zoë ", middle_name="Lee    Jean", full_name="Ignored")
        self.assertEqual(
            identity.registration(form),
            dict(
                PROFILE,
                middle_name="Lee Jean",
                full_name="Zoë Lee Jean O'Neil",
                name_key="neil o zoe",
            ),
        )

    def test_optional_middle_name_does_not_change_review_key(self):
        omitted = identity.registration(PROFILE)
        self.assertEqual(omitted["full_name"], "Zoë O'Neil")
        self.assertEqual(omitted["middle_name"], "")
        self.assertEqual(omitted, identity.registration(dict(PROFILE, middle_name="  ")))
        namesake = identity.registration(dict(PROFILE, middle_name="Alex", first_name="Zoe"))
        self.assertEqual(omitted["name_key"], namesake["name_key"])
        self.assertNotEqual(omitted["full_name"], namesake["full_name"])

    def test_preserves_case_punctuation_and_unicode_spelling(self):
        for first, middle, last in (
            ("mArIe-ClAiRe", "J.-P.", "O’Neil"),
            ("Jose\u0301", "M.", "de la Cruz"),
            ("שירה", "", "כהן"),
            ("श्रेया", "", "देवी"),
            ("小林", "太郎", "ヤマダ・サトウ"),
            ("Keʻala", "", "Crew 001"),
        ):
            with self.subTest(first=first):
                profile = identity.registration(
                    dict(PROFILE, first_name=first, middle_name=middle, last_name=last)
                )
                self.assertEqual(
                    profile["full_name"], " ".join(filter(None, (first, middle, last)))
                )

    def test_rejects_junk_in_each_provided_name_field(self):
        for field in ("first_name", "middle_name", "last_name"):
            for value in ("Jo😀", "Jo1️⃣", "Jo★", "Jo!!!", "Jo--Lee", "Jo. .", "Jo'’Lee", ".", "123"):
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaisesRegex(identity.InvalidName, field.replace("_", " ")),
                ):
                    identity.registration(PROFILE | {field: value})

    def test_missing_and_unusable_names(self):
        for fields in (
            {"first_name": "  "},
            {"last_name": ""},
            {"middle_name": "A\x00B"},
            {"first_name": "A" * 40, "last_name": "B" * 40},
        ):
            with self.subTest(fields=fields), self.assertRaises(identity.InvalidName):
                identity.registration(PROFILE | fields)
        with self.assertRaises(identity.InvalidName):
            identity.registration(dict(username="zoe", full_name="Zoë O'Neil"))

    def test_login_and_registration_normalize_username_together(self):
        form = dict(PROFILE, username="  ZoE.L-2_ ")
        self.assertEqual(identity.login_name(form), "zoe.l-2_")
        self.assertEqual(identity.registration(form)["username"], identity.login_name(form))
        for username in ("zo", "_zoe", "x" * 33, "zo e"):
            with self.subTest(username=username), self.assertRaises(identity.Problem):
                identity.registration(dict(PROFILE, username=username))

    def test_password_validation_and_verification(self):
        password = "a sample passphrase"
        for value, confirmation in [("short", "short"), (" " * 15, " " * 15), (password, "abc")]:
            with self.assertRaises(identity.Problem):
                identity.password_hash(dict(password=value, confirm=confirmation))
        stored = identity.password_hash(dict(password=password, confirm=password))
        self.assertNotIn(password, stored)
        identity.verify_password(stored, password)
        for credential in (stored, None, "malformed"):
            with self.assertRaises(identity.Problem) as exc:
                identity.verify_password(credential, "incorrect")
            self.assertEqual(exc.exception.status, 401)


class CrewIdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=tmp))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.cfg = state.config(self.db)

    def test_approval_preserves_structured_names_and_matching_signature(self):
        member = accounts.insert_pending(self.db, self.cfg, dict(PROFILE, middle_name="Lee"), None)
        signed = dict(agree="yes", method="typed", version=str(self.cfg["terms"]["version"]))
        with self.assertRaises(identity.Problem):
            accounts.accept(self.db, member, self.cfg["terms"], dict(signed, typed="Zoë O'Neil"))
        accounts.accept(self.db, member, self.cfg["terms"], dict(signed, typed="Zoë Lee O'Neil"))
        accounts.review(
            self.db, self.cfg, "operator", dict(action="approve", id=member["id"], verified="yes")
        )
        person = self.db.execute("SELECT * FROM people").fetchone()
        for row in (member, person):
            self.assertEqual(row["first_name"], "Zoë")
            self.assertEqual(row["middle_name"], "Lee")
            self.assertEqual(row["last_name"], "O'Neil")
            self.assertEqual(row["full_name"], "Zoë Lee O'Neil")

    def test_manual_enrollment_uses_the_same_fields(self):
        form = dict(PROFILE, action="add", verified="yes", middle_name="Jay")
        member, _ = accounts.issue_setup(self.db, self.cfg, "operator", form)
        for field, value in identity.registration(form).items():
            self.assertEqual(member[field], value)

    def test_rejects_invalid_names_before_creating_new_accounts(self):
        form = dict(PROFILE, last_name="O'Neil...", action="add", verified="yes")
        with self.assertRaises(identity.InvalidName):
            accounts.issue_setup(self.db, self.cfg, "operator", form)
        with self.assertRaises(identity.InvalidName):
            admins.bootstrap(self.db, form)
        self.assertIsNone(self.db.execute("SELECT 1 FROM accounts").fetchone())
        self.assertIsNone(self.db.execute("SELECT 1 FROM administrators").fetchone())

    def test_existing_administrator_can_still_open_a_crew_account(self):
        self.db.execute(
            """INSERT INTO administrators
               (username,first_name,last_name,full_name,password_hash,created)
               VALUES ('operator','Alex','Test!','Alex Test!',zeroblob(0),?)""",
            (state.now(),),
        )
        member = admins.crew_account(self.db, self.cfg, "operator")
        self.assertEqual(member["full_name"], "Alex Test!")
