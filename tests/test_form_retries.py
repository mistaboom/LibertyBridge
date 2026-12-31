"""Plain HTML and enhanced forms must agree on validation and leave secrets out."""

import re
import secrets
from html import unescape

from test_portal import APPLICATION, PortalCase

from libertybridge import form_retries, identity, web


class FormRetryTests(PortalCase):
    def retry(self, client, path, panel, fields, status=400):
        inline = client.post(
            path,
            data=dict(fields, csrf=self.session(client)["csrf"]),
            headers={"Accept": "application/json"},
        )
        self.assertEqual(inline.status_code, status)
        self.assertEqual(set(inline.json()), {"message"})
        page = self.post(client, path, status, **fields).text
        self.assertIn(f'id="{panel}-error" role="alert"', page)
        self.assertIn(inline.json()["message"], page)
        self.assertIn(self.session(client)["csrf"], page)
        for key in ("password", "current_password", "code"):
            if fields.get(key):
                self.assertNotIn(fields[key], page)
                self.assertNotIn(fields[key], inline.text)
        return page

    def test_credentials_and_one_time_codes_stay_out_of_retries(self):
        password = secrets.token_urlsafe()
        guest = dict(username="synthetic-crew", password=password)
        page = self.retry(self.member, "/login", "login", guest, 401)
        self.assertIn('name="username" value="synthetic-crew"', page)
        setup = dict(guest, code=secrets.token_hex(8), confirm=password)
        page = self.retry(self.member, "/setup", "setup", setup, 403)
        self.assertIn('name="username" value="synthetic-crew"', page)
        self.assertIn('name="code"', page)
        signup = dict(APPLICATION, **guest, confirm=secrets.token_urlsafe())
        page = self.retry(self.member, "/join", "join", signup)
        self.assertIn('name="username" value="synthetic-crew"', page)
        self.assertIn('name="first_name" value="Morgan"', page)
        self.assertNotIn(signup["confirm"], page)
        self.assertNotIn(signup["typed"], page)
        self.assertNotRegex(page, r'name="agree"[^>]+checked')
        self.assertIsNone(self.row("SELECT 1 FROM accounts"))
        self.join(self.member, **dict(signup, confirm=password))

    def test_account_drafts_share_name_fields_and_exclude_credentials(self):
        form = dict(
            APPLICATION,
            action="edit",
            administrator="yes",
            middle_name="Example",
            current_password=secrets.token_urlsafe(),
            code=secrets.token_urlsafe(),
        )
        error = identity.InvalidName("Check your name.")
        add = form_retries.enrollment(form, error)
        guest = form_retries.registration(form, error, 1)
        edit = form_retries.account_review(form, error)
        self.assertIs(add["name_error"], guest["name_error"])
        self.assertNotIn("administrator", guest["profile"])
        self.assertEqual(add["profile"]["administrator"], "yes")
        for draft in (add["profile"], guest["profile"], edit["edit_form"]):
            self.assertTrue(
                draft.keys().isdisjoint(("code", "password", "current_password", "confirm"))
            )
            for field in identity.NAME_FIELDS:
                self.assertEqual(draft[field], form[field])

    def test_invalid_settings_keep_fields_and_leave_saved_values_alone(self):
        original = tuple(self.row("SELECT plan,ipconfig,vessel FROM settings"))
        fields = dict(
            action="plan",
            total="1.25",
            unit="GB",
            users="8",
            reserve="2",
            reserve_unit="GB",
            day="24",
            clock="08:23",
            zone="UTC",
        )
        page = self.retry(self.admin, "/admin/settings", "plan", fields)
        self.assertIn('value="1.25"', page)
        self.assertIn('value="08:23"', page)
        self.assertIn('value="24" selected', page)
        self.assertIn('value="UTC"', page)
        self.assertEqual(page.count("<option selected>GB</option>"), 2)
        fields = dict(
            action="ipconfig", mode="static", address="192.0.2.3", prefix="24", dns1="invalid"
        )
        page = self.retry(self.admin, "/admin/settings", "ipconfig", fields)
        self.assertRegex(page, r'id="network-draft"[^>]* open>')
        self.assertIn('value="192.0.2.3"', page)
        self.assertIn('value="invalid"', page)
        self.assertNotIn('action="/admin/apply-network"', page)
        fields = dict(action="publish", origin="site", vessel="New Vessel", version="1")
        page = self.retry(self.admin, "/admin/settings", "agreement", fields)
        self.assertIn('value="New Vessel"', page)
        self.assertIn(self.row("SELECT body FROM terms")[0], unescape(page))
        self.assertEqual(tuple(self.row("SELECT plan,ipconfig,vessel FROM settings")), original)

    def test_agreement_retry_cannot_publish_a_stale_draft(self):
        fields = dict(action="publish", version="1", vessel="Test vessel", body="Draft <text>.")
        page = self.retry(self.admin, "/admin/settings", "agreement", fields)
        self.assertIn('value="Test vessel"', page)
        self.assertIn("Draft &lt;text&gt;.", page)
        self.assertIn("Publish version", page)
        stale = self.retry(
            self.admin, "/admin/settings", "agreement", dict(fields, version="0"), 409
        )
        self.assertIn("Draft &lt;text&gt;.", stale)
        self.assertRegex(stale, r'name="vessel"[^>]*value="Test vessel"[^>]*readonly')
        self.assertIn("Reload agreement", stale)
        self.assertNotIn("Publish version", stale)
        self.assertEqual(self.row("SELECT max(version) FROM terms")[0], 1)

    def test_retire_retry_keeps_only_the_archive_name(self):
        self.join(self.member)
        fields = dict(action="retire", current="1", label="Test cruise", confirm="wrong wording")
        page = self.retry(self.admin, "/admin/settings", "patrol", fields)
        self.assertRegex(page, r'id="close-patrol"[^>]* open>')
        self.assertIn('value="Test cruise"', page)
        self.assertNotIn("wrong wording", page)
        self.assertIsNone(self.row("SELECT 1 FROM patrol_archives"))

    def test_service_retry_stays_on_the_reviewed_row(self):
        fields = dict(
            action="service",
            operation="add",
            title="Library",
            icon="info",
            url="https://library.example.test/",
        )
        self.post(self.admin, "/admin/settings", "/admin/site?saved=1", **fields)
        duplicate = self.retry(self.admin, "/admin/settings", "service", fields)
        self.assertRegex(duplicate, r'id="add-service"[^>]* open>')
        edit = dict(
            fields,
            operation="edit",
            index="0",
            title="Updated title",
            previous_icon=fields["icon"],
            previous_url=fields["url"],
            previous_title=fields["title"],
            url="https://invalid host/",
        )
        page = self.retry(self.admin, "/admin/settings", "service", edit)
        self.assertIn('value="Updated title"', page)
        self.assertNotIn(edit["url"], page)
        stale = self.retry(
            self.admin, "/admin/settings", "service", dict(edit, previous_title="Stale")
        )
        self.assertNotIn('value="Updated title"', stale)
        self.assertIn('value="Library"', stale)

    def test_operator_password_fields_and_attempt_budget(self):
        page = self.get(self.admin, "/admin/network").text
        confirmations = re.findall(r"<input[^>]+data-confirm-operator[^>]*>", page)
        self.assertTrue(confirmations)
        for field in confirmations:
            for attribute in (
                'type="password"',
                "required",
                'maxlength="128"',
                'autocomplete="current-password"',
            ):
                self.assertIn(attribute, field)
        previous = web.throttle()
        password = secrets.token_urlsafe()
        self.post(
            self.admin,
            "/admin/setup",
            "/admin/people?saved=1",
            action="add",
            administrator="yes",
            username="new-operator",
            first_name="Test",
            last_name="Administrator",
            password=password,
            confirm=password,
            current_password=self.admin_login["password"],
        )
        self.assertEqual(list(web.attempts), [previous])
        self.post(
            self.admin, "/admin/archives/delete", 401, current_password=secrets.token_urlsafe()
        )
        self.assertEqual(len(web.attempts), 2)

    def test_password_change_retry_opens_only_the_operators_form(self):
        self.get(self.admin, "/admin/people")
        page = self.retry(
            self.admin,
            "/admin/administrators",
            "password",
            dict(
                action="password",
                current_password=self.admin_login["password"],
                password=secrets.token_urlsafe(),
                confirm=secrets.token_urlsafe(),
            ),
        )
        self.assertIn('id="change-password" open', page)
        self.assertEqual(page.count('id="password-error"'), 1)
        self.assertIn("Change password and sign out", page)

    def test_network_address_retry_requires_fresh_confirmation(self):
        from libertybridge import state

        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=1")
        fields = dict(hardware_only="0", previous="1", password=secrets.token_urlsafe())
        page = self.retry(self.admin, "/admin/address-policy", "address", fields, 401)
        self.assertRegex(page, r'id="address-policy"[^>]* open>')
        self.assertIn('value="0" selected', page)
        fields.update(previous="0", password=self.admin_login["password"])
        stale = self.retry(self.admin, "/admin/address-policy", "address", fields, 409)
        self.assertIn("Reload saved settings", stale)
        self.assertNotIn("Save address policy", stale)
        self.assertTrue(self.row("SELECT hardware_only FROM traffic_settings")[0])

    def test_new_agreement_between_attempts_clears_consent(self):
        from libertybridge import accounts, form_retries

        values = form_retries.registration(APPLICATION, accounts.TypedSignatureError("Retry"), 2)
        self.assertNotIn("signature_error", values)
        self.assertNotIn("typed", values)
        self.assertIn("agreement changed", values["join_error"])

    def test_changed_rule_requires_review_before_retry(self):
        path, saved = "/admin/settings", "/admin/network?saved=1"
        other = self.browser()
        self.post(other, "/login", "/dashboard", **self.admin_login)
        for category, initial, changed, latest_label in (
            ("network", "192.0.2.0/24", "192.0.2.0/25", "Original"),
            ("infrastructure", "02:00:00:00:00:01", "02:00:00:00:00:01", "Renamed"),
        ):
            with self.subTest(category=category):
                self.post(
                    self.admin, path, saved, action=category, label="Original", address=initial
                )
                uid = self.row("SELECT id FROM policy WHERE category=?", category)[0]
                draft = dict(
                    action="edit",
                    category=category,
                    id=uid,
                    previous_label="Original",
                    previous_address=initial,
                    label="Rejected draft",
                    address=initial,
                )
                self.post(other, path, saved, **dict(draft, label=latest_label, address=changed))
                stale = self.retry(self.admin, path, "rule", draft, 409)
                self.assertIn(f"Unsaved edit · {draft['label']} · {initial}", stale)
                row = stale.split(f'id="policy-{uid}"', 1)[1].split("</tbody>", 1)[0]
                self.assertIn(f'href="/admin/network#policy-{uid}"', row)
                self.assertNotIn("<form", row)
                self.assertEqual(
                    tuple(self.row("SELECT label,address FROM policy WHERE id=?", uid)),
                    (latest_label, changed),
                )
                reloaded = self.get(self.admin, "/admin/network").text
                row = reloaded.split(f'id="policy-{uid}"', 1)[1].split("</tbody>", 1)[0]
                self.assertIn(f'name="previous_address" value="{changed}"', row)
                self.assertIn(f'name="previous_label" value="{latest_label}"', row)
                self.assertIn("Save changes", row)
                current = dict(draft, previous_label=latest_label, previous_address=changed)
                self.post(self.admin, path, saved, **current)

    def test_management_protection_keeps_the_unchanged_rule_editable(self):
        from libertybridge import state

        path = "/admin/settings"
        self.post(
            self.admin,
            path,
            "/admin/network?saved=1",
            action="network",
            address="10.0.1.0/24",
            label="Original",
        )
        uid = self.row("SELECT id FROM policy")[0]
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET management_address='10.0.1.2'")
        draft = dict(
            action="edit",
            category="network",
            id=uid,
            previous_label="Original",
            previous_address="10.0.1.0/24",
            label="Narrower",
            address="10.0.1.128/25",
        )
        page = self.retry(self.admin, path, "rule", draft, 409)
        self.assertIn('value="Narrower"', page)
        self.assertIn('value="10.0.1.128/25"', page)
        self.assertIn("Save changes", page)
        self.assertNotIn("Reload rule", page)
