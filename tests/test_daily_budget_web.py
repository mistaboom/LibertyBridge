"""Crew-controlled budgeting through the ordinary and enhanced usage controls."""

import re
from datetime import UTC, datetime

from test_portal import PASSWORD, PortalCase

from libertybridge import state
from libertybridge.billing import GB

SAVE = "/dashboard?daily=1#usage-controls"
SETTINGS = dict(action="daily_budget", enabled="yes", reset_time="17:35", zone="America/Anchorage")


class DailyBudgetWebTests(PortalCase):
    def card_summary(self, page, card, *, opened=False):
        match = re.search(
            rf'<details ([^>]*id="{card}"[^>]*)>\s*<summary[^>]*>(.*?)</summary>', page, re.S
        )
        self.assertIsNotNone(match, card)
        self.assertEqual("open" in match[1].split(), opened, card)
        return " ".join(re.sub(r"<[^>]+>", "", match[2]).split())

    def enhanced(self, **fields):
        return self.member.post(
            "/device",
            data={"csrf": self.session(self.member)["csrf"], **fields},
            headers={"Accept": "application/json"},
        )

    def test_controls_between_balance_and_stats_separate_from_devices(self):
        self.approve(self.join(self.member))
        page = self.get(self.member, "/dashboard").text
        balance, controls, stats, devices = (
            page.index(f'id="{card}"')
            for card in ("balance-title", "usage-controls", "usage-stats", "devices")
        )
        self.assertTrue(balance < controls < stats < devices)
        self.assertIn("Data remaining", page[balance:controls])
        summary = self.card_summary(page, "usage-controls")
        self.assertIn("Usage controls", summary)
        self.assertIn("Daily budget off", summary)
        self.assertIn("Usage stats", self.card_summary(page, "usage-stats"))
        self.assertIn("Your devices", self.card_summary(page, "devices"))
        self.assertIn('id="daily-budget"', page[controls:stats])
        self.assertIn('<select name="zone"', page[controls:stats])
        self.assertNotIn('aria-label="Daily budget used"', page)
        self.assertNotIn("data-device", page[controls:stats])
        self.assertNotIn('name="reset_time"', page[devices:])

    def test_one_setting_for_all_devices_scoped_to_the_signed_in_account(self):
        uid = self.join(self.member)
        self.approve(uid)
        phone = self.browser()
        self.post(phone, "/login", "/dashboard", username="morgan", password=PASSWORD)
        other = self.browser()
        other_uid = self.join(
            other, username="tom", first_name="Tom", last_name="Rivers", typed="Tom Rivers"
        )
        self.approve(other_uid)
        self.assertEqual(self.get(phone, "/dashboard").text.count('name="reset_time"'), 1)
        self.post(self.member, "/device", SAVE, **SETTINGS, account=other_uid)
        row = self.row("SELECT account,reset_time,zone FROM daily_budgets")
        self.assertEqual(tuple(row), (uid, "17:35", "America/Anchorage"))
        page = self.get(phone, SAVE).text
        self.card_summary(page, "usage-controls", opened=True)
        self.card_summary(page, "devices")
        self.assertIn('name="enabled" value="yes" checked', page)
        self.assertIn('value="17:35"', page)
        self.assertIn('value="America/Anchorage" selected', page)
        self.assertIn("left today", page)
        self.assertIn("Daily budget off", self.get(other, "/dashboard").text)
        self.post(other, "/device", SAVE, action="daily_budget", account=uid)
        self.assertIsNotNone(self.row("SELECT 1 FROM daily_budgets WHERE account=?", uid))
        self.post(phone, "/device", SAVE, action="daily_budget")
        self.assertIsNone(self.row("SELECT 1 FROM daily_budgets"))

    def test_dashboard_exhaustion_and_local_reset_preserve_cycle_usage(self):
        uid = self.join(self.member)
        person = self.approve(uid)
        phone = self.browser()
        self.post(phone, "/login", "/dashboard", username="morgan", password=PASSWORD)
        # At Jan 15 00:00 UTC the next Anchorage reset is 02:35 UTC.
        # The initial and final partial days give 18 budget periods through Jan 31.
        with state.database(write=True) as db:
            db.execute(
                "UPDATE accounts SET quota_mode='custom',custom_bytes=? WHERE id=?", (36 * GB, uid)
            )
        self.post(self.member, "/device", SAVE, **SETTINGS)
        active = self.get(phone, "/dashboard").text
        summary = self.card_summary(active, "usage-controls")
        self.assertIn("2.00 GB left today", summary)
        self.assertIn("17:35 AKST", summary)
        self.assertRegex(active, r'<progress [^>]*aria-label="Daily budget used"')
        devices = [self.session(client)["device"] for client in (self.member, phone)]
        with state.database(write=True) as db:
            db.executemany(
                "INSERT INTO usage VALUES(?,?,?,?,?)",
                [
                    (person, devices[0], state.now(), GB, 0),
                    (person, devices[1], state.now(), 0, GB),
                ],
            )
        state.datetime.now.return_value = datetime(2026, 1, 15, 2, 34, 59, tzinfo=UTC)
        reached = self.get(phone, "/dashboard").text
        self.assertIn("Daily budget reached", reached)
        summary = self.card_summary(reached, "usage-controls")
        self.assertIn("0.00 GB left today", summary)
        self.assertIn("17:35 AKST", summary)
        self.assertIn("2.00 GB of 2.00 GB used today", reached)
        state.datetime.now.return_value = datetime(2026, 1, 15, 2, 35, tzinfo=UTC)
        resumed = self.get(self.member, "/dashboard").text
        self.assertNotIn("Daily budget reached", resumed)
        self.assertIn("2.00 GB left today", self.card_summary(resumed, "usage-controls"))
        self.assertIn("0.00 GB of 2.00 GB used today", resumed)
        self.assertIn("2.00 GB of 36.00 GB used", resumed)

    def test_invalid_edits_keep_draft_and_preserve_saved_schedule(self):
        self.approve(self.join(self.member))
        saved = self.enhanced(**SETTINGS)
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(saved.json(), {"location": SAVE})
        for changes in (dict(reset_time="24:01", zone="UTC"), dict(zone="Not/AZone")):
            with self.subTest(changes=changes):
                invalid = SETTINGS | changes
                page = self.post(self.member, "/device", 400, **invalid).text
                self.card_summary(page, "usage-controls", opened=True)
                self.card_summary(page, "devices")
                self.assertIn('id="daily-error"', page)
                self.assertIn('name="enabled" value="yes" checked', page)
                self.assertIn(f'value="{invalid["reset_time"]}"', page)
                if invalid["zone"] == "UTC":
                    self.assertIn('value="UTC" selected', page)
                failed = self.enhanced(**invalid)
                self.assertEqual(failed.status_code, 400)
                self.assertIn(failed.json()["message"], page)
                row = self.row("SELECT reset_time,zone FROM daily_budgets")
                self.assertEqual(tuple(row), ("17:35", "America/Anchorage"))

    def test_current_signature_active_account_and_csrf_required(self):
        self.post(self.member, "/device", 404, **SETTINGS)
        uid = self.join(self.member)
        self.post(self.member, "/device", 404, **SETTINGS)
        self.approve(uid)
        self.post(self.member, "/device", 403, **SETTINGS, csrf="")
        self.post(
            self.admin,
            "/admin/settings",
            "/admin/agreement?saved=1",
            action="publish",
            version="1",
            vessel="Test vessel",
            body="Updated agreement for this patrol.",
            publish="yes",
        )
        self.post(self.member, "/device", 409, **SETTINGS)
        self.assertNotIn('id="daily-budget"', self.get(self.member, "/dashboard").text)
        self.assertIsNone(self.row("SELECT 1 FROM daily_budgets"))

    def test_sample_and_unlimited_accounts_cannot_enable_a_budget(self):
        uid = self.join(self.member)
        person = self.approve(uid)
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET quota_mode='unlimited' WHERE id=?", (uid,))
        self.assertNotIn('name="reset_time"', self.get(self.member, "/dashboard").text)
        self.post(self.member, "/device", 400, **SETTINGS)
        with state.database(write=True) as db:
            db.execute("UPDATE accounts SET quota_mode='standard',is_sample=1 WHERE id=?", (uid,))
            db.execute("UPDATE people SET is_sample=1 WHERE id=?", (person,))
        self.assertNotIn('name="reset_time"', self.get(self.member, "/dashboard").text)
        self.post(self.member, "/device", 404, **SETTINGS)
        self.assertIsNone(self.row("SELECT 1 FROM daily_budgets"))

    def test_manage_keeps_the_selected_device_open_after_non_script_actions(self):
        self.approve(self.join(self.member))
        device = self.session(self.member)["device"]
        location = f"/dashboard?devices=1&manage={device}#device-{device}"
        fields = dict(id="current", manage="yes")
        self.post(self.member, "/device", location, **fields, action="name", name="My phone")
        for action, control in (("pause", "Resume internet"), ("resume", "Pause internet")):
            self.post(self.member, "/device", location, **fields, action=action)
            page = self.get(self.member, location).text
            self.card_summary(page, "devices", opened=True)
            self.card_summary(page, "usage-controls")
            self.assertRegex(page, rf'<details [^>]*id="device-{device}"[^>]* open>')
            panel = page.split(f'id="device-{device}"', 1)[1].split("</details>", 1)[0]
            summary, controls = panel.split("</summary>", 1)
            self.assertIn("My phone", summary)
            self.assertIn("Manage", summary)
            self.assertIn('name="manage" value="yes"', controls)
            self.assertIn(control, controls)
            self.assertIn('value="forget"', controls)
