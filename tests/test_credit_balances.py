"""Applied credits affect allowances while the recorded traffic remains intact."""

from datetime import datetime, timedelta

from test_portal import PortalCase

from libertybridge import accounts, attribution, daily_budget, grants, pace, state, usage_warnings
from libertybridge.billing import GB


class CreditBalanceTests(PortalCase):
    def setUp(self):
        super().setUp()
        self.uid = self.join(self.member)
        self.person = self.approve(self.uid)
        self.device = self.session(self.member)["device"]
        self.binding = {"00:00:5e:00:53:01": self.device}

    def account(self, db, limit):
        db.execute(
            "UPDATE accounts SET quota_mode='custom',custom_bytes=? WHERE id=?", (limit, self.uid)
        )
        return db.execute("SELECT * FROM accounts WHERE id=?", (self.uid,)).fetchone()

    def usage(self, db, stamp, up, down):
        db.execute(
            "INSERT INTO usage VALUES(?,?,?,?,?)",
            (self.person, self.device, stamp.isoformat(), up, down),
        )

    def credit(self, db, stamp, uploaded):
        cfg = state.config(db)
        ended = int(stamp.timestamp()) * 1_000_000
        db.execute(
            """INSERT INTO outage_credits
               (patrol,cycle,account,person,ended,stamp,uploaded,incident,recorded)
               VALUES(1,?,?,?,?,?,?,?,?)""",
            (
                cfg["start"],
                self.uid,
                self.person,
                ended,
                stamp.isoformat(),
                uploaded,
                ended // 1_000_000 - 8,
                state.now(),
            ),
        )

    def test_credits_reopen_allowance_and_preserve_gross_traffic(self):
        with state.database(write=True) as db:
            account = self.account(db, 8 * GB)
            cfg = state.config(db)
            self.usage(db, cfg["as_of"], 6 * GB, 2 * GB)
            self.assertEqual(grants.freeze(db, self.binding).devices[0].remaining, 0)
            self.credit(db, cfg["as_of"], 3 * GB)
            db.execute("PRAGMA query_only=ON")
            totals = dict(up=6 * GB, down=2 * GB)
            self.assertEqual(state.totals(db, cfg), totals)
            summary = pace.personal_summary(db, cfg, account, now=cfg["as_of"])
            self.assertEqual(summary.balance, state.balance(db, cfg, account))
            self.assertEqual(summary.balance["credited"], 3 * GB)
            self.assertEqual(summary.cycle.used, 5 * GB)
            self.assertEqual(summary.device_totals, {self.device: 8 * GB})
            sites = attribution.usage_month(db, cfg, self.person, balance=summary.balance)
            self.assertEqual(sum(site.total for site in sites), 8 * GB)
            self.assertEqual(pace.report(db, cfg, sample=False, now=cfg["as_of"]).used, 8 * GB)
            self.assertEqual(grants.freeze(db, self.binding).devices[0].remaining, 3 * GB)
            self.assertEqual(accounts.cycle_usage(db, cfg).get(self.uid), 5 * GB)
            self.assertEqual(
                usage_warnings.pending(db, cfg, [account], usage_warnings.read(db)), []
            )
        page = self.get(self.member, "/dashboard").text
        self.assertIn("5.00 GB of 8.00 GB used", page)
        self.assertIn("Outage credits", page)
        self.assertIn("−3.00 GB", page)
        self.assertIn("8.00 GB this cycle", page)

    def test_late_credits_follow_original_polls_across_daily_reset(self):
        with state.database(write=True) as db:
            account = self.account(db, 18_000)
            cfg = state.config(db)
            daily_budget.save(db, cfg, account, dict(enabled="yes", reset_time="00:30", zone="UTC"))
            before = cfg["as_of"] + timedelta(minutes=29, seconds=57)
            after = before + timedelta(seconds=7)
            state.datetime.now.return_value = after
            cfg = state.config(db)
            self.usage(db, before, 200, 800)
            self.usage(db, after, 300, 750)
            self.assertEqual(grants.freeze(db, self.binding).devices[0].remaining, 0)
            self.credit(db, before, 200)
            self.credit(db, after, 50)
            balance = state.balance(db, cfg, account)
            daily = daily_budget.status(db, cfg, account, balance)
            self.assertEqual(balance["used"], 1800)
            self.assertEqual(daily["limit"], (18_000 - 800) // 17)
            self.assertEqual(daily["used"], 1000)
            self.assertEqual(grants.freeze(db, self.binding).devices[0].remaining, 11)

    def test_credits_are_personal_and_never_erase_downloads_or_cross_the_cycle(self):
        with state.database(write=True) as db:
            account = self.account(db, 100)
            cfg = state.config(db)
            previous = cfg["as_of"] - timedelta(days=1)
            self.usage(db, previous, 70, 30)
            self.credit(db, previous, 70)
            # A returning person keeps the earlier patrol's usage and its credit.
            db.execute("UPDATE accounts SET status='archived' WHERE id=?", (self.uid,))
            uid = db.execute(
                """INSERT INTO accounts(patrol,person,username,full_name,name_key,created,status)
                   VALUES(2,?,'example','Crew Example','crew example',?,'active')""",
                (self.person, state.now()),
            ).lastrowid
            self.assertEqual(accounts.cycle_usage(db, dict(cfg, patrol=2)), {uid: 30})
            boundary = datetime.fromisoformat(cfg["end"])
            self.usage(db, boundary, 80, 20)
            self.assertEqual(state.balance(db, cfg, account)["used"], 30)
            state.datetime.now.return_value = boundary
            self.assertEqual(state.balance(db, state.config(db), account)["used"], 100)
            self.assertEqual(state.charged_bytes(10, 20, 100), 20)
