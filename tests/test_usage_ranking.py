"""Rank shared, synthetic balances and exercise the server-rendered filters."""

import os
import secrets
import unittest
from collections import deque
from datetime import UTC, datetime
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from test_portal import ORIGIN

from libertybridge import accounts, admins, state, usage_ranking, web
from libertybridge.billing import GB, Plan


def member(uid, username, used, *, limit=GB, status="active", sample=False, administrator=None):
    return {
        "id": uid,
        "username": username,
        "full_name": f"Test {username}",
        "status": status,
        "is_sample": sample,
        "administrator": administrator,
        "balance": {"used": used, "limit": limit},
    }


class RankingTests(unittest.TestCase):
    def test_exact_sorting_stable_ties_and_zeroes_without_reordering_directory(self):
        members = [
            member(1, "zero", 0, limit=None),
            member(2, "beta", 2**53),
            member(3, "alpha", 2**53, limit=None, status="suspended"),
            member(4, "chief", 2**53 + 1, limit=None, administrator="chief"),
            member(5, "pending", 2**56, status="pending"),
            member(6, "old", 2**56, status="archived"),
            member(7, "simulated", 2**56, sample=True, limit=None),
            member(8, "denied", 2**56, status="denied"),
        ]
        ranking = usage_ranking.report(members)
        self.assertFalse(ranking.opened)
        self.assertEqual([m["id"] for m in ranking.rows], [4, 3, 2, 1])
        self.assertEqual(ranking.used, 3 * 2**53 + 1)
        limited = usage_ranking.report(members, "unlimited")
        self.assertEqual([m["id"] for m in limited.rows], [4, 3, 1])
        self.assertEqual(limited.used, 2**54 + 1)
        self.assertEqual([m["id"] for m in members], list(range(1, 9)))
        self.assertEqual(usage_ranking.report(members, "invalid"), ranking)

    def test_empty_views_and_zero_usage_render_without_a_script(self):
        template = web.templates.get_template("usage_ranking.html")

        def render(members, view):
            return template.render(
                usage_ranking=usage_ranking.report(members, view),
                plan=Plan(),
                cfg={"as_of": datetime(2026, 1, 6, tzinfo=UTC)},
            )

        capped = member(3, "example", 0)
        capped["full_name"] = "Example <Crew>"
        self.assertIn("No active or suspended crew", render([], "all"))
        empty = render([capped], "unlimited")
        self.assertIn("No crew accounts have an unlimited allowance", empty)
        self.assertIn('href="/admin?ranking=all#usage-ranking"', empty)
        zero = render([capped], "all")
        self.assertIn("1. EXAMPLE &lt;CREW&gt;", zero)
        self.assertIn('value="0" max="1"', zero)
        self.assertIn("1.00 GB allowance", zero)

    def test_admin_overview_includes_prior_patrol_and_preserves_whole_vessel_chart(self):
        work = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=work))
        self.enterContext(patch.object(web, "attempts", deque()))
        clock = self.enterContext(patch.object(state, "datetime", wraps=datetime))
        clock.now.return_value = datetime(2026, 1, 15, tzinfo=UTC)
        client = self.enterContext(TestClient(web.app, base_url=ORIGIN, follow_redirects=False))
        client.get("/").raise_for_status()
        secret = secrets.token_urlsafe()
        with state.database(write=True) as db:
            csrf = web.session(db, client.cookies[web.session_cookie])["csrf"]
            cfg = state.config(db)
            stamp = cfg["start"]
            db.execute(
                "INSERT INTO people(id,name_key,full_name) VALUES(1,'alex example','Alex Example')"
            )
            for uid, patrol, username, status in (
                (1, 1, "alex", "suspended"),
                (2, 2, "previous", "archived"),
            ):
                db.execute(
                    """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,status)
                              VALUES(?,?,1,?,'Alex Example','alex example',?,?)""",
                    (uid, patrol, username, stamp, status),
                )
                device = accounts.bind_browser(db, uid, "test", "Tablet")
                db.execute("INSERT INTO usage VALUES(1,?,?,?,?)", (device, stamp, uid * GB, GB))
            db.execute(
                "INSERT INTO usage VALUES(1,?,'2020-01-01T00:00:00+00:00',?,0)", (device, 9 * GB)
            )
            admins.bootstrap(
                db,
                {
                    "first_name": "Casey",
                    "last_name": "Example",
                    "username": "operator",
                    "password": secret,
                    "confirm": secret,
                },
            )
            admin = admins.crew_account(db, cfg, "operator")
            device = accounts.bind_browser(db, admin["id"], "test", "Phone")
            db.execute(
                "INSERT INTO usage VALUES(?,?,?,?,?)", (admin["person"], device, stamp, GB, GB)
            )
            db.execute("INSERT INTO infrastructure_usage VALUES(?,?,?)", (stamp, 3 * GB, GB))

        self.assertEqual(client.get("/admin?ranking=all").status_code, 303)
        response = client.post(
            "/login", data={"username": "operator", "password": secret, "csrf": csrf}
        )
        self.assertEqual(response.status_code, 303)
        overview = client.get("/admin").text
        self.assertIn('id="usage-ranking">', overview)
        self.assertIn('href="/admin?ranking=unlimited#usage-ranking"', overview)
        self.assertIn("2 accounts · 7.00 GB", overview)
        self.assertIn('href="/admin/people?account=1#user-1">1. ALEX EXAMPLE', overview)
        self.assertIn("alex · Suspended", overview)
        self.assertIn("5.00 GB", overview)
        self.assertIn("2. CASEY EXAMPLE", overview)
        filtered = client.get("/admin?ranking=unlimited").text
        self.assertIn('id="usage-ranking" open>', filtered)
        self.assertIn("1 unlimited account · 2.00 GB", filtered)
        self.assertIn("1. CASEY EXAMPLE", filtered)
        self.assertIn("operator · Administrator", filtered)
        self.assertNotIn("ALEX EXAMPLE", filtered)
        for html in (overview, filtered):
            self.assertIn("Data used<strong>11.00 GB</strong>", html)
