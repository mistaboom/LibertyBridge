"""Direct HTTPS CAPPORT requests against a temporary database and synthetic peers."""

import importlib.util
import os
import sqlite3
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from libertybridge import captive, grants, portal_peers, state, web

HOST = "10.1.0.2"
CLIENT = ("10.1.0.8", 39001)
MAC = "00:aa:00:00:00:08"
OTHER = "00:aa:00:00:00:09"
URL = f"https://{HOST}/"
PATH = "/captive-portal/api"


class CapportTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=work, LB_CREW_HOST=HOST))
        self.enterContext(patch.object(captive, "RETRY_SECONDS", 0))
        # Instantiate the real HTTPS application without changing the recovery
        # listener or its trusted-host middleware in other test cases.
        spec = importlib.util.spec_from_file_location("libertybridge.crew_test", web.__file__)
        crew = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(crew)
        self.peer = CLIENT

        async def listener(scope, receive, send):
            if scope["type"] == "http":
                scope["client"] = self.peer
            await crew.app(scope, receive, send)

        self.client = self.enterContext(TestClient(listener, base_url=URL, follow_redirects=False))
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','10.1.0.0/24','Test LAN')")
            db.execute(
                """UPDATE traffic_state SET mode='quota',requested='quota',
                          capture=?,controller=?""",
                (int(time.time()),) * 2,
            )

    def configure(self, mode="on"):
        with state.database(write=True) as db:
            db.execute("UPDATE portal_settings SET mode=?", (mode,))
            portal_peers.record(db, {CLIENT: (7, MAC), ("10.1.0.9", 39001): (7, OTHER)})

    def check(self, status=200, *, blocked=True, **kwargs):
        response = self.client.get(PATH, **kwargs)
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertNotIn("set-cookie", response.headers)
        if status == 200:
            self.assertEqual(response.headers["content-type"], "application/captive+json")
            self.assertEqual(response.json(), {"captive": blocked, "user-portal-url": URL})
        else:
            self.assertEqual(response.content, b"")

    def test_default_off_then_all_devices_and_direct_listener_only(self):
        self.check(404)
        self.configure()
        self.check(
            params={"mac": OTHER, "url": "https://other.example/"}, headers={"X-Device-MAC": OTHER}
        )
        self.peer = ("10.1.0.9", 39001)
        self.check()
        self.peer = ("127.0.0.1", 39001)
        self.check(404)
        self.peer = CLIENT
        for headers in (
            {"Host": "other.example"},
            {"X-Forwarded-For": "10.1.0.9"},
            [("Host", HOST), ("Host", HOST)],
        ):
            self.check(404, headers=headers)
        self.assertEqual(self.client.get("http://" + HOST + PATH).status_code, 404)
        self.assertEqual(self.client.post(PATH).status_code, 405)
        with TestClient(web.app, base_url="http://localhost") as client:
            response = client.get(PATH)
            self.assertEqual(response.status_code, 404)
            self.assertNotIn("set-cookie", response.headers)
        with state.database() as db:
            self.assertFalse(db.execute("SELECT 1 FROM sessions").fetchone())
            self.assertEqual(db.execute("SELECT count(*) FROM portal_peers").fetchone()[0], 2)

    def test_new_single_tag_private_network_can_discover_the_portal(self):
        self.configure()
        self.peer = ("192.168.72.11", 40567)
        with state.database(write=True) as db:
            portal_peers.record(db, {self.peer: (4094, MAC)})
        self.check()

    def test_missing_stale_or_conflicting_evidence_makes_no_claim(self):
        self.configure()
        self.peer = (CLIENT[0], CLIENT[1] + 1)
        self.check(503)
        self.peer = CLIENT
        with state.database(write=True) as db:
            db.execute("UPDATE portal_peers SET seen=0")
        self.check(503)
        self.configure()
        with state.database(write=True) as db:
            portal_peers.record(db, {})  # Observer omits ambiguous endpoints.
        self.check(503)
        self.configure()
        with patch.object(portal_peers, "lookup", side_effect=sqlite3.OperationalError):
            self.check(503)
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET controller=0")
        self.check(503)
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET requested='monitor'")
        self.check(404)

    def test_first_request_can_wait_for_a_fresh_meter_flush(self):
        self.configure()
        with state.database(write=True) as db:
            portal_peers.record(db, {})
        probe = captive._probe

        def after_read(*args):
            result = probe(*args)
            if result is None:
                self.configure()
            return result

        with patch.object(captive, "_probe", side_effect=after_read) as reads:
            self.check()
            self.assertEqual(reads.call_count, 2)

    def test_only_matching_current_grant_or_bypass_reports_open(self):
        self.configure()
        self.check()
        with state.database(write=True) as db:
            now = state.now()
            db.execute(
                "INSERT INTO people(id,full_name,name_key) VALUES(1,'Test Crew','test crew')"
            )
            db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,
                          status,approved_at,quota_mode,custom_bytes)
                          VALUES(1,1,1,'crew','Test Crew','test crew',?,'active',?,'custom',300)""",
                (now, now),
            )
            db.execute("INSERT INTO acceptance VALUES(1,1,?,'typed','Test Crew',NULL)", (now,))
            db.executemany(
                """INSERT INTO devices(id,account,browser_key,name,last_login)
                              VALUES(?,1,?,'Phone',?)""",
                [(1, "first", now), (2, "second", now)],
            )
            db.executemany(
                "INSERT INTO traffic_links VALUES(?,?,?,?)",
                [(1, 7, MAC, CLIENT[0]), (2, 7, OTHER, "10.1.0.9")],
            )
        with patch.object(grants, "eligible_links", wraps=grants.eligible_links) as query:
            self.check(blocked=False)
            self.assertEqual(query.call_count, 1)
            self.assertEqual(query.call_args.args[-1], (7, MAC, CLIENT[0]))
        with state.database(write=True) as db:
            portal_peers.record(db, {CLIENT: (8, MAC)})
        self.check()
        self.configure()
        with state.database(write=True) as db:
            db.execute("UPDATE devices SET paused=1 WHERE id=1")
        self.check()
        with state.database(write=True) as db:
            db.execute("UPDATE devices SET paused=0")
            db.execute("INSERT INTO usage VALUES(1,2,?,50,250)", (state.now(),))
        self.check()
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(2,'infrastructure',?,'Test server')", (MAC,))
        self.check(blocked=False)

    def test_meter_limits_records_and_removes_old_endpoints(self):
        self.configure()
        with state.database(write=True) as db:
            count = portal_peers.MAX_PEERS + 1
            portal_peers.record(db, {(CLIENT[0], n): (0, MAC) for n in range(1, count + 1)})
            self.assertEqual(
                db.execute("SELECT count(*) FROM portal_peers").fetchone()[0], count - 1
            )
            self.assertIsNone(portal_peers.lookup(db, (CLIENT[0], 1)))
            self.assertEqual(portal_peers.lookup(db, (CLIENT[0], count)), (0, MAC, CLIENT[0]))
        self.configure("off")
        with state.database() as db:
            self.assertFalse(db.execute("SELECT 1 FROM portal_peers").fetchone())


class WorkerImports(unittest.TestCase):
    def test_portal_peer_cache_needs_no_web_packages(self):
        subprocess.run(
            [sys.executable, "-B", "-E", "-S", "-c", "from libertybridge import portal_peers"],
            cwd=Path(__file__).resolve().parents[1],
            check=True,
        )
