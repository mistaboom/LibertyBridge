"""Reusable portal directory validation and form round trips."""

import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import state
from libertybridge.ipconfig import IPConfig
from libertybridge.site import edit_services, load_services

SAMPLE_SERVICES = json.dumps(
    [
        {"title": "Media", "url": "https://media.example.test/", "icon": "play"},
        {"title": "Library", "url": "https://library.example.test/", "icon": "info"},
    ]
)


def modify(items, operation, index=0, **fields):
    form = {"operation": operation, **fields}
    if operation != "add":
        form["index"] = str(index)
        for key in ("title", "url", "icon"):
            form[f"previous_{key}"] = items[index][key]
    return load_services(edit_services(items, form))


class SiteInstallationTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=work))

    def test_fresh_site_has_no_links_or_pending_network_change(self):
        state.init()
        with state.database() as db:
            cfg = state.config(db)
            self.assertEqual(cfg["vessel"], "Cutter Harbor Star")
            self.assertEqual(cfg["terms"]["vessel"], cfg["vessel"])
            self.assertEqual(cfg["services"], [])
            self.assertIsNone(cfg["ipconfig"])
            self.assertIsNone(db.execute("SELECT 1 FROM policy").fetchone())

    def test_pre_directory_upgrade_does_not_inject_links(self):
        with state.database(write=True) as db:
            db.executescript((state.HERE / "schema.sql").read_text())
            db.execute("INSERT INTO settings(id,vessel,plan) VALUES(1,'Test Cutter','{}')")
            db.execute("INSERT INTO terms VALUES(1,'Test Cutter','Custom terms',?)", (state.now(),))
            db.execute("PRAGMA user_version=1")
        state.init()
        with state.database() as db:
            cfg = state.config(db)
            self.assertEqual(cfg["vessel"], "Test Cutter")
            self.assertEqual(cfg["terms"]["body"], "Custom terms")
            self.assertEqual(cfg["services"], [])
            self.assertIsNone(cfg["ipconfig"])

    def test_upgrade_and_restart_preserve_configuration_and_signed_records(self):
        state.init()
        draft = IPConfig(mode="static", address="192.0.2.8", prefix=24, dns1="192.0.2.53")
        with state.database(write=True) as db:
            db.execute(
                "UPDATE settings SET vessel='Test Cutter', services=?, ipconfig=?, plan=?",
                (SAMPLE_SERVICES, draft.to_json(), json.dumps({"users": 80})),
            )
            db.execute("UPDATE terms SET vessel='Test Cutter', body='Custom terms'")
            db.execute(
                """INSERT INTO accounts(
                       id,patrol,username,name_key,full_name,first_name,last_name,status,created
                   ) VALUES(1,1,'casey','casey test','Casey Test','Casey','Test','active',?)""",
                (state.now(),),
            )
            db.execute(
                "INSERT INTO acceptance VALUES(1,1,?,'typed','Casey Test',?)",
                (state.now(), b"synthetic document"),
            )
            before = db.execute("SELECT * FROM acceptance").fetchall()
            db.execute("PRAGMA user_version=10")
        state.init()
        state.init()
        with state.database() as db:
            cfg = state.config(db)
            self.assertEqual(cfg["vessel"], "Test Cutter")
            self.assertEqual(cfg["terms"]["body"], "Custom terms")
            self.assertEqual(cfg["terms"]["version"], 1)
            self.assertEqual(cfg["services"], load_services(SAMPLE_SERVICES))
            self.assertEqual(cfg["ipconfig"], draft)
            self.assertEqual(cfg["plan"].users, 80)
            self.assertEqual(db.execute("SELECT * FROM acceptance").fetchall(), before)


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.items = load_services(SAMPLE_SERVICES)

    def test_paths_and_display_hosts_round_trip(self):
        items = modify(
            [],
            "add",
            title="  Ship  files ",
            icon="info",
            url="https://FILES.Example.test:8443/reports/a%20b?year=2026#latest",
        )
        self.assertEqual(items[0]["title"], "Ship files")
        self.assertEqual(items[0]["domain"], "files.example.test:8443")
        self.assertEqual(
            items[0]["url"], "https://files.example.test:8443/reports/a%20b?year=2026#latest"
        )
        edited = modify(items, "edit", title="Calendar", url="https://[fd00::2]:443")
        self.assertEqual(edited[0]["url"], "https://[fd00::2]/")
        self.assertEqual(edited[0]["domain"], "[fd00::2]")
        self.assertEqual(edited[0]["icon"], "link")
        self.assertEqual(items[0]["icon"], "info")

    def test_admin_can_reorder_and_empty_the_directory(self):
        moved = modify(self.items, "down")
        self.assertEqual(moved, self.items[::-1])
        self.assertEqual(modify(moved, "up", 1), self.items)
        self.assertEqual(modify(modify(moved, "remove"), "remove"), [])
        for action, index in [("up", 0), ("down", 1), ("unsupported", 0)]:
            with self.assertRaises(ValueError):
                modify(self.items, action, index)

    def test_stale_form_does_not_target_a_different_link(self):
        old = {f"previous_{key}": self.items[0][key] for key in ("title", "url", "icon")}
        with self.assertRaises(ValueError):
            edit_services(self.items[::-1], dict(index="0", operation="remove", **old))
        with self.assertRaises(ValueError):
            edit_services(self.items, dict(index="-1", operation="remove", **old))

    def test_rejects_duplicate_urls_and_invalid_labels(self):
        with self.assertRaises(ValueError):
            modify(
                self.items, "add", title="Duplicate", url=self.items[0]["url"].upper().rstrip("/")
            )
        for attrs in ({"title": " "}, {"title": "a" * 61}, {"icon": "unknown"}):
            with self.assertRaises(ValueError):
                modify([], "add", url="https://files.test/", **({"title": "Files"} | attrs))

    def test_insecure_transport_needs_explicit_approval(self):
        for url in ("http://media.local:8096/", "http://172.20.1.2/", "http://[fd00::2]/"):
            with self.assertRaises(ValueError):
                modify([], "add", title="Media", url=url)
            saved = modify([], "add", title="Media", url=url, allow_http="yes")
            self.assertEqual(saved[0]["url"], url)

    def test_rejects_ambiguous_destinations(self):
        for url in (
            "javascript:alert(1)",
            "//portal.test",
            "https:///empty",
            "https://a\tb.test",
            "https://portal.test:65536",
            "https://portal.test:0",
            "https://name@portal.test/",
            "https://user:password@host.test",
            "https://portal.test\\@outside.test/",
            "https://portal%2etest",
            "https://127.1",
            "https://0x7f000001",
            "https://[::1]",
            "https://[fd00::2]garbage",
            "https://[::ffff:127.0.0.1]",
            "https://localhost",
            "http://203.0.113.8/",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                modify([], "add", title="Reports", url=url, allow_http="yes")

    def test_domain_cannot_be_overridden_by_a_label(self):
        raw = json.dumps([{"title": "Ship library", "url": "https://ship.test", "domain": "other"}])
        self.assertEqual(load_services(raw)[0]["domain"], "ship.test")


class ServiceTemplateTests(unittest.TestCase):
    def test_directory_and_editor_escape_input(self):
        from jinja2 import Environment, FileSystemLoader, StrictUndefined

        path = Path(__file__).resolve().parents[1] / "libertybridge" / "templates"
        env = Environment(loader=FileSystemLoader(path), autoescape=True, undefined=StrictUndefined)
        services = modify([], "add", title="<b>Library</b>", url="https://ship.test/books?a=1&b=2")
        cfg = {"vessel": "Ship & Crew", "services": services}
        cards = env.get_template("services.html")
        self.assertEqual(cards.render(cfg={"services": []}).strip(), "")
        html = cards.render(cfg=cfg)
        self.assertIn("&lt;b&gt;Library&lt;/b&gt;", html)
        self.assertIn('href="https://ship.test/books?a=1&amp;b=2"', html)
        page = env.get_template("site.html")
        context = dict(
            cfg=cfg,
            terms={"version": 2},
            action=lambda name: name,
            heading="Vessel & services",
            saved=False,
        )
        editor = page.render(context)
        self.assertEqual(editor.count("<h1>Vessel &amp; services</h1>"), 1)
        self.assertIn('aria-label="Add service"', editor)
        self.assertIn("Ship &amp; Crew", editor)
        self.assertIn('name="index" value="0"', editor)
        self.assertIn('name="previous_title" value="&lt;b&gt;Library&lt;/b&gt;"', editor)
        self.assertNotIn('value="down"', editor)
        self.assertNotIn('value="up"', editor)
        cfg["services"] = load_services(SAMPLE_SERVICES)
        editor = page.render(context)
        self.assertEqual(editor.count('value="down"'), 1)
        self.assertEqual(editor.count('value="up"'), 1)
