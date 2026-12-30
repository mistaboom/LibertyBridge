"""Exercise policy editing and matching with synthetic domains, offline."""

import json
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from test_portal import PortalCase

from libertybridge import (
    catalog,
    catalog_build,
    cli,
    policies,
    policy_data,
    policy_domains,
    policy_events,
    policy_feeds,
    policy_index,
    state,
)
from libertybridge.identity import Problem
from libertybridge.observe import Observer

PATH = "/admin/alerts"
SAVED = PATH + "?saved=1"
MANUAL = dict(action="save", name="Research", rule="all", manual="example.org", enabled="yes")
URL = "https://lists.example.org/one.txt"


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.feed("sw_a", ["one.org", "two.org", "three.org"])
        self.feed("hz_a", ["two.org", "three.org", "four.org"])
        self.form = MANUAL | dict(known_sw_a="yes", known_hz_a="yes", manual="three.org\nfive.org")

    def feed(self, key, names):
        data = b"".join(sorted(policy_domains._digest(name.encode()) for name in names))
        policy_feeds.publish(
            catalog_build.LIVE.get(key, key), data, self.directory, datetime.now(UTC)
        )

    def test_preview_matches_live_rule_and_domain_tester(self):
        for rule, count in (("any", 5), ("all", 1), ("minimum", 2)):
            config = policies.validate(dict(self.form, rule=rule, minimum="2"))
            coverage = policy_index.Rule(config, self.directory).coverage()
            self.assertEqual((coverage["any"], coverage["all"], coverage["count"]), (5, 1, count))
            index = policy_index.Index([config], self.directory)
            found = 0
            for domain in ("one.org", "two.org", "three.org", "four.org", "five.org", "notone.org"):
                host = "cdn." + domain
                (result,) = policy_index.test([config], host, self.directory)
                category, name = index.match(host.encode())
                self.assertEqual(result["matched"], bool(name))
                if name:
                    found += 1
                    self.assertEqual(name, domain)
                    self.assertEqual(policy_events.matches(category)[0]["lists"], result["lists"])
            self.assertEqual(found, count)
            self.assertEqual(index.match(b"three.org.attacker.com"), ("unknown", ""))

    def test_missing_sources_never_lower_the_required_vote(self):
        config = policies.validate(dict(MANUAL, urls=URL))
        self.assertIsNone(policy_index.Rule(config, self.directory).coverage()["count"])
        self.assertEqual(
            policy_index.Index([config], self.directory).match(b"example.org"), ("unknown", "")
        )
        self.feed(URL, ["example.org"])
        policy_feeds.mark_failed(URL, self.directory, datetime.now(UTC))
        coverage = policy_index.Rule(config, self.directory).coverage()
        self.assertTrue(coverage["sources"][0]["failed"])
        self.assertEqual(coverage["count"], 1)
        category, _ = policy_index.Index([config], self.directory).match(b"example.org")
        self.assertEqual(len(json.loads(category)[0]["lists"]), 2)

    def test_exceptions_disabled_and_overlaps(self):
        config = policies.validate(dict(self.form, exceptions="THREE.org.\nthree.org"))
        self.assertEqual(policy_index.Rule(config, self.directory).coverage()["count"], 0)
        disabled = dict(config, enabled=False, exceptions="", name="Hidden")
        other = policies.validate(dict(MANUAL, name="Other", manual="three.org"))
        items = [config, disabled, other, dict(other, name="Fourth")]
        result = policy_index.test(items, "www.three.org", self.directory)
        self.assertTrue(result[0]["excluded"])
        self.assertFalse(result[1]["enabled"])
        index = policy_index.Index(items, self.directory)
        snapshot, site = index.match(b"cdn.three.org.")
        self.assertEqual([m["name"] for m in json.loads(snapshot)], ["Other", "Fourth"])
        self.assertEqual(site, "three.org")
        observer = Observer.__new__(Observer)
        observer._policy_match = index.match
        observer.events = {}
        download = observer.download(b"cdn.three.org", "tls")
        self.assertEqual(observer.delivery("device", download, download.advance(65000)), "unknown")
        self.assertFalse(observer.events)
        self.assertEqual(observer.delivery("device", download, download.advance(536)), "policy")
        self.assertEqual(observer.events, {("device", snapshot, "tls", site): 65536})

    def test_only_exact_pairs_may_use_a_legacy_catalog(self):
        with TemporaryDirectory() as folder:
            item = policies.validate(dict(self.form, manual=""))
            coverage = policy_index.Rule(item, Path(folder)).coverage()
            self.assertEqual(coverage["count"], policy_data.COUNTS["adult"])
            self.assertIsNone(coverage["any"])
            data, _ = catalog_build._pack(({b"example.org"}, set()))
            with patch.object(
                catalog, "read", return_value=(dict(source="online", counts={"adult": 1}), data)
            ):
                index = policy_index.Index([item], Path(folder))
                self.assertEqual(index.match(b"cdn.example.org")[1], "example.org")
                self.assertIsNone(
                    policy_index.Rule(dict(item, rule="any"), Path(folder)).coverage()["count"]
                )
                self.assertEqual(
                    policy_index.Rule(
                        dict(item, exceptions="example.org"), Path(folder)
                    ).coverage()["count"],
                    0,
                )

    def test_validation_rejects_duplicate_sources_and_ineligible_domains(self):
        invalid = [
            dict(rule="minimum", minimum="2"),
            dict(rule="typo"),
            dict(name=" "),
            dict(known_hz_a="yes", urls=catalog_build.LIVE["hz_a"]),
            dict(urls=URL + "\n" + URL),
            dict(manual=""),
            dict(exceptions="co.uk"),
            dict(manual="cdn.example.com"),
            dict(manual="*.example.org"),
            dict(manual="192.0.2.1"),
            dict(manual="youtube.com"),
        ]
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(Problem):
                policies.validate(MANUAL | change)


class EditorTests(PortalCase):
    def items(self):
        with state.database() as db:
            return policies.read(db)

    def test_stale_delete_cannot_adopt_the_new_policy_revision(self):
        adult, _ = self.items()
        key = dict(id=adult["id"], revision=adult["revision"])
        self.post(self.admin, PATH, SAVED, **dict(MANUAL, **key))
        retry = self.post(self.admin, PATH, 409, **key, action="delete", confirm="yes").text
        self.assertIn("Reload policies before deleting", retry)
        self.assertEqual(retry.count('data-saved="Policy deleted"'), 1)
        self.assertEqual(len(self.items()), 2)

    def test_defaults_upgrade_edit_remove_and_snapshot(self):
        with state.database(write=True) as db:
            db.execute("DROP TABLE alert_policies")
            db.execute("PRAGMA user_version=18")
            db.execute("UPDATE terms SET body='Custom agreement'")
        state.init()
        adult, gambling = self.items()
        self.assertEqual([p["name"] for p in self.items()], ["Adult", "Gambling"])
        self.assertTrue(all(p["enabled"] and p["rule"] == "all" for p in self.items()))
        edit = dict(MANUAL, id=adult["id"], revision=adult["revision"], enabled="")
        self.post(self.admin, PATH, SAVED, **edit)
        self.post(self.admin, PATH, 409, **edit)
        remove = dict(id=gambling["id"], revision=gambling["revision"], action="delete")
        self.post(self.admin, PATH, 400, **remove)
        self.post(self.admin, PATH, SAVED, **remove, confirm="yes")
        state.init()
        (remaining,) = self.items()
        self.assertFalse(remaining["enabled"])
        self.assertEqual(remaining["name"], "Research")
        with closing(sqlite3.connect(cli.backup())) as copy:
            copy.row_factory = sqlite3.Row
            self.assertEqual(policies.read(copy), self.items())
            self.assertEqual(
                copy.execute("SELECT body FROM terms").fetchone()[0], "Custom agreement"
            )

    def test_editor_permissions_previews_and_retries(self):
        self.join(self.member)
        self.post(self.member, PATH, 403, **MANUAL)
        self.post(self.admin, PATH, 403, csrf="invalid", **MANUAL)
        self.assertIn('aria-label="Add policy"', self.get(self.admin, PATH).text)
        result = self.post(self.admin, PATH, 200, **dict(MANUAL, action="fetch")).text
        self.assertIn("1 domain with this rule", result)
        self.assertEqual(len(self.items()), 2)
        invalid = self.post(self.admin, PATH, 400, **dict(MANUAL, rule="minimum", minimum="2"))
        self.assertIn('id="policy-error"', invalid.text)
        self.assertIn(">example.org</textarea>", invalid.text)
        self.post(self.admin, PATH, SAVED, **MANUAL)
        self.post(self.admin, PATH, 400, **dict(MANUAL, name="RESEARCH"))
        result = self.post(self.admin, PATH, 200, action="test", domain="cdn.example.org")
        self.assertIn("1 of 1 list matched", result.text)
        self.assertFalse(self.row("SELECT 1 FROM policy_events"))

        # A policy change affects future connections, never the labels an
        # administrator is already reviewing in the shared inbox.
        item = self.items()[-1]
        live = policy_index.Index([item])
        category, site = live.match(b"cdn.example.org")
        with state.database(write=True) as db:
            db.execute("INSERT INTO policy VALUES(1,'network','192.0.2.0/24','Lab')")
            event = ((0, "00:00:5e:00:53:ab", "192.0.2.2"), category, "tls", site, 65536)
            self.assertEqual(
                policy_events.record(db, state.config(db), [event], {}, policy_match=live.match), 1
            )
        edit = dict(
            MANUAL, id=item["id"], revision=item["revision"], name="New topic", manual="example.net"
        )
        self.post(self.admin, PATH, SAVED, **edit)
        live.refresh(self.items())
        self.assertEqual(live.match(b"example.org"), ("unknown", ""))
        self.assertEqual(json.loads(live.match(b"example.net")[0])[0]["name"], "New topic")
        self.post(
            self.admin, PATH, SAVED, id=item["id"], revision="2", action="delete", confirm="yes"
        )
        live.refresh(self.items())
        self.assertEqual(live.match(b"example.net"), ("unknown", ""))
        self.assertIn("Research", self.get(self.admin, "/admin/inbox").text)
        self.assertIn("Research", self.get(self.admin, PATH + "?history=1").text)

    def test_custom_sources_use_isolated_queue_without_leaking_test_domains(self):
        with (
            TemporaryDirectory() as work,
            patch.object(policy_feeds, "REQUEST", Path(work) / "feeds.json"),
        ):
            form = dict(
                MANUAL, urls=URL, manual="extra.org", exceptions="exception.org", rule="any"
            )
            resp = self.admin.post(
                PATH,
                headers={"X-Policy-Preview": "1"},
                data=dict(form, action="preview", csrf=self.session(self.admin)["csrf"]),
            )
            self.assertIn("1 domain with this rule", resp.text)
            self.assertFalse(policy_feeds.REQUEST.exists())
            self.post(self.admin, PATH, 200, **dict(form, action="fetch"))
            self.assertEqual(json.loads(policy_feeds.REQUEST.read_bytes())["preview"], [URL])
            self.post(self.admin, PATH, SAVED, **form)
            self.post(self.admin, PATH, 200, action="test", domain="test.org")
            self.assertEqual(
                json.loads(policy_feeds.REQUEST.read_bytes()),
                dict(saved=[URL], preview=[], expires=0),
            )
            self.assertFalse(self.row("SELECT 1 FROM audit WHERE event LIKE '%https%'"))
