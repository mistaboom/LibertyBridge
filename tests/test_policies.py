"""Exercise policy editing and matching with synthetic domains, offline."""

import json
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from isolated_state import writable_database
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
FIRST = "https://lists.example.org/first.txt"
SECOND = "https://lists.example.org/second.txt"
STARTERS = [
    ("Adult", True, 64),
    ("Gambling", True, 64),
    ("Piracy", True, 256),
    ("VPN / Proxy", False, 256),
]


def starter_settings(items):
    return [(p["name"], p["enabled"], p["threshold_kib"]) for p in items]


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.feed(FIRST, ["one.org", "two.org", "three.org"])
        self.feed(SECOND, ["two.org", "three.org", "four.org"])
        self.form = MANUAL | dict(urls=FIRST + "\n" + SECOND, manual="three.org\nfive.org")

    def feed(self, url, names):
        data = b"".join(sorted(policy_domains._digest(name.encode()) for name in names))
        policy_feeds.publish(url, data, self.directory, datetime.now(UTC))

    def test_starter_feeds_only_alert_for_enabled_policies(self):
        items = policies.read(writable_database(self))
        self.assertEqual(starter_settings(items), STARTERS)
        piracy, vpn = items[2:]
        (source,) = piracy["urls"].splitlines()
        first, second = vpn["urls"].splitlines()
        self.feed(policy_feeds.validate_url(source), ["movies.test", "qbittorrent.org"])
        self.feed(policy_feeds.validate_url(first), ["proxy.test", "single.test"])
        self.feed(policy_feeds.validate_url(second), ["proxy.test"])
        index = policy_index.Index(items, self.directory)
        snapshot, site = index.match(b"cdn.movies.test")
        self.assertEqual(site, "movies.test")
        (match,) = policy_events.matches(snapshot)
        self.assertEqual((match["name"], match["threshold_kib"]), ("Piracy", 256))
        self.assertEqual(index.match(b"www.qbittorrent.org"), ("unknown", ""))
        self.assertEqual(index.match(b"proxy.test"), ("unknown", ""))
        (preview,) = policy_index.test([vpn], "proxy.test", self.directory)
        self.assertTrue(preview["matched"])
        self.assertFalse(preview["enabled"])
        vpn["enabled"] = True
        piracy["exceptions"] = ""
        index.refresh(items)
        self.assertEqual(index.match(b"www.qbittorrent.org")[1], "qbittorrent.org")
        self.assertEqual(index.match(b"single.test"), ("unknown", ""))
        (match,) = policy_events.matches(index.match(b"proxy.test")[0])
        self.assertEqual((match["name"], match["threshold_kib"]), ("VPN / Proxy", 256))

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
            pair = policies._selected_urls(["sw_a", "hz_a"])
            item = policies.validate(dict(self.form, manual="", urls=pair))
            # The packaged snapshot used a different second list. Never give it
            # a vote on behalf of an unrequested source.
            self.assertIsNone(policy_index.Rule(item, Path(folder)).coverage()["count"])
            bundled = dict(item, urls=policies._selected_urls(["sw_a", "bl_a"]))
            coverage = policy_index.Rule(bundled, Path(folder)).coverage()
            self.assertEqual(coverage["count"], policy_data.COUNTS["adult"])
            self.assertIsNone(coverage["any"])
            replaced = dict(item, urls=pair.splitlines()[0] + "\n" + URL)
            self.assertIsNone(policy_index.Rule(replaced, Path(folder)).coverage()["count"])
            reversed_pair = dict(item, urls="\n".join(reversed(pair.splitlines())))
            data, _ = catalog_build._pack(({b"example.org"}, set()))
            with patch.object(
                catalog, "read", return_value=(dict(source="online", counts={"adult": 1}), data)
            ):
                self.assertIsNone(policy_index.Rule(replaced, Path(folder)).coverage()["count"])
                self.assertEqual(
                    policy_index.Rule(reversed_pair, Path(folder)).coverage()["count"], 1
                )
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
            dict(known_hz_a="yes", urls=URL),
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

    def test_upgrade_extends_original_starters_once_and_preserves_agreements(self):
        self.join(self.member)
        signed = self.row("SELECT * FROM acceptance")
        terms = self.row("SELECT * FROM terms ORDER BY version DESC LIMIT 1")
        original = self.items()[:2]
        with state.database(write=True) as db:
            db.execute("DELETE FROM alert_policies WHERE id>2")
            db.execute("PRAGMA user_version=22")
        state.init()
        upgraded = self.items()
        self.assertEqual(upgraded[:2], original)
        self.assertEqual(starter_settings(upgraded), STARTERS)
        self.assertEqual(self.row("SELECT * FROM acceptance"), signed)
        self.assertEqual(self.row("SELECT * FROM terms ORDER BY version DESC LIMIT 1"), terms)
        for item in upgraded[2:]:
            self.post(
                self.admin,
                PATH,
                SAVED,
                action="delete",
                confirm="yes",
                id=item["id"],
                revision=item["revision"],
            )
        state.init()
        self.assertEqual(self.items(), original)

    def test_upgrade_leaves_customized_and_empty_policy_sets_alone(self):
        adult, gambling = self.items()[:2]
        custom = policies.validate(dict(MANUAL, name="Piracy", enabled=""))
        for rows in (
            [],
            [adult],
            [adult, dict(gambling, threshold_kib=96)],
            [dict(adult, enabled=False), gambling],
            [adult, gambling, custom],
        ):
            with self.subTest(rows=rows):
                with state.database(write=True) as db:
                    db.execute("DELETE FROM alert_policies")
                    for item in rows:
                        policies._store(db, dict(item, id=""))
                    db.execute("PRAGMA user_version=22")
                before = self.items()
                state.init()
                self.assertEqual(self.items(), before)

    def test_upgrade_recognizes_original_checkbox_defaults(self):
        with state.database(write=True) as db:
            db.execute("DELETE FROM alert_policies")
            for name, suffix in (("Adult", "a"), ("Gambling", "g")):
                legacy = dict(
                    name=name,
                    known=["sw_" + suffix, "hz_" + suffix],
                    enabled=True,
                    rule="all",
                    minimum=2,
                    manual="",
                    exceptions="",
                    urls="",
                )
                db.execute("INSERT INTO alert_policies(settings) VALUES(?)", (json.dumps(legacy),))
            db.execute("PRAGMA user_version=19")
        state.init()
        self.assertEqual(starter_settings(self.items()), STARTERS)

    def test_upgrade_moves_only_selected_lists_and_preserves_customizations(self):
        selected = ["hz_g", "sw_a"]
        legacy = dict(
            name="Custom",
            known=selected,
            enabled=False,
            rule="minimum",
            minimum=3,
            manual="example.org",
            exceptions="example.net",
            urls=URL,
        )
        with state.database(write=True) as db:
            db.execute("DELETE FROM alert_policies")
            db.execute(
                "INSERT INTO alert_policies(id,revision,settings) VALUES(17,6,?)",
                (json.dumps(legacy),),
            )
            db.execute("PRAGMA user_version=19")
        state.init()
        (item,) = self.items()
        self.assertEqual((item["id"], item["revision"], item["threshold_kib"]), ("17", "7", 64))
        self.assertNotIn("known", item)
        self.assertEqual(
            item["urls"].splitlines(),
            [catalog_build.defaults()["sources"][key]["url"] for key in selected] + [URL],
        )
        for key in ("name", "enabled", "rule", "minimum", "manual", "exceptions"):
            self.assertEqual(item[key], legacy[key])
        self.post(self.admin, PATH, 409, **dict(MANUAL, id="17", revision="6"))
        state.init()
        self.assertEqual(self.items(), [item])
        self.post(self.admin, PATH, SAVED, id="17", revision="7", action="delete", confirm="yes")
        state.init()
        self.assertEqual(self.items(), [])

    def test_url_editor_and_download_threshold_round_trip(self):
        original = self.items()
        page = self.get(self.admin, PATH).text
        self.assertNotIn("How alerts work", page)
        self.assertNotIn("Policy catalog", page)
        self.assertNotIn('name="known_', page)
        for policy in original:
            self.assertIn(">" + policy["urls"] + "</textarea>", page)
        self.assertEqual(page.count('name="threshold_kib"'), len(original) + 1)
        self.assertIn("64 KiB", page)
        for raw in ("", "0", "-5", "3.5", "1e2", "1048577", "7" * 1000):
            with self.subTest(raw=raw[:10]):
                result = self.post(self.admin, PATH, 400, **dict(MANUAL, threshold_kib=raw))
                self.assertIn("whole download threshold", result.text)
                self.assertIn(">example.org</textarea>", result.text)
        self.assertEqual(self.items(), original)
        for raw in ("1", "1048576"):
            self.assertEqual(
                policies.validate(dict(MANUAL, threshold_kib=raw))["threshold_kib"], int(raw)
            )
        self.post(self.admin, PATH, SAVED, **dict(MANUAL, threshold_kib="96"))
        item = self.items()[-1]
        self.assertEqual(item["threshold_kib"], 96)
        self.assertIn('value="96"', self.get(self.admin, PATH).text)
        state.init()
        self.assertEqual(self.items()[-1], item)

    def test_warning_is_only_for_enabled_lists_needing_attention(self):
        now = datetime.now(UTC)
        old = (now - timedelta(days=9)).isoformat()
        fresh = now.isoformat()

        def check(updated, failed=False, *, enabled=True, monitoring=True):
            sources = [
                dict(updated=updated, failed=failed),
                dict(updated=None, failed=False, manual=True),
            ]
            item = dict(enabled=enabled, urls=URL, coverage=dict(sources=sources))
            return policy_feeds.list_health([item], monitoring=monitoring, now=now)

        self.assertFalse(check(fresh)["issue"])
        self.assertFalse(check(old, True, enabled=False)["issue"])
        self.assertFalse(check(old, True, monitoring=False)["issue"])
        self.assertEqual(check(old), dict(issue=True, failed=False, last_success=old))
        self.assertEqual(check(None, True), dict(issue=True, failed=True, last_success=None))
        self.assertEqual(check(fresh, True), dict(issue=True, failed=True, last_success=fresh))
        with patch.object(policy_feeds, "list_health", return_value=check(old)):
            page = self.get(self.admin, PATH).text
            self.assertLess(page.index("Policy list update overdue"), page.index("data-table"))
            self.assertIn(old, page)
        with patch.object(policy_feeds, "list_health", return_value=check(None, True)):
            self.assertIn("Policy list update failed", self.get(self.admin, PATH).text)
        self.assertNotIn("Policy list update", self.get(self.admin, PATH).text)

    def test_first_refresh_has_a_grace_period_and_ignores_manual_domains(self):
        with (
            TemporaryDirectory() as work,
            patch.object(policy_feeds, "REQUEST", Path(work) / "feeds.json"),
        ):
            item = policies.validate(dict(MANUAL, urls=URL))
            item["coverage"] = policy_index.Rule(item, Path(work)).coverage()
            policy_feeds.request([URL])
            now = datetime.now(UTC)
            self.assertFalse(policy_feeds.list_health([item], monitoring=True, now=now)["issue"])
            later = now + timedelta(hours=26)
            self.assertTrue(policy_feeds.list_health([item], monitoring=True, now=later)["issue"])
            manual = policies.validate(MANUAL)
            manual["coverage"] = policy_index.Rule(manual, Path(work)).coverage()
            self.assertFalse(
                policy_feeds.list_health([manual], monitoring=True, now=later)["issue"]
            )

    def test_removing_a_previously_checked_url_updates_worker_requests(self):
        with (
            TemporaryDirectory() as work,
            patch.object(policy_feeds, "REQUEST", Path(work) / "feeds.json"),
        ):
            adult, *others = self.items()
            original = adult["urls"].splitlines()
            edit = dict(
                MANUAL, id=adult["id"], revision=adult["revision"], urls=original[1], manual=""
            )
            self.post(self.admin, PATH, SAVED, **edit)
            queue = json.loads(policy_feeds.REQUEST.read_bytes())
            self.assertEqual(queue["saved"], sorted([original[1], *policies.list_urls(others)]))
            self.assertEqual(self.items()[0]["urls"], original[1])
            self.assertNotIn(original[0], self.get(self.admin, PATH).text)

    def test_stale_delete_cannot_adopt_the_new_policy_revision(self):
        adult = self.items()[0]
        key = dict(id=adult["id"], revision=adult["revision"])
        self.post(self.admin, PATH, SAVED, **dict(MANUAL, **key))
        edited = self.items()
        retry = self.post(self.admin, PATH, 409, **key, action="delete", confirm="yes").text
        self.assertIn("Reload policies before deleting", retry)
        self.assertEqual(retry.count('data-saved="Policy deleted"'), len(edited) - 1)
        self.assertEqual(self.items(), edited)

    def test_defaults_upgrade_edit_remove_and_snapshot(self):
        with state.database(write=True) as db:
            db.execute("DROP TABLE alert_policies")
            db.execute("PRAGMA user_version=18")
            db.execute("UPDATE terms SET body='Custom agreement'")
        state.init()
        items = self.items()
        self.assertEqual(starter_settings(items), STARTERS)
        adult, gambling, *others = items
        self.assertTrue(all(p["rule"] == "all" for p in (adult, gambling)))
        edit = dict(MANUAL, id=adult["id"], revision=adult["revision"], enabled="")
        self.post(self.admin, PATH, SAVED, **edit)
        self.post(self.admin, PATH, 409, **edit)
        remove = dict(id=gambling["id"], revision=gambling["revision"], action="delete")
        self.post(self.admin, PATH, 400, **remove)
        self.post(self.admin, PATH, SAVED, **remove, confirm="yes")
        state.init()
        remaining, *untouched = self.items()
        self.assertEqual(untouched, others)
        self.assertFalse(remaining["enabled"])
        self.assertEqual(remaining["name"], "Research")
        with closing(sqlite3.connect(cli.backup())) as copy:
            copy.row_factory = sqlite3.Row
            self.assertEqual(policies.read(copy), self.items())
            self.assertEqual(
                copy.execute("SELECT body FROM terms").fetchone()[0], "Custom agreement"
            )

    def test_editor_permissions_previews_and_retries(self):
        original = self.items()
        self.join(self.member)
        self.post(self.member, PATH, 403, **MANUAL)
        self.post(self.admin, PATH, 403, csrf="invalid", **MANUAL)
        self.assertIn('aria-label="Add policy"', self.get(self.admin, PATH).text)
        result = self.post(self.admin, PATH, 200, **dict(MANUAL, action="fetch")).text
        self.assertIn("1 domain with this rule", result)
        self.assertEqual(self.items(), original)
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
        self.assertIn("Research", self.get(self.admin, PATH + "/history").text)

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
                dict(saved=policies.list_urls(self.items()), preview=[], expires=0),
            )
            self.assertFalse(self.row("SELECT 1 FROM audit WHERE event LIKE '%https%'"))
