"""The simulator and bridge snapshots share one administrator-managed bypass list."""

import os
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import grants, settings, state
from libertybridge.identity import Problem
from libertybridge.web import simulate

SERVER = "02:00:00:00:AB:CD"
CONTAINER = "02:00:00:00:AB:EF"


class BypassTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=directory))
        state.init()
        self.db = self.enterContext(state.database(write=True))
        self.cfg = state.config(self.db)

    def save(self, action, **fields):
        section = settings.save(self.db, self.cfg, "operator", dict(action=action, **fields))
        self.assertEqual(section, "network")

    def select(self, address):
        row = self.db.execute("SELECT * FROM policy WHERE address=?", (address,)).fetchone()
        return dict(id=str(row["id"]), category=row["category"], previous_label=row["label"])

    def test_bypass_lifecycle_changes_snapshots_without_touching_usage(self):
        self.save("infrastructure", address="02-00-00-00-ab-cd", label="Storage")
        self.assertEqual(grants.freeze(self.db, {}).infrastructure, (SERVER,))
        key = self.select(SERVER)
        self.save("edit", **key, previous_address=SERVER, address="02000000abef", label="Web")
        self.assertEqual(grants.freeze(self.db, {}).infrastructure, (CONTAINER,))
        self.assertEqual(self.select(CONTAINER), key | {"previous_label": "Web"})
        self.save("remove", address=CONTAINER, **self.select(CONTAINER))
        self.assertEqual(grants.freeze(self.db, {}).infrastructure, ())
        for table in ("usage", "infrastructure_usage"):
            self.assertIsNone(self.db.execute(f"SELECT 1 FROM {table}").fetchone())
        events = self.db.execute("SELECT event FROM audit WHERE actor='operator' ORDER BY id")
        self.assertEqual([row[0].split()[0] for row in events], ["Added", "Updated", "Removed"])

    def test_duplicate_and_invalid_bypasses_cannot_replace_existing_entries(self):
        self.save("infrastructure", address=SERVER, label="Server")
        self.save("infrastructure", address=CONTAINER, label="Container")
        key = self.select(CONTAINER)
        for mac, label in (
            (SERVER.lower(), "Duplicate"),
            ("01:00:00:00:00:01", "Multicast"),
            ("00:00:00:00:00:00", "Zero"),
            ("192.0.2.0/24", "Subnet"),
            ("02:00:00:00:00:01", " "),
        ):
            with self.subTest(address=mac):
                with self.assertRaises(Problem):
                    self.save("infrastructure", address=mac, label=label)
                with self.assertRaises(Problem):
                    self.save("edit", **key, previous_address=CONTAINER, address=mac, label=label)
        self.assertEqual(self.select(CONTAINER), key)
        self.assertEqual(grants.freeze(self.db, {}).infrastructure, (SERVER, CONTAINER))

    def test_stale_edit_or_removal_and_category_substitution_are_rejected(self):
        self.save("infrastructure", address=SERVER, label="Server")
        key = self.select(SERVER)
        self.save("edit", **key, previous_address=SERVER, address=SERVER, label="Storage")
        current = self.select(SERVER)
        for outdated in (key, current | {"category": "network"}, current | {"id": "99"}):
            with self.assertRaises(Problem) as edit:
                self.save(
                    "edit", **outdated, previous_address=SERVER, address=CONTAINER, label="New"
                )
            with self.assertRaises(Problem) as remove:
                self.save("remove", **outdated, address=SERVER)
            self.assertEqual((edit.exception.status, remove.exception.status), (409, 409))
        self.assertEqual(self.select(SERVER), current)

    def test_lan_rules_use_the_same_editor_with_cidr_validation(self):
        cidr = "192.0.2.0/24"
        self.save("network", address=cidr, label="Lab")
        key = self.select(cidr)
        with self.assertRaises(Problem):
            self.save("edit", **key, previous_address=cidr, address=SERVER, label="Storage")
        self.save("edit", **key, previous_address=cidr, address="2001:0db8::/64", label="IPv6 lab")
        self.assertEqual(grants.freeze(self.db, {}), grants.Policy(("2001:db8::/64",), (), ()))

    def test_simulator_stops_bypass_on_fault_but_allows_local_access(self):
        self.save("infrastructure", address=SERVER, label="Storage")
        self.save("network", address="192.0.2.0/24", label="Lab")
        ctx = dict(cfg=self.cfg, session={"csrf": "", "operator": "operator"}, user=None)
        for remote, status, result in (
            ("198.51.100.1", "guest", "Infrastructure"),
            ("198.51.100.1", "fault", "Fault"),
            ("192.0.2.1", "fault", "Local"),
        ):
            form = dict(remote=remote, mac=SERVER.lower(), state=status)
            page = simulate(self.db, self.cfg, ctx, form)
            self.assertIn(f"<h1>{result}</h1>", page.body.decode())
