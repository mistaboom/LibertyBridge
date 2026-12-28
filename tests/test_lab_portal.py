"""The isolated portal driver exercises real crew, operator and policy forms."""

import os
import unittest
from collections import deque
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx

from libertybridge import state, web
from tools.lab_portal import Portal


class LabPortalTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=tmp))
        self.enterContext(patch.object(web, "attempts", deque()))
        state.init()
        self.portal = self.enterContext(Portal())

    def test_shared_login_and_device_lifecycle(self):
        portal = self.portal
        uid = portal.signup("crew-one")
        phone = portal.signup_device(uid)
        self.assertIn("Pending approval", portal.dashboard(phone))
        portal.approve(uid)
        laptop = portal.login("crew-one")
        self.assertNotEqual(phone, laptop)
        portal.allowance(uid, "0.01")
        for device in (phone, laptop):
            self.assertIn("10.00 MB", portal.dashboard(device))
        portal.pause(phone)
        self.assertIn("Paused", portal.dashboard(laptop))
        portal.pause(phone, paused=False)
        self.assertNotIn("Paused", portal.dashboard(laptop))
        portal.remove(phone)
        with self.assertRaises(httpx.HTTPStatusError):
            portal.dashboard(phone)
        portal.allowance(uid, None)
        self.assertIn("Unlimited", portal.dashboard(laptop))
        portal.suspend(uid)
        with self.assertRaises(httpx.HTTPStatusError):
            portal.dashboard(laptop)
        portal.restore(uid)
        replacement = portal.login("crew-one")
        self.assertNotIn(replacement, (phone, laptop))
        self.assertIn("Unlimited", portal.dashboard(replacement))
        with state.database() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM accounts").fetchone()[0], 1)
            self.assertEqual(
                db.execute("SELECT count(*) FROM devices WHERE revoked=1").fetchone()[0], 2
            )

    def test_policy_and_updated_agreement(self):
        portal = self.portal
        portal.network("192.0.2.0/24")
        portal.infrastructure("02-00-00-00-00-AA")
        with state.database() as db:
            self.assertEqual(
                dict(db.execute("SELECT category,address FROM policy")),
                {"network": "192.0.2.0/24", "infrastructure": "02:00:00:00:00:AA"},
            )
        one, two = portal.signup("crew-one"), portal.signup("crew-two")
        portal.approve(one)
        portal.approve(two)
        portal.publish()
        first, second = portal.signup_device(one), portal.signup_device(two)
        self.assertIn("Review the new terms", portal.dashboard(first))
        portal.accept(first)
        self.assertIn("Signed agreement · v2", portal.dashboard(first))
        self.assertIn("Review the new terms", portal.dashboard(second))

    def test_refuse_existing_or_changed_database(self):
        with self.assertRaisesRegex(RuntimeError, "populated"):
            with Portal():
                self.fail("must not reuse credentials")
        with TemporaryDirectory() as other, patch.dict(os.environ, LIBERTYBRIDGE_DATA=other):
            with self.assertRaisesRegex(RuntimeError, "changed"):
                self.portal.network("192.0.2.0/24")
            self.assertFalse(state.location().exists())


class AdministratorRenewalTests(unittest.TestCase):
    def test_new_patrol_requires_new_admin_signature_before_grant(self):
        from libertybridge import grants

        mac = "02:00:00:00:00:13"
        with TemporaryDirectory() as work, patch.dict(os.environ, LIBERTYBRIDGE_DATA=work):
            state.init()
            with Portal() as portal:
                old = portal.administrator_device()
                portal.accept(old)
                with state.database() as db:
                    self.assertIsNone(grants.freeze(db, {mac: old}).devices[0].remaining)
                portal.end_patrol()
                new = portal.administrator_device()
                self.assertNotEqual(old, new)
                with state.database() as db:
                    self.assertFalse(grants.freeze(db, {mac: new}).devices)
                portal.accept(new)
                with state.database() as db:
                    self.assertIsNone(grants.freeze(db, {mac: new}).devices[0].remaining)
                    self.assertFalse(grants.freeze(db, {mac: old}).devices)
