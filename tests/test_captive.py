"""In-process captive portal API checks. No DNS, TLS listener or DHCP changes."""

import os
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from libertybridge import captive, grants, state, web
from tools.lab_portal import Portal, captive_app, check_capport

PHONE = "02:00:00:00:00:11"
LAPTOP = "02:00:00:00:00:12"
SERVER = "02:00:00:00:00:13"
GUEST = "02:00:00:00:00:14"
PORTAL = "https://portal.example/"
PATH = "/captive-portal/api"
BLOCKED = {"captive": True, "user-portal-url": PORTAL}
POLICY = grants.Policy(
    (),
    (SERVER,),
    (grants.Device(PHONE, 1, 11, 1234567), grants.Device(LAPTOP, 2, 22, None)),
)


class CaptiveResponseTests(unittest.TestCase):
    def get(self, policy, attachment, *, healthy=True):
        app = captive_app(policy, attachment, healthy=healthy)
        with TestClient(app, base_url=PORTAL, follow_redirects=False) as client:
            response = client.get(PATH, headers={"Accept": "application/captive+json"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/captive+json")
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertNotIn("set-cookie", response.headers)
        self.assertIs(type(response.json()["captive"]), bool)
        return response.json()

    def test_exact_fields_for_limited_unlimited_and_infrastructure(self):
        active = {"captive": False, "user-portal-url": PORTAL}
        result = self.get(POLICY, captive.Attachment(PHONE, 1))
        self.assertEqual(result, {**active, "bytes-remaining": 1234567})
        self.assertIs(type(result["bytes-remaining"]), int)
        self.assertEqual(self.get(POLICY, captive.Attachment(LAPTOP, 2)), active)
        self.assertEqual(self.get(POLICY, captive.Attachment(SERVER, None)), active)

    def test_unknown_ambiguous_and_unhealthy_attachments_are_captive(self):
        mobile = captive.Attachment(PHONE, 1)
        for attachment in (
            None,
            captive.Attachment(GUEST, None),
            captive.Attachment(PHONE, None),
            captive.Attachment(PHONE, 2),
            captive.Attachment(PHONE, True),
            captive.Attachment(SERVER, 1),
            captive.Attachment(GUEST, 1),
            captive.Attachment("invalid", 1),
        ):
            self.assertEqual(self.get(POLICY, attachment), BLOCKED)
        self.assertEqual(self.get(None, mobile), BLOCKED)
        for attachment in (mobile, captive.Attachment(SERVER, None)):
            for health in (False, None, 1):
                self.assertEqual(self.get(POLICY, attachment, healthy=health), BLOCKED)
        for policy in (
            grants.Policy((), (PHONE,), POLICY.devices),
            grants.Policy((), (), POLICY.devices * 2),
            grants.Policy((), (), POLICY.devices + (grants.Device(GUEST, 1, 22, None),)),
        ):
            self.assertEqual(self.get(policy, mobile), BLOCKED)

    def test_exhaustion_and_invalid_budgets_hide_remaining(self):
        for amount in (0, -1, False, True, 0.5, "1", 2**63):
            policy = grants.Policy((), (), (grants.Device(PHONE, 1, 11, amount),))
            self.assertEqual(self.get(policy, captive.Attachment(PHONE, 1)), BLOCKED)

    def test_client_input_cannot_choose_identity_or_portal(self):
        # Even a caller presenting another device's identifiers stays a guest.
        app = captive_app(POLICY, captive.Attachment(GUEST, None), healthy=True)
        with TestClient(app, base_url=PORTAL) as client:
            client.cookies.set("device", "1")
            response = client.get(
                PATH,
                params={"device": 1, "mac": PHONE, "healthy": "yes"},
                headers={
                    "Host": "other.example",
                    "X-Device-MAC": PHONE,
                    "X-Forwarded-For": "192.0.2.1",
                },
            )
            self.assertEqual(response.json(), BLOCKED)
            self.assertNotIn("set-cookie", response.headers)
            self.assertEqual(client.post(PATH).status_code, 405)
            insecure = client.get(
                "http://portal.example" + PATH, headers={"X-Forwarded-Proto": "https"}
            )
            self.assertEqual(insecure.status_code, 400)
            self.assertEqual(insecure.content, b"")
        self.assertNotIn(PATH, {route.path for route in web.app.routes})

    def test_only_fixed_secure_portal_urls(self):
        for url in (
            "http://portal.example/",
            "//portal.example/",
            "https://",
            "https://person@portal.example/",
            "https://portal.example/?device=1",
            "https://portal.example/#profile",
            "https://portal.example/\nother",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                captive.response(POLICY, None, healthy=True, portal_url=url)

    def test_portal_approval_pause_and_resume_with_fresh_grants(self):
        with TemporaryDirectory() as work, patch.dict(os.environ, LIBERTYBRIDGE_DATA=work):
            state.init()
            with Portal() as portal:
                account = portal.signup("crew-mobile")
                phone = portal.signup_device(account)

                def current_policy():
                    with state.database() as db:
                        return grants.freeze(db, {PHONE: phone})

                check_capport(current_policy(), PHONE, phone, blocked=True)
                portal.approve(account)
                portal.allowance(account, "0.01")
                check_capport(current_policy(), PHONE, phone, blocked=False, remaining=10_000_000)
                portal.pause(phone)
                check_capport(current_policy(), PHONE, phone, blocked=True)
                portal.pause(phone, paused=False)
                check_capport(current_policy(), PHONE, phone, blocked=False, remaining=10_000_000)
