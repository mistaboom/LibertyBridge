"""The privileged interface protocol and boot consumer only see disposable profiles."""

import io
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from test_portal import PASSWORD, PortalCase

from libertybridge import appliance, ethernet, interfaces
from libertybridge.ipconfig import IPConfig

WAN = ethernet.Port("nic0", "02:00:00:00:00:01", "Connected", "br-lb")
CREW = ethernet.Port("nic1", "02:00:00:00:00:02", "Connected", "br-lb")
NEW = ethernet.Port("nic2", "02:00:00:00:00:03", "Down")
PORTS = (WAN, CREW, NEW)
ROLES = dict(router=WAN.name, lan=NEW.name)
LO = "auto lo\niface lo inet loopback\n"
PORTAL = "# Preserve settings\nLB_INTERFACE=br-lb\nLB_WEB_ADMIN=0\nLB_ENABLE_NETWORK=0\n"
VIEW = {"interfaces": "inspect"}


def rpc(message):
    source = io.BytesIO(json.dumps(message).encode())
    sink = io.BytesIO()
    appliance._serve(source, sink)
    response = json.loads(sink.getvalue())
    if "error" in response:
        raise ValueError(response["error"])
    return response


class Profile:
    def __init__(self, case):
        self.root = Path(case.enterContext(tempfile.TemporaryDirectory()))
        case.enterContext(patch.object(appliance, "_ROOT", self.root))
        case.enterContext(patch.object(appliance, "_OWNER", (os.getuid(), os.getgid())))
        self.inventory = case.enterContext(patch.object(ethernet, "inventory", return_value=PORTS))
        self.boot = case.enterContext(patch.object(interfaces, "_boot", return_value="first"))
        self.store = self.root / "var/lib/libertybridge-network"
        self.store.mkdir(parents=True, mode=0o700)
        (self.root / "etc/network/interfaces.d").mkdir(parents=True)
        self.management = self.put(interfaces.MANAGEMENT, LO + IPConfig().ifupdown("br-lb"))
        self.resolver = self.put("etc/resolv.conf", "nameserver 192.0.2.1\n")
        self.portal = self.put(interfaces.PORTAL, PORTAL, 0o600)
        self.router = self.put(interfaces.ROUTER, f"{WAN.name} {WAN.mac}\n", 0o600)
        self.lan = self.put(interfaces.LAN, f"{CREW.name} {CREW.mac}\n", 0o600)
        self.arm = self.put(interfaces.ARMED, self.router.read_text() + self.lan.read_text(), 0o600)
        self.guard = self.put(f"{interfaces.PROFILE}/guard-enabled", "", 0o600)
        for path in self.root.rglob("*"):
            if path.is_dir() and path != self.store:
                path.chmod(0o755)

    def put(self, name, text, mode=0o644):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(mode)
        return path

    def standalone(self):
        for path in (self.router, self.lan, self.arm, self.guard):
            path.unlink()
        self.router.parent.rmdir()
        self.portal.write_text(PORTAL.replace("br-lb", "nic0"))
        self.management.write_text(LO + "allow-hotplug nic0\n# Note\niface nic0 inet dhcp\n")
        self.inventory.return_value = (replace(WAN, addressed=True, master=""), NEW)

    def installed(self):
        return {p: p.read_bytes() for p in self.root.glob("etc/**/*") if p.is_file()}

    def restart(self, ports=PORTS):
        self.boot.return_value = "second"
        self.inventory.return_value = tuple(replace(p, master="") for p in ports)
        with patch.object(interfaces, "time") as clock:
            clock.monotonic.side_effect = lambda: sum(c.args[0] for c in clock.sleep.call_args_list)
            interfaces.activate()


class AssignmentTests(unittest.TestCase):
    def setUp(self):
        self.host = Profile(self)

    def schedule(self, roles=ROLES, revision=None):
        message = dict(
            interfaces="schedule", revision=revision or rpc(VIEW)["revision"], roles=roles
        )
        return rpc(message)

    def test_replacement_waits_for_boot_and_changes_only_role_and_join_marker(self):
        h = self.host
        original = h.installed()
        self.assertEqual(rpc(VIEW)["current"]["lan"]["mac"], CREW.mac)
        self.assertEqual(self.schedule(), {"changed": True})
        h.inventory.reset_mock()
        interfaces.activate()
        h.inventory.assert_not_called()
        self.assertEqual(h.installed(), original)
        self.assertEqual(rpc(VIEW)["pending"]["lan"]["mac"], NEW.mac)
        self.assertEqual((h.store / interfaces.NEXT).stat().st_mode & 0o777, 0o600)
        h.restart()
        target = f"{NEW.name} {NEW.mac}\n".encode()
        self.assertEqual(
            h.installed(), original | {h.lan: target, h.arm: original[h.router] + target}
        )
        (backup,) = h.store.glob("before-*")
        self.assertEqual((backup / "lan").read_bytes(), original[h.lan])
        self.assertFalse(rpc(VIEW)["pending"])
        self.assertFalse(rpc(VIEW)["failed"])

    def test_swap_and_disarmed_profile_stays_disarmed(self):
        h = self.host
        h.arm.unlink()
        self.assertFalse(rpc(VIEW)["armed"])
        self.schedule(dict(router=CREW.name, lan=WAN.name))
        h.restart()
        self.assertIn(WAN.mac, h.lan.read_text())
        self.assertIn(CREW.mac, h.router.read_text())
        self.assertFalse(h.arm.exists())

    def test_replace_missing_crew_port_including_reused_name(self):
        h = self.host
        new = replace(NEW, name=CREW.name)
        h.inventory.return_value = (WAN, new)
        self.schedule(dict(router=WAN.name, lan=CREW.name))
        h.restart((WAN, new))
        self.assertIn(new.mac, h.lan.read_text())

    def test_boot_waits_for_reviewed_ports_to_settle_before_writing(self):
        h = self.host
        self.schedule()
        router = replace(WAN, master="")
        h.inventory.side_effect = [
            ValueError("Ethernet ports changed during discovery."),
            *[(router,)] * 16,
            (router, replace(NEW, name="eth2")),
            (router, replace(NEW, mac=CREW.mac)),
            (router, replace(NEW, addressed=True)),
            (router, NEW),
        ]
        h.restart()
        self.assertEqual(h.lan.read_text(), f"{NEW.name} {NEW.mac}\n")
        self.assertEqual(h.arm.read_bytes(), h.router.read_bytes() + h.lan.read_bytes())
        self.assertFalse((h.store / interfaces.FAILED).exists())
        self.assertEqual(len(list(h.store.glob("before-*"))), 1)

    def test_boot_does_not_adopt_a_renamed_port_by_mac(self):
        h = self.host
        original = h.installed()
        self.schedule()
        with self.assertRaises(ValueError):
            h.restart((WAN, replace(NEW, name="eth2")))
        self.assertEqual(h.installed(), original)
        self.assertTrue(rpc(VIEW)["failed"])
        self.assertFalse(list(h.store.glob("before-*")))

    def test_repeated_discovery_failure_is_bounded_and_not_retried_next_boot(self):
        h = self.host
        original = h.installed()
        self.schedule()
        h.inventory.reset_mock()
        h.inventory.side_effect = ValueError("Cannot verify Ethernet ports.")
        with self.assertRaisesRegex(ValueError, "Cannot verify"):
            h.restart()
        self.assertEqual(h.inventory.call_count, 31)
        self.assertTrue((h.store / interfaces.FAILED).exists())
        h.inventory.side_effect = None
        h.inventory.reset_mock()
        h.restart()
        h.inventory.assert_not_called()
        self.assertEqual(h.installed(), original)

    def test_standalone_move_keeps_address_resolver_and_https_permissions(self):
        h = self.host
        h.standalone()
        h.resolver.write_text("search test.invalid\n")
        self.schedule(dict(management=NEW.name))
        self.assertIn("allow-hotplug nic0", h.management.read_text())
        h.restart()
        self.assertEqual(h.management.read_text(), LO + "auto nic2\n# Note\niface nic2 inet dhcp\n")
        self.assertEqual(h.portal.read_text(), PORTAL.replace("br-lb", "nic2"))
        self.assertEqual(h.resolver.read_text(), "search test.invalid\n")
        self.assertFalse(h.router.exists())

    def test_addressed_master_duplicate_unknown_and_stale_inputs_fail(self):
        h = self.host
        original = h.installed()
        revision = rpc(VIEW)["revision"]
        for bad in (
            dict(router="nic1", lan="nic1"),
            dict(lan="lo"),
            dict(management="nic0"),
            dict(ROLES, lan="nic3"),
            dict(ROLES, lan=["nic2"]),
            dict(ROLES, lan="../eth"),
            dict(ROLES, mac=NEW.mac),
            dict(ROLES, lan=CREW.name),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.schedule(bad, revision)
        for changed in (
            replace(NEW, addressed=True),
            replace(NEW, master="other"),
            replace(NEW, unavailable="Invalid hardware"),
            replace(NEW, mac=WAN.mac),
        ):
            h.inventory.return_value = (WAN, CREW, changed)
            with self.assertRaisesRegex(ValueError, "changed"):
                self.schedule(revision=revision)
            with self.assertRaises(ValueError):
                self.schedule()
        self.assertEqual(h.installed(), original)
        self.assertFalse(list(h.store.iterdir()))

    def test_cancel_needs_current_review_even_if_a_port_disappears(self):
        h = self.host
        revision = rpc(VIEW)["revision"]
        self.schedule()
        with self.assertRaisesRegex(ValueError, "changed"):
            self.schedule(revision=revision)
        with self.assertRaisesRegex(ValueError, "changed"):
            rpc(dict(interfaces="cancel", revision=revision))
        with self.assertRaisesRegex(ValueError, "cancel"):
            appliance._apply(IPConfig("static", "192.0.2.7", 24), appliance.inspect_host().revision)
        h.inventory.side_effect = ValueError("unavailable")
        self.assertTrue(rpc(dict(interfaces="cancel", revision=rpc(VIEW)["revision"]))["changed"])
        self.assertFalse(list(h.store.iterdir()))

    def test_missing_adapter_aborts_once_and_reports_failure(self):
        h = self.host
        original = h.installed()
        self.schedule()
        with self.assertRaises(ValueError):
            h.restart((WAN, CREW))
        h.restart()
        self.assertEqual(h.installed(), original)
        self.assertTrue(rpc(VIEW)["failed"])
        self.assertFalse(rpc(VIEW)["pending"])

    def test_explicitly_reconfirm_installed_pair_after_failed_activation(self):
        h = self.host
        self.schedule()
        with self.assertRaises(ValueError):
            h.restart((WAN, CREW))
        h.boot.return_value = "later"
        self.schedule(dict(router=WAN.name, lan=CREW.name))
        h.restart()
        self.assertFalse(rpc(VIEW)["failed"])
        self.assertEqual(h.arm.read_bytes(), h.router.read_bytes() + h.lan.read_bytes())

    def test_stale_profile_on_boot_and_changed_identity_are_refused(self):
        h = self.host
        self.schedule()
        h.management.write_text("# externally changed\n" + h.management.read_text())
        with self.assertRaisesRegex(ValueError, "changed"):
            h.restart()
        self.assertFalse(list(h.store.glob("before-*")))
        h.boot.return_value = "first"
        self.schedule()
        with self.assertRaisesRegex(ValueError, "changed"):
            h.restart((WAN, CREW, replace(NEW, mac="02:00:00:00:00:09")))
        self.assertIn(CREW.mac, h.lan.read_text())

    def test_bad_marker_unsafe_links_and_missing_guard_are_refused(self):
        h = self.host
        h.guard.unlink()
        with self.assertRaises(ValueError):
            self.schedule()
        h.guard.touch()
        h.arm.write_text("stale\n")
        with self.assertRaises(ValueError):
            self.schedule()
        h.arm.unlink()
        h.arm.symlink_to(h.lan)
        with self.assertRaises(ValueError):
            self.schedule()

    def test_partial_failure_restores_profiles_and_arming_marker(self):
        h = self.host
        original = h.installed()
        self.schedule(dict(router=CREW.name, lan=WAN.name))
        write = appliance._write

        def partial(fd, data):
            if data == original[h.lan] + original[h.router]:
                os.pwrite(fd, b"failed", 0)
                raise OSError
            write(fd, data)

        with patch.object(appliance, "_write", side_effect=partial):
            with self.assertRaisesRegex(ValueError, "preserved"):
                h.restart()
        self.assertEqual(h.installed(), original)
        self.assertTrue(rpc(VIEW)["failed"])


class InterfaceWebTests(PortalCase):
    def setUp(self):
        super().setUp()
        self.host = Profile(self)
        self.enterContext(patch.dict(os.environ, LB_ENABLE_NETWORK="1"))
        self.enterContext(patch.object(appliance, "exchange", side_effect=rpc))
        self.enterContext(patch("libertybridge.traffic.worker_update_active", return_value=False))
        self.url = "/admin/interfaces"
        self.saved = "/admin/network?interfaces=1&saved=1#interfaces"
        self.form = dict(
            action="schedule",
            **ROLES,
            confirm="yes",
            current_password=PASSWORD,
            revision=rpc(VIEW)["revision"],
        )

    def test_schedule_and_cancel_require_admin_and_review(self):
        page = self.get(self.admin, "/admin/network").text
        self.assertIn("Crew LAN (downstream)", page)
        self.assertIn(NEW.mac, page)
        self.post(self.member, self.url, "/", **self.form)
        self.post(self.admin, self.url, 403, csrf="wrong", **self.form)
        for fields, status in (
            (dict(confirm=""), 400),
            (dict(current_password="wrong"), 401),
            (dict(lan="nic0"), 409),
            (dict(revision="old"), 409),
        ):
            page = self.post(self.admin, self.url, status, **(self.form | fields)).text
            self.assertIn('id="interface-error" role="alert"', page)
            self.assertNotIn(PASSWORD, page)
            if status == 401:
                self.assertIn('value="nic2" selected', page)
        self.assertFalse(rpc(VIEW)["pending"])
        self.post(self.admin, self.url, self.saved, **self.form)
        self.assertIn("At the next restart", self.get(self.admin, self.saved).text)
        cancel = dict(action="cancel", revision=rpc(VIEW)["revision"])
        self.post(self.admin, self.url, 401, **cancel)
        self.post(self.admin, self.url, self.saved, current_password=PASSWORD, **cancel)
        self.assertFalse(rpc(VIEW)["pending"])

    def test_disabled_helpers_and_inline_errors(self):
        with patch.dict(os.environ, LB_ENABLE_NETWORK="0"):
            self.post(self.admin, self.url, 403, **self.form)
            self.assertNotIn('id="interfaces"', self.get(self.admin, "/admin/network").text)
        response = self.admin.post(
            self.url,
            data=dict(self.form, lan="nic0", csrf=self.session(self.admin)["csrf"]),
            headers={"Accept": "application/json"},
        )
        self.assertEqual(response.status_code, 409)
        self.assertIn("different ports", response.json()["message"])
