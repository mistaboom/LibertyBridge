"""Exercise the console and privileged socket protocol against a disposable host."""

import io
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from unittest.mock import patch

from isolated_state import fresh_state
from test_interfaces import CREW, NEW, VIEW, WAN, Profile, rpc

from libertybridge import appliance, cli, state, traffic


class InterfaceRecoveryTests(unittest.TestCase):
    def setUp(self):
        fresh_state(self)
        self.host = Profile(self)
        self.tty = self.enterContext(patch.object(cli.sys.stdin, "isatty", return_value=True))
        self.busy = self.enterContext(
            patch.object(traffic, "worker_update_active", return_value=False)
        )
        self.exchange = self.enterContext(patch.object(appliance, "exchange", side_effect=rpc))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

    def audit(self):
        with state.database() as db:
            return [tuple(row) for row in db.execute("SELECT actor,event FROM audit ORDER BY id")]

    def answer(self, *answers):
        with patch("builtins.input", side_effect=answers):
            cli.repair_interfaces()

    def test_replace_missing_upstream_without_a_working_portal(self):
        h = self.host
        h.inventory.return_value = (CREW, NEW)
        original = h.installed()
        with (
            patch.object(cli.sys, "argv", ["libertybridge", "repair-interfaces"]),
            patch("builtins.input", side_effect=[NEW.name, CREW.name, "SAVE"]) as prompt,
        ):
            cli.main()
        self.assertIn("Router (upstream)", prompt.call_args_list[0].args[0])
        self.assertIn("Crew LAN (downstream)", prompt.call_args_list[1].args[0])
        self.assertIn(f"Router (upstream) · {NEW.name} · {NEW.mac}", self.output.getvalue())
        self.assertEqual(h.installed(), original)
        self.assertEqual(rpc(VIEW)["pending"]["router"], dict(name=NEW.name, mac=NEW.mac))
        message = f"Scheduled interface change at next boot · router {NEW.name}, lan {CREW.name}"
        self.assertEqual(self.audit(), [("Local console", message)])
        h.restart((CREW, NEW))
        self.assertEqual(h.router.read_text(), f"{NEW.name} {NEW.mac}\n")
        self.assertEqual(h.arm.read_bytes(), h.router.read_bytes() + h.lan.read_bytes())
        self.assertEqual(h.management.read_bytes(), original[h.management])
        self.assertEqual(h.portal.read_bytes(), original[h.portal])

    def test_standalone_management_uses_one_port_and_preserves_https_options(self):
        h = self.host
        h.standalone()
        h.inventory.return_value = (NEW,)
        original = h.portal.read_text()
        self.answer(NEW.name, "SAVE")
        self.assertIn(f"Management · {NEW.name} · {NEW.mac}", self.output.getvalue())
        self.assertIn("DHCP reservation", self.output.getvalue())
        self.assertEqual(h.portal.read_text(), original)
        h.restart((NEW,))
        self.assertEqual(h.portal.read_text(), original.replace(WAN.name, NEW.name))

    def test_cancel_pending_requires_confirmation_even_if_adapter_disappears(self):
        self.answer(WAN.name, NEW.name, "SAVE")
        self.host.inventory.side_effect = ValueError("Ports unavailable")
        self.output.truncate(0)
        self.output.seek(0)
        self.answer("SAVE")
        self.assertIn(f"Crew LAN (downstream) · {NEW.name} · {NEW.mac}", self.output.getvalue())
        self.assertTrue(rpc(VIEW)["pending"])
        self.answer("CANCEL")
        self.assertFalse(list(self.host.store.iterdir()))
        self.assertEqual(self.audit()[-1], ("Local console", "Canceled scheduled interface change"))

    def test_terminal_and_confirmation_are_required(self):
        self.tty.return_value = False
        with self.assertRaisesRegex(ValueError, "interactive terminal"):
            self.answer()
        self.exchange.assert_not_called()
        self.tty.return_value = True
        self.answer("")
        self.answer(WAN.name, EOFError)
        self.answer(WAN.name, NEW.name, "yes")
        self.assertFalse(list(self.host.store.iterdir()))
        self.assertFalse(self.audit())

    def test_unknown_duplicate_or_unavailable_port_cannot_be_selected(self):
        self.host.inventory.return_value = (WAN, CREW, replace(NEW, addressed=True))
        for name in ("absent", WAN.name, NEW.name):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.answer(WAN.name, name)
        self.assertFalse(list(self.host.store.iterdir()))
        self.assertFalse(self.audit())

    def test_inventory_changed_during_review_or_worker_update_blocks_schedule(self):
        h = self.host
        self.busy.return_value = True
        with self.assertRaisesRegex(ValueError, "software update"):
            self.answer(WAN.name, NEW.name, "SAVE")
        self.busy.return_value = False
        changed = replace(NEW, mac="02:00:00:00:00:99")
        h.inventory.side_effect = [(WAN, CREW, NEW), (WAN, CREW, changed)]
        with self.assertRaisesRegex(ValueError, "changed"):
            self.answer(WAN.name, NEW.name, "SAVE")
        self.assertFalse(list(h.store.iterdir()))
        self.assertFalse(self.audit())
