"""Startup and shutdown isolation without touching any real network."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from libertybridge import boot_guard, traffic_rules


class BootGuardTests(unittest.TestCase):
    def test_new_bridge_never_reuses_a_gate_from_disk_or_another_pair(self):
        with (
            patch.object(traffic_rules, "current") as current,
            patch.object(traffic_rules, "apply") as apply,
        ):
            for mode in ("quota", "block", "unknown", "startup"):
                current.return_value = mode
                with self.assertRaises(RuntimeError):
                    boot_guard.guard("lan", "router", fresh=True)
            apply.assert_not_called()
            current.side_effect = ["monitor", "quota", "monitor", "startup"]
            with self.assertRaises(RuntimeError):
                boot_guard.guard("lan", "router", fresh=True)
            boot_guard.guard("lan", "router", fresh=True)

    def test_only_attach_when_the_kernel_reports_a_gate(self):
        with (
            patch.object(traffic_rules, "current") as current,
            patch.object(traffic_rules, "apply") as apply,
        ):
            current.side_effect = ["unknown", "monitor", "monitor", "monitor", "startup", "quota"]
            apply.side_effect = RuntimeError("Gate changed")
            with self.assertRaises(RuntimeError):
                boot_guard.guard("lan", "router")
            apply.assert_not_called()
            with self.assertRaises(RuntimeError):
                boot_guard.guard("lan", "router")
            apply.assert_called_once_with("startup", "lan", "router", (), (), (), install_only=True)
            boot_guard.guard("lan", "router")
            boot_guard.guard("lan", "router")
            self.assertEqual(apply.call_count, 2)

    def test_detachment_requires_the_original_managed_bridge_and_known_ports(self):
        from types import SimpleNamespace

        bridge = Path(self.enterContext(tempfile.TemporaryDirectory())) / "br-test"
        self.enterContext(patch.object(boot_guard, "_BRIDGE", bridge))
        (bridge / "bridge").mkdir(parents=True)
        (bridge / "ifalias").write_text("LibertyBridge")
        (bridge / "ifindex").write_text("15")
        members = bridge / "brif"
        members.mkdir()
        ports = SimpleNamespace(
            bridge=bridge.name, indices=(1, 2, 15), lan="inside", router="outside"
        )
        (members / "inside").mkdir()
        (members / "outside").mkdir()
        self.assertFalse(boot_guard.detached(ports))
        (members / "inside").rmdir()
        self.assertTrue(boot_guard.detached(ports))
        (members / "outside").rename(members / "other")
        self.assertFalse(boot_guard.detached(ports))
        (members / "other").rename(members / "inside")
        self.assertTrue(boot_guard.detached(ports))
        (bridge / "ifindex").write_text("20")
        self.assertFalse(boot_guard.detached(ports))

    def test_shutdown_rechecks_members_and_falls_back_to_router(self):
        bridge = Path(self.enterContext(tempfile.TemporaryDirectory())) / "br-lb"
        self.enterContext(patch.object(boot_guard, "_BRIDGE", bridge))
        (bridge / "bridge").mkdir(parents=True)
        joined = bridge / "brif"
        joined.mkdir()
        for name, alias in (("p1", "router"), ("p2", "LAN")):
            (joined / name).mkdir()
            (bridge.parent / name).mkdir()
            (bridge.parent / name / "ifalias").write_text(f"LibertyBridge {alias}")
        run = self.enterContext(patch.object(subprocess, "run"))
        (bridge / "ifalias").write_text("Other")
        with self.assertRaises(RuntimeError):
            boot_guard.shutdown()
        run.assert_not_called()
        (bridge / "ifalias").write_text("LibertyBridge")
        with self.assertRaises(RuntimeError):  # command success without actual detachment
            boot_guard.shutdown()

        # If both detach operations failed, accept a verified link shutdown.
        (bridge.parent / "p2" / "flags").write_text("0x1002\n")
        boot_guard.shutdown()
        self.assertEqual(run.call_args.args[0][-2:], ["p2", "down"])

        def detach(command, **kwargs):
            if command[-2] == "p2":
                raise OSError
            (joined / "p1").rmdir()

        run.reset_mock()
        run.side_effect = detach
        boot_guard.shutdown()
        boot_guard.shutdown()
        self.assertEqual(
            [c.args[0][-2:] for c in run.call_args_list], [["p2", "nomaster"], ["p1", "nomaster"]]
        )
