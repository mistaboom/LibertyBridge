"""Startup guard checks without opening packet sockets or changing the host firewall."""

import unittest
from io import StringIO
from ipaddress import ip_network
from unittest.mock import patch

from libertybridge import boot_guard


class BootGuardTests(unittest.TestCase):
    def test_privileged_process_never_opens_the_store(self):
        with (
            patch.object(boot_guard.os, "geteuid", return_value=0),
            patch.object(boot_guard.sqlite3, "connect") as connect,
        ):
            with self.assertRaises(RuntimeError):
                boot_guard.report_networks()
            connect.assert_not_called()

    def test_revalidate_prefixes_and_discard_incomplete_policy(self):
        rows = "192.0.2.0/24\n2001:db8::/64\n"
        self.assertEqual(
            boot_guard.networks(StringIO(rows)),
            (ip_network("192.0.2.0/24"), ip_network("2001:db8::/64")),
        )
        with patch.object(boot_guard.sys, "stderr", StringIO()):
            for data in ("", rows + "unavailable\n", "0.0.0.0/0\n", rows + "invalid"):
                fallback = boot_guard.networks(StringIO(data))
                self.assertEqual(fallback, (*boot_guard.LAN_NETWORKS, ip_network("fc00::/7")))

    def test_only_attach_when_the_kernel_reports_a_gate(self):
        with patch.object(boot_guard, "traffic_rules") as rules:
            rules.current.side_effect = ["unknown", "monitor", "monitor", "monitor", "quota"]
            rules.apply.side_effect = RuntimeError("Gate changed")
            with self.assertRaises(RuntimeError):
                boot_guard.guard("lan", "router", ())
            rules.apply.assert_not_called()
            with self.assertRaises(RuntimeError):
                boot_guard.guard("lan", "router", ())
            rules.apply.assert_called_once_with(
                "block", "lan", "router", (), (), (), install_only=True
            )
            # The controller won the create race. Keep its verified table.
            boot_guard.guard("lan", "router", ())
