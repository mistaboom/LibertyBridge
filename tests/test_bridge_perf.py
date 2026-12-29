"""Benchmark invariants. No namespace, packet or system privilege needed."""

import unittest
from unittest.mock import patch

from libertybridge.engine import Reading
from tools import bridge_perf as perf
from tools.bridge_rules import DIAGNOSTICS


def snapshot(rows, quotas, **packets):
    return Reading("a" * 32, rows, (0, 0)), dict.fromkeys(DIAGNOSTICS, 0) | packets, quotas, 0


class BridgePerformanceTests(unittest.TestCase):
    def test_large_roster_has_unique_device_bindings_and_shared_quotas(self):
        for count in (140, 560):
            policy, bindings = perf.roster({}, count)
            self.assertEqual(len(bindings), count * 2)
            self.assertEqual(len(set(bindings.values())), count * 2)
            self.assertEqual({d.mac for d in policy.devices}, bindings.keys())
            self.assertEqual(
                [d.person for d in policy.devices],
                [i for i in range(1, count + 1) for _ in range(2)],
            )

    def test_shared_accounting_includes_ip_overhead_and_excludes_local(self):
        before = snapshot({1: (0, 0), 2: (0, 0)}, {1: 0})
        after = snapshot({1: (1200, 80), 2: (80, 1200)}, {1: 2560})
        streams = {(1, 0): 1000, (2, 1): 1000}
        self.assertEqual(perf.reconcile(before, after, streams, False), [1280, 1280])
        exempt = snapshot({1: (0, 0), 2: (0, 0)}, {1: 0}, local=2, igmp_drop=1)
        self.assertEqual(perf.reconcile(before, exempt, streams, True), [0, 0])

        with self.assertRaisesRegex(RuntimeError, "quota"):
            perf.reconcile(before, snapshot(after[0].devices, {1: 2559}), streams, False)
        with self.assertRaisesRegex(RuntimeError, "payload"):
            perf.reconcile(before, after, {(1, 1): 1000}, False)
        with self.assertRaisesRegex(RuntimeError, "Unknown"):
            perf.reconcile(before, after, {(99, 0): 1000}, False)
        with self.assertRaisesRegex(RuntimeError, "charge"):
            perf.reconcile(before, after, {(1, 0): 1000}, False)
        for reason in ("held", "blocked", "quota_drop"):
            with self.assertRaisesRegex(RuntimeError, f"rejection.*{reason}"):
                perf.reconcile(
                    before, snapshot(after[0].devices, after[2], **{reason: 1}), streams, False
                )

    def test_endpoint_rejects_host_and_arbitrary_destinations_before_socket_creation(self):
        with patch.object(perf.socket, "socket") as create:
            with patch.object(perf, "require_endpoint", side_effect=ValueError):
                with self.assertRaises(ValueError):
                    perf.endpoint("source", perf.INTERNET, "0", "target")
            with patch.object(perf, "require_endpoint"):
                with self.assertRaises(ValueError):
                    perf.endpoint("source", "192.0.2.99", "0", "target")
                with self.assertRaises(ValueError):
                    perf.endpoint("source", perf.INTERNET, "99", "target")
            create.assert_not_called()
