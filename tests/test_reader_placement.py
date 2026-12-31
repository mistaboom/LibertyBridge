"""Synthetic Linux topology and process masks. Never change real affinity."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import call, patch

from libertybridge import reader_placement as placement


class PlacementTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.cpus = root / "cpu"
        self.group = root / "cgroup"
        self.member = root / "member"
        self.member.write_text("0::/parent/monitor\n")
        self.leaf = self.group / "parent" / "monitor"
        self.leaf.mkdir(parents=True)
        self.enterContext(patch.object(placement, "_CPUS", self.cpus))
        self.enterContext(patch.object(placement, "_CGROUP", self.group))
        self.enterContext(patch.object(placement, "_MEMBERSHIP", self.member))
        self.os = self.enterContext(patch.object(placement, "os"))
        self.os.getpid.return_value = 1
        self.masks = {pid: {1, 2, 7, 9, 10, 11} for pid in (0, 2, 3)}
        self.os.sched_getaffinity.side_effect = self.masks.__getitem__
        self.os.sched_setaffinity.side_effect = lambda pid, mask: self.masks.update(
            {pid: set(mask)}
        )
        for cpu, siblings, capacity in (
            (1, "1,5", 500),
            (2, "2,10", 1000),
            (7, "7", 500),
            (9, "9,11", 1000),
            (10, "2,10", 1000),
            (11, "9,11", 1000),
        ):
            core = self.cpus / f"cpu{cpu}"
            (core / "topology").mkdir(parents=True)
            (core / "topology/thread_siblings_list").write_text(siblings)
            (core / "cpu_capacity").write_text(str(capacity))

    def test_balance_fast_cores_keep_siblings_and_respect_sparse_cpuset(self):
        (self.leaf / "cpu.max").write_text("200000 100000")
        masks = placement.spread([2, 3])
        self.assertEqual(masks, ((1, 2, 10), (7, 9, 11)))
        self.assertEqual(self.masks[2] | self.masks[3], self.masks[0])
        self.assertFalse(self.masks[2] & self.masks[3])
        self.assertNotIn(5, self.masks[0])

    def test_incomplete_capacity_data_uses_a_consistent_fallback(self):
        (self.cpus / "cpu9/cpu_capacity").unlink()
        self.assertEqual(placement.spread([2, 3]), ((1, 7), (2, 9, 10, 11)))

    def test_no_single_reader_or_supervisor_pinning(self):
        self.assertEqual(placement.spread([2]), ())
        for pids in ([0, 2], [1, 2], [2, 2]):
            with self.assertRaises(ValueError):
                placement.spread(pids)
        self.os.sched_getaffinity.assert_not_called()
        self.os.sched_setaffinity.assert_not_called()

    def test_insufficient_parent_quota_or_missing_topology_retains_scheduler(self):
        (self.leaf / "cpu.max").write_text("max 100000")
        parent = self.leaf.parent / "cpu.max"
        parent.write_text("150000 100000")
        with self.assertLogs(placement.__name__, "WARNING"):
            self.assertEqual(placement.spread([2, 3]), ())
            parent.unlink()
            self.assertEqual(placement.spread([2, 3, 4, 5, 6]), ())  # Only four cores.
            (self.cpus / "cpu1/topology/thread_siblings_list").unlink()
            self.assertEqual(placement.spread([2, 3]), ())
        self.os.sched_setaffinity.assert_not_called()

    def test_partial_failure_restores_already_changed_masks(self):
        self.masks[3] = {1}
        with self.assertLogs(placement.__name__, "WARNING"):
            self.assertEqual(placement.spread([2, 3]), ())
        self.assertEqual(self.masks[2], self.masks[0])
        self.assertEqual(self.masks[3], {1})
        self.assertEqual(
            self.os.sched_setaffinity.call_args_list, [call(2, (1, 2, 10)), call(2, self.masks[0])]
        )
        self.os.sched_setaffinity.side_effect = PermissionError
        with self.assertLogs(placement.__name__, "WARNING"):
            self.assertEqual(placement.spread([2, 3]), ())
