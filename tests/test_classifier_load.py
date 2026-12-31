"""Synthetic benchmark summaries. No sockets or kernel changes."""

import unittest
from collections import Counter
from types import SimpleNamespace
from unittest.mock import Mock

from tools import classifier_load as load


def endpoint(output):
    return Mock(returncode=0, communicate=Mock(return_value=(str(output), None)))


class ClassifierLoadTests(unittest.TestCase):
    def report(self, *, elapsed=0.0008, received=100, missed=0, drops=0):
        key = load.KEY
        streams = [
            load.Stream(key, down, 100, endpoint(elapsed), endpoint(received))
            for down in (True, False)
        ]
        before = SimpleNamespace(generation="a", readings={})
        after = SimpleNamespace(generation="a", readings={key: (10_000, 10_000)})
        observer = SimpleNamespace(
            packets=200 - missed,
            drops=drops,
            unsupported=0,
            reader_packets=(200 - missed, 0),
            cpu_seconds=0.1,
        )
        labels = {
            (key, down): Counter(proto_rtp=5000, unknown_udp=5000 - (100 * missed if down else 0))
            for down in (True, False)
        }
        return load._report(streams, before, after, labels, observer, 100, 100, 0.03, 2)

    def test_strict_duplex_checks_each_direction_and_includes_reader_cpu(self):
        report = self.report()
        self.assertTrue(report["complete"])
        self.assertEqual(report["mbps"], 200)
        self.assertEqual(report["directions"]["up"]["mbps"], 100)
        self.assertEqual(report["directions"]["down"]["mbps"], 100)
        self.assertEqual(report["reader_packets"], (200, 0))
        self.assertEqual(report["cpu_seconds"], 0.13)
        for failure in (dict(elapsed=0.001), dict(received=99), dict(missed=1), dict(drops=1)):
            with self.subTest(failure=failure):
                self.assertFalse(self.report(**failure)["complete"])

    def test_kernel_and_rtp_mismatches_are_errors_even_without_strict(self):
        for kernel, rtp in ((9900, 5000), (10000, 3000), (10000, 5100)):
            with self.subTest(kernel=kernel, rtp=rtp), self.assertRaises(RuntimeError):
                load._check_stream(
                    100, 100, 100, kernel, Counter(proto_rtp=rtp, unknown_udp=10000 - rtp)
                )
