"""Synthetic benchmark summaries. No sockets or kernel changes."""

import contextlib
import io
import unittest
from collections import Counter
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tools import classifier_load as load


def endpoint(output):
    return Mock(returncode=0, communicate=Mock(return_value=(str(output), None)))


class ClassifierLoadTests(unittest.TestCase):
    def test_receiver_selection_and_actual_fallback_are_distinct(self):
        self.assertEqual(load.options([]).receiver, "auto")
        self.assertEqual(load.options(["--receiver", "single"]).receiver, "single")
        for ready, expected in (
            ("ready single", "single"),
            ("ready recvmmsg", "recvmmsg"),
            ("ready pooled", "pooled"),
        ):
            sink = Mock()
            sink.stdout.readline.return_value = ready + "\n"
            with (
                patch.object(load, "_endpoint", return_value=sink),
                patch.object(load.select, "select", return_value=([sink.stdout], [], [])),
            ):
                self.assertEqual(load.receiver(Mock(), True), (sink, expected))
        self.assertEqual(self.report()["receiver_modes"], ["single"])

    def test_isolated_receiver_errors_use_the_correct_namespace_and_column(self):
        lab = SimpleNamespace(nodes={"lan": ("lan",), "router": ("router",)})
        rows = {
            "lan": "Udp: InErrors RcvbufErrors NoPorts\nUdp: 15 12 0\n",
            "router": "Udp: NoPorts RcvbufErrors\nUdp: 4 3\n",
        }
        with patch.object(load, "run", side_effect=lambda node, *_: Mock(stdout=rows[node])):
            self.assertEqual(load._receive_errors(lab, "duplex"), {"up": 3, "down": 12})
            self.assertEqual(load._receive_errors(lab, "down"), {"down": 12})
            rows["router"] = "Udp: NoPorts\nUdp: 0\n"
            self.assertEqual(load._receive_errors(lab, "up"), {})

    def test_spread_is_explicit_and_independent_of_strict_checks(self):
        defaults = load.options([])
        self.assertEqual(
            (defaults.readers, defaults.placement, defaults.strict), (1, "scheduler", False)
        )
        trial = load.options(["--readers", "3", "--placement", "spread", "--strict"])
        self.assertEqual((trial.readers, trial.placement, trial.strict), (3, "spread", True))

    def report(self, *, elapsed=0.0008, received=100, missed=0, drops=0, forwarding_only=False):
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
        if forwarding_only:
            observer = None
            labels = {key: Counter() for key in labels}
        return load._report(streams, before, after, labels, observer, 100, 100, 0.03, 2)

    def test_forwarding_is_diagnostic_even_with_perfect_rate_and_delivery(self):
        self.assertTrue(load.options(["--forwarding-only"]).forwarding_only)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.options(["--forwarding-only", "--strict"])
        report = self.report(forwarding_only=True)
        self.assertTrue(report["at_rate"] and report["delivery_complete"])
        self.assertFalse(report["inspection_complete"])
        self.assertFalse(report["complete"])
        self.assertEqual((report["readers"], report["kernel_bytes"]), (0, 20000))
        self.assertIsNone(report["drops"])

    def test_distinguish_rate_delivery_and_inspection_failures(self):
        for args, failed in (
            (dict(elapsed=0.001), "at_rate"),
            (dict(received=99), "delivery_complete"),
            (dict(missed=1), "inspection_complete"),
            (dict(drops=1), "inspection_complete"),
        ):
            report = self.report(**args)
            for name in ("at_rate", "delivery_complete", "inspection_complete"):
                self.assertEqual(report[name], name != failed)
            self.assertFalse(report["complete"])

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
