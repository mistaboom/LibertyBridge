"""Offline report aggregation and failure handling for parallel inspection."""

import signal
import time
import unittest
from collections import Counter
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock, patch

from libertybridge import capture_pool, observe, packet_fanout, policy_index, policies, providers

DEVICE = 4, "02:00:00:00:01:02", "192.0.2.9"
PEER = DEVICE[2], 8443
STAMP = datetime(2026, 1, 1, tzinfo=UTC)


def report(stamp=STAMP, **overrides):
    return capture_pool.Report(
        **(
            dict(
                intervals=(observe.Interval(stamp),),
                peers={},
                attachments=set(),
                drops=1,
                packets=50,
                unsupported={"short_header": 9},
                samples=Counter(short_header=9),
                cpu_seconds=0.5,
            )
            | overrides
        )
    )


class PoolTests(unittest.TestCase):
    def setUp(self):
        self.pool = capture_pool.ParallelObserver.__new__(capture_pool.ParallelObserver)
        observe.CaptureState.__init__(self.pool)
        self.pool._pipes = [Mock(), Mock()]
        self.pool._clear = False
        self.pool._configured = None

    def test_keep_capture_times_global_sample_limit_and_cumulative_counts(self):
        earlier = STAMP - timedelta(microseconds=1)
        reports = [report(peers={PEER: (75, DEVICE[:2])}), report(earlier, attachments={DEVICE})]
        batches = self.pool._combine(reports)
        self.assertEqual([batch.stamp for batch in batches], [earlier, STAMP])
        self.assertEqual(self.pool.attachments, {DEVICE})
        with patch.object(observe.time, "monotonic", return_value=80):
            self.assertEqual(self.pool.peers(), {PEER: DEVICE[:2]})
            self.assertFalse(self.pool.peers(max_age=4))
        self.assertEqual(self.pool.packets, 100)
        self.assertEqual(self.pool.cpu_seconds, 1)
        self.assertEqual(self.pool.take_frame_details(), "sampled=16/18 | short_header copies=16")
        self.pool._combine([report(samples=Counter()), report(samples=Counter())])
        self.assertEqual(self.pool.drops, 2)
        self.assertEqual(self.pool.unsupported, 18)
        self.assertFalse(self.pool.take_frame_details())

    def test_incomplete_or_ambiguous_evidence_cannot_create_a_link(self):
        self.pool._combine([report(attachments={DEVICE}), report(attachments=None)])
        self.assertEqual(self.pool.attachments, set())
        with self.assertRaises(RuntimeError):
            self.pool._combine(
                [
                    report(peers={PEER: (75, None)}),
                    report(peers={PEER: (80, DEVICE[:2])}),
                ]
            )

    def test_every_reader_must_report_and_receive_patrol_and_policy_changes(self):
        self.pool._peers[PEER] = (75, DEVICE[:2])
        self.pool.clear_hints()
        self.assertFalse(self.pool._peers)
        self.pool.refresh([])
        for pipe in self.pool._pipes:
            pipe.recv.return_value = report()
        self.pool._pipes[-1].recv.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.pool.poll_billing((), 0.1)
        for pipe in self.pool._pipes:
            self.assertEqual(pipe.send.call_args.args[0][3:5], (True, []))
        self.assertEqual(self.pool.packets, 0)

    def test_reader_keeps_inspecting_during_commits_and_forgets_prior_patrol(self):
        pipe, source, index = Mock(), Mock(), Mock()
        watched = frozenset({DEVICE[1]})
        source.watch_macs = watched
        source.attachments = {DEVICE}
        source._frame_samples = Counter()
        pipe.poll.return_value = True
        # Simulate a late schedule, a policy refresh and a patrol boundary.
        pipe.recv.side_effect = [
            ((), watched, 0, False, None, 16, set()),
            ((), watched, 0, False, [], 16, watched),
            ((), watched, 0, True, None, 16, set()),
            EOFError,
        ]
        batches = [observe.Interval(STAMP) for _ in range(6)]

        def poll(*args, **kwargs):
            source.attachments = {DEVICE} if "wake" in kwargs else set()
            return (batches[source.poll_billing.call_count - 1],)

        source.poll_billing.side_effect = poll
        with self.assertRaises(EOFError):
            capture_pool._serve(pipe, source, index)
        reports = [call.args[0] for call in pipe.send.call_args_list]
        self.assertEqual([len(r.intervals) for r in reports], [1, 2, 1])
        self.assertEqual([i.prefetched for i in reports[1].intervals], [True, False])
        self.assertIs(reports[-1].intervals[0], batches[4])
        self.assertFalse(reports[1].attachments)
        self.assertFalse(reports[2].attachments)
        self.assertEqual(source.poll_billing.call_count, 6)
        self.assertEqual(source.watch_attachments.call_args_list[1].args, (watched, watched))
        for active, waiting in zip(
            source.poll_billing.call_args_list[::2], source.poll_billing.call_args_list[1::2]
        ):
            self.assertGreater(active.args[1], 0)
            self.assertIs(waiting.kwargs["wake"], pipe)
        index.refresh.assert_called_once_with([])
        source.clear_hints.assert_called_once_with()

    def test_report_deadline_interrupts_a_stalled_transfer_and_restores_handler(self):
        handler = signal.getsignal(signal.SIGALRM)
        with self.assertRaises(TimeoutError), capture_pool._deadline(0.02):
            time.sleep(1)
        self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

    def test_invalid_group_never_starts(self):
        for count in (-1, True, 0, 17):
            with self.assertRaises(ValueError):
                capture_pool.ParallelObserver(count, "lan", None, "router")
        group = packet_fanout.Fanout(2)
        with self.assertRaises(RuntimeError):
            group.start()
        with self.assertRaises(ValueError):
            capture_pool.ParallelObserver(2, "lan", None, "router", placement="invalid")

    def test_only_explicit_multi_reader_spread_touches_affinity(self):
        context = self.enterContext(patch.object(capture_pool.multiprocessing, "get_context"))
        ctx = context.return_value
        ctx.Pipe.side_effect = lambda: (Mock(), Mock())
        ctx.Process.side_effect = [Mock(pid=i) for i in range(10, 15)]
        self.enterContext(patch.object(capture_pool, "Observer"))
        self.enterContext(patch.object(capture_pool, "Fanout"))
        spread = self.enterContext(patch.object(capture_pool, "spread", return_value=((2,), (3,))))
        for count, options in ((2, {}), (1, {"placement": "spread"})):
            pool = capture_pool.ParallelObserver(count, "lan", None, "router", **options)
            self.assertEqual(pool.reader_cpus, ())
            pool.close()
        spread.assert_not_called()
        pool = capture_pool.ParallelObserver(2, "lan", None, "router", placement="spread")
        spread.assert_called_once_with([13, 14])
        self.assertEqual(pool.reader_cpus, ((2,), (3,)))
        pool.close()


class MappingTests(unittest.TestCase):
    def test_avoid_repeated_origin_searches_without_freezing_protocol(self):
        from ipaddress import ip_address

        peer = ip_address("198.51.100.1")
        endpoints = observe._resolver((), None, set())(
            DEVICE[0],
            bytes.fromhex(DEVICE[1].replace(":", "")),
            ip_address(DEVICE[2]).packed,
            peer.packed,
        )
        with patch.object(providers, "lookup", return_value="unknown") as lookup:
            for _ in range(100):
                for label, protocol, expected in (
                    ("proto_rtp", 17, "proto_rtp"),
                    ("unknown", 17, "unknown_udp"),
                    ("unknown", 6, "unknown_tcp"),
                ):
                    self.assertEqual(endpoints.bucket(label, protocol), (*DEVICE, expected))
            self.assertEqual(lookup.call_count, 3)

    def test_rule_votes_reused_within_edition_and_reset_on_refresh(self):
        rule = dict(policies.blank(), name="Example", manual="example.org", rule="any")
        index = policy_index.Index([rule])
        with patch.object(policy_index, "_contains", wraps=policy_index._contains) as check:
            self.assertEqual(index.match(b"example.org")[1], "example.org")
            self.assertEqual(index.match(b"EXAMPLE.org.")[1], "example.org")
            self.assertEqual(check.call_count, 1)
            index.refresh([dict(rule, manual="other.org")])
            self.assertEqual(index.match(b"example.org"), ("unknown", ""))
            self.assertEqual(check.call_count, 2)
