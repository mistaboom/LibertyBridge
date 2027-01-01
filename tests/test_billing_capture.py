"""Synthetic TPACKET_V3 blocks and a temporary meter ledger. No network access."""

import socket
import struct
import unittest
from collections import Counter
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

from isolated_state import writable_database
from test_dns_hints import PEER, message, rr
from test_live_meter import DEVICE, SERVER
from test_observe import hello, packet, udp

from libertybridge import (
    billing,
    kernel_counters,
    kernel_meter,
    live_meter,
    observe,
    pace,
    packet_ring,
    state,
    traffic,
)

GUEST = (7, "00:00:00:00:00:05", "10.0.0.5")


def block(name, frames):
    """Build a retired ring block using the kernel header layout, in memory."""
    ring = packet_ring.PacketRing.__new__(packet_ring.PacketRing)
    ring.interface, ring.index, ring.egress_only = name, 0, name == "router"
    ring.blocks = 2
    ring.queue = bytearray(128 * 1024)
    offset = 64
    for second, nanos, frame in frames:
        step = (80 + len(frame) + 15) & ~15
        struct.pack_into(
            "=6IH", ring.queue, offset, step, second, nanos, len(frame), len(frame), 0, 80
        )
        ring.queue[offset + 58] = socket.PACKET_OUTGOING
        ring.queue[offset + 80 : offset + 80 + len(frame)] = frame
        offset += step
    struct.pack_into("=4I", ring.queue, 8, 1, len(frames), 64, offset)
    return ring


def capture(lan, router):
    with patch.object(observe.socket, "socket", side_effect=lambda *_: MagicMock()):
        source = observe.Observer("lan", portal_ip="10.0.0.1", router="router")
    for sock, side, data in zip(source._sockets, ("lan", "router"), (lan, router)):
        sock.getsockopt.return_value = bytes(8)
        ring = block(side, data)
        ring.blocks = 1
        source._rings[sock] = ring
    with patch.object(observe.time, "monotonic", return_value=1) as clock:

        def ready(*_):
            clock.return_value = 3
            return source._sockets, [], []

        with patch.object(observe.select, "select", side_effect=ready):
            return source.poll_billing((), 1)


def frame(attachment, down, extra=0):
    vlan, mac, address = attachment
    return packet(vlan=vlan, mac=mac, client=address, reply=down, data=bytes(extra))[0]


class RingRecoveryTests(unittest.TestCase):
    def setUp(self):
        with patch.object(observe.socket, "socket", side_effect=lambda *_: MagicMock()):
            self.source = observe.Observer("lan", portal_ip="10.0.0.1", router="router")
        self.addCleanup(self.source.close)
        self.addCleanup(self.source._rings.clear)
        for sock in self.source._sockets:
            sock.getsockopt.return_value = bytes(8)

    def install(self, name, sock, down):
        # Simulate an overrun at the end of the ring with two retired blocks
        # spanning the wrap. The middle block is still owned by the kernel.
        first = block(name, [(61, 0, frame(DEVICE, down))])
        last = block(name, [(59, 0, frame(DEVICE, down))])
        first.queue.extend(bytes(len(first.queue)) + last.queue)
        first.index, first.blocks = 2, 3
        self.source._rings[sock] = first
        return first

    def test_retired_blocks_drain_without_socket_notification(self):
        lan, router = self.source._sockets
        rings = self.install("lan", lan, True), self.install("router", router, False)
        lan.getsockopt.return_value = struct.pack("=II", 9, 5)
        with patch.object(observe.time, "monotonic", return_value=1) as clock:

            def idle(*_):
                clock.return_value = 3
                return [], [], []

            with patch.object(observe.select, "select", side_effect=idle) as wait:
                batches = self.source.poll_billing((), 1)
                wait.assert_called_once()
        self.assertEqual([b.stamp.minute for b in batches], [0, 1])
        for batch in batches:
            self.assertEqual(list(batch.readings.values()), [[40, 40]])
        self.assertEqual((self.source.packets, self.source.drops), (4, 5))
        for ring in rings:
            self.assertEqual(ring.index, 1)
            self.assertFalse(ring.ready())

    def test_supervisor_interrupt_preserves_backlog(self):
        sock = self.source._sockets[0]
        ring = self.install("lan", sock, True)
        wake = object()
        with patch.object(observe.select, "select", return_value=([wake], [], [])) as wait:
            self.assertEqual(self.source.poll_billing((), 30, wake=wake), ())
            wait.assert_called_once_with([wake], [], [], 0)
        self.assertEqual(self.source.packets, 0)
        self.assertTrue(ring.ready())

    def test_overrun_gap_and_wrap_leave_kernel_blocks_untouched(self):
        sock = self.source._sockets[0]
        ring = self.install("lan", sock, True)
        ring.index = 1
        offset = len(ring.queue) // 3
        inactive = bytes(ring.queue[offset : 2 * offset])
        with patch.object(observe.select, "select", return_value=([], [], [])):
            self.source.poll_billing((), 0.01)
        self.assertEqual(self.source.packets, 2)
        self.assertEqual(ring.index, 1)
        self.assertFalse(ring.ready())
        self.assertEqual(ring.queue[offset : 2 * offset], inactive)

    def test_signalled_gap_after_wait_resumes_at_first_owned_block(self):
        sock = self.source._sockets[0]
        ring = self.install("lan", sock, True)
        ring.index = 1
        with patch.object(observe.select, "select", return_value=([sock], [], [])):
            self.assertEqual(self.source._ready([sock], None, 1, []), [sock])
        self.assertEqual(ring.index, 2)
        self.assertTrue(ring.ready())

    def test_second_gap_while_other_port_stays_busy(self):
        lan, router = self.source._sockets
        first = self.install("lan", lan, True)
        second = self.install("router", router, False)
        first.index = 1
        with patch.object(observe.select, "select") as wait:
            self.assertEqual(
                self.source._ready([lan, router], None, 1, [lan, router]), [lan, router]
            )
            wait.assert_not_called()
        self.assertEqual((first.index, second.index), (2, 2))

    def test_old_ingress_cannot_refresh_identity_or_hide_a_fresh_copy(self):
        sock = self.source._sockets[0]
        tagged = dict(vlan=DEVICE[0], mac=DEVICE[1], client=DEVICE[2])
        portal = packet(remote="10.0.0.1", **tagged)[0]
        internet = packet(**tagged)[0]
        watched = frozenset({DEVICE[1]})
        with patch.object(observe.time, "monotonic", return_value=120):
            self.source.watch_attachments(watched, watched)

        def deliver(frames, wall=121, monotonic=121):
            ring = block("lan", frames)
            ring.blocks = 1
            offset = 64
            for _ in frames:
                ring.queue[offset + 58] = socket.PACKET_OTHERHOST
                offset += struct.unpack_from("=I", ring.queue, offset)[0]
            self.source._rings[sock] = ring
            with (
                patch.object(observe.time, "time_ns", return_value=wall * 1_000_000_000),
                patch.object(observe.time, "monotonic", return_value=monotonic) as clock,
                patch.object(observe.select, "select") as wait,
            ):

                def idle(*_):
                    clock.return_value += 1
                    return [], [], []

                wait.side_effect = idle
                self.source.poll_billing((), 0.001)

        deliver([(56, 0, portal), (119, 0, internet), (123, 0, internet)])
        self.assertFalse(self.source.attachments)
        self.assertFalse(self.source.peers())
        deliver([(119, 0, internet), (120, 1, internet), (120, 2, portal)])
        self.assertEqual(self.source.attachments, {DEVICE})
        with patch.object(observe.time, "monotonic", return_value=121):
            self.assertTrue(self.source.peers(max_age=4))
            self.assertFalse(self.source.peers(max_age=0.5))
        # A patrol reset followed by a backwards clock correction must
        # reject queued evidence yet still admit new traffic.
        with patch.object(observe.time, "monotonic", return_value=122):
            self.source.clear_hints()
        deliver([(58, 0, portal)], wall=60, monotonic=123)
        self.assertFalse(self.source.attachments)
        self.assertFalse(self.source.peer_snapshot())
        deliver([(60, 0, portal)], wall=60, monotonic=123)
        self.assertEqual(self.source.attachments, {DEVICE})
        with patch.object(observe.time, "monotonic", return_value=124):
            self.assertTrue(self.source.peers(max_age=4))
        self.assertEqual(self.source.packets, 0)


class CaptureBillingTests(unittest.TestCase):
    def setUp(self):
        self.db = writable_database(self)
        self.db.execute("INSERT INTO policy VALUES(1,'network','10.0.0.0/24','Lab')")
        self.db.execute("INSERT INTO policy VALUES(2,'infrastructure',?,'Server')", (SERVER[1],))
        self.db.execute("""INSERT INTO people(id,full_name,name_key,first_name,last_name)
                        VALUES(1,'Test User','test user','Test','User')""")
        stamp = datetime(2023, 1, 1, tzinfo=UTC).isoformat()
        self.db.execute(
            """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,
                        created,status,approved_at,quota_mode,custom_bytes,first_name,last_name)
                        VALUES(1,1,1,'test','Test User','test user',?,'active',?,'custom',100,'Test','User')""",
            (stamp, stamp),
        )
        self.db.execute("INSERT INTO acceptance VALUES(1,1,?,'typed','Test User',NULL)", (stamp,))
        self.db.execute(
            "INSERT INTO devices(id,account,browser_key,name,last_login) VALUES(1,1,'test','Lab',?)",
            (stamp,),
        )
        self.db.execute("INSERT INTO traffic_links VALUES(1,?,?,?)", DEVICE)
        self.policy = traffic.policy(self.db)
        self.owners = traffic.bindings(self.db, state.config(self.db), *self.policy)
        self.windows(billing.Plan())

    def windows(self, plan):
        previous, self.cutoff = billing.cycle_bounds(plan, datetime(2024, 12, 5, tzinfo=UTC))
        _, end = billing.cycle_bounds(plan, self.cutoff)
        settings = dict(state.config(self.db), plan=plan)
        self.old = dict(
            settings,
            start=previous.isoformat(),
            end=self.cutoff.isoformat(),
            as_of=self.cutoff - timedelta(microseconds=1),
        )
        self.new = dict(
            settings,
            start=self.cutoff.isoformat(),
            end=end.isoformat(),
            as_of=self.cutoff + timedelta(seconds=3),
        )
        self.previous = kernel_counters.Snapshot("a" * 32, previous, {})
        self.current = kernel_counters.Snapshot("b" * 32, self.cutoff, {})
        kernel_meter.clear(self.db)
        kernel_meter.commit(self.db, self.old, (self.previous, self.current), *self.policy)

    def save(self, intervals, *, previous=None, current=None, same_patrol=True):
        """Supply cumulative counter snapshots independently of sampled packet evidence."""
        if previous is not None:
            self.previous = kernel_counters.Snapshot(
                self.previous.generation, self.previous.start, previous
            )
        if current is not None:
            self.current = kernel_counters.Snapshot(
                self.current.generation, self.current.start, current
            )
        live_meter.record_evidence(
            self.db,
            self.new,
            intervals,
            *self.policy,
            self.owners,
            policy_match=lambda name: ("adult", name.decode()),
            same_patrol=same_patrol,
        )
        kernel_meter.commit(self.db, self.new, (self.previous, self.current), *self.policy)

    def test_both_rings_split_at_nanosecond_in_either_delivery_order(self):
        second = int(self.cutoff.timestamp())
        intervals = capture(
            [
                (second - 1, 999_999_999, frame(DEVICE, True, 61)),
                (second, 0, frame(DEVICE, True, 2)),
            ],
            [(second - 1, 0, frame(DEVICE, False, 3)), (second, 40, frame(DEVICE, False, 4))],
        )
        # The first frame of the preceding minute is the earlier upload.
        self.assertEqual(
            [i.stamp for i in intervals], [self.cutoff - timedelta(seconds=1), self.cutoff]
        )
        self.assertEqual(intervals[0].readings[(*DEVICE, "unknown_tcp")], [43, 101])
        self.assertEqual(intervals[1].readings[(*DEVICE, "unknown_tcp")], [44, 42])
        (last,) = capture([(second - 1, 999_999_999, frame(DEVICE, True))], [])
        self.assertEqual(last.stamp, self.old["as_of"])
        self.save(intervals, previous={DEVICE: (43, 101)}, current={DEVICE: (44, 42)})
        self.assertEqual(state.totals(self.db, self.old, 1), {"up": 43, "down": 101})
        self.assertEqual(state.totals(self.db, self.new, 1), {"up": 44, "down": 42})
        self.assertFalse(list(traffic.allowed(self.db, self.old, *self.policy)))
        self.assertEqual(list(traffic.allowed(self.db, self.new, *self.policy)), [DEVICE])

    def test_delayed_writer_and_custom_non_hour_boundary(self):
        self.windows(billing.Plan(day=15, hour=7, minute=43, zone="Asia/Kathmandu"))
        second = int(self.cutoff.timestamp())
        self.assertNotEqual(self.cutoff.minute, 0)
        self.save(
            capture([(second - 1, 500, frame(DEVICE, True, 100))], []), previous={DEVICE: (0, 140)}
        )
        self.assertEqual(traffic.status(self.db, self.old, totals=True)["observed"], 140)
        self.assertEqual(traffic.status(self.db, self.new, totals=True)["observed"], 0)
        self.assertEqual(list(traffic.allowed(self.db, self.new, *self.policy)), [DEVICE])

    def test_classification_after_reset_cannot_move_earlier_stream_bytes(self):
        second = int(self.cutoff.timestamp())
        syn = packet(flags=2)[0]
        data = hello()
        followup = packet(seq=2, data=data)[0]
        old, new = capture([], [(second - 1, 0, syn), (second, 0, followup)])
        self.assertEqual(list(old.readings.values()), [[40, 0]])
        self.assertNotEqual(next(iter(old.readings))[-1], "youtube")
        self.assertEqual(list(new.readings.values()), [[40 + len(data), 0]])
        self.assertEqual(next(iter(new.readings))[-1], "youtube")

    def test_owner_change_during_write_cannot_inherit_prefetched_sites_or_alerts(self):
        def sample(domain, offset, *, prefetched):
            return observe.Interval(
                self.cutoff + timedelta(seconds=offset),
                {(*DEVICE, "site"): (0, 10)},
                {(DEVICE, "adult", "tls", domain): 66_000},
                {(DEVICE, domain): (0, 10)},
                prefetched=prefetched,
            )

        prior = {DEVICE: (1, {"account": 2, "person": 2})}
        live_meter.record_evidence(
            self.db,
            self.new,
            (sample("example.com", 1, prefetched=True), sample("example.org", 2, prefetched=False)),
            *self.policy,
            self.owners,
            prior_owners=prior,
            policy_match=lambda name: ("adult", name.decode()),
            same_patrol=True,
        )
        self.assertEqual(
            dict(self.db.execute("SELECT site,account FROM policy_events")),
            {"example.com": None, "example.org": 1},
        )
        self.assertEqual(
            dict(self.db.execute("SELECT domain,device FROM site_estimates")), {"example.org": 1}
        )
        self.assertEqual(
            self.db.execute("SELECT sum(downloaded) FROM service_estimates").fetchone()[0], 20
        )

    def test_previous_cycle_delivery_preserves_current_indexes_and_site_detail(self):
        old = self.cutoff - timedelta(seconds=1)
        key = (*DEVICE, "site")

        def interval(stamp, size, domain):
            return observe.Interval(
                stamp,
                {key: (0, size), (*GUEST, "unknown"): (size, 0), (*SERVER, "steam"): (size, size)},
                {(DEVICE, "adult", "tls", domain): 66_000},
                {(DEVICE, domain): (0, size)},
                Counter(matches=size),
            )

        self.save(
            (interval(self.cutoff, 6, "example.org"),),
            current={DEVICE: (0, 6), GUEST: (6, 0), SERVER: (6, 6)},
        )
        self.save(
            (interval(old, 7, "example.com"),),
            previous={DEVICE: (0, 7), GUEST: (7, 0), SERVER: (7, 7)},
        )
        self.save(())
        self.assertEqual(
            [tuple(r) for r in self.db.execute("SELECT domain,site_down FROM personal_sites")],
            [("example.org", 6)],
        )
        self.assertEqual(
            [tuple(r) for r in self.db.execute("SELECT uploaded FROM unassigned_hours")], [(6,)]
        )
        self.assertEqual(
            [r[0] for r in self.db.execute("SELECT site FROM policy_events ORDER BY first")],
            ["example.com", "example.org"],
        )
        for cfg, size in ((self.old, 7), (self.new, 6)):
            report = pace.report(self.db, cfg, now=cfg["as_of"], sample=False)
            info = traffic.status(self.db, cfg, totals=True)
            self.assertEqual(info["detection"]["matches"], size)
            self.assertEqual(
                (report.crew, report.unassigned, report.infrastructure), (size, size, size * 2)
            )
            self.assertEqual(report.used, info["observed"])

    def test_interleaved_rings_match_only_questions_captured_before_the_answer(self):
        second = int(self.cutoff.timestamp())
        resolver = "10.0.0.53"
        question = udp(False, 53, resolver, message())[0]
        answer = udp(True, 53, resolver, message(reply=True, answers=[rr(PEER.packed)]))[0]
        data = udp(True, 443, str(PEER), bytes(50))[0]
        # Both rings are ready. LAN starts earlier and includes the reply.
        # Reading one whole ring before the other would miss this match.
        received = [(second, 1, data), (second, 3, answer), (second, 4, data)]
        (matched,) = capture(received, [(second, 2, question)])
        self.assertEqual(matched.diagnostics["matches"], 1)
        self.assertEqual(
            {key[-1]: pair for key, pair in matched.readings.items()},
            {"unknown_udp": [0, 78], "instagram": [0, 78]},
        )
        (unmatched,) = capture(received, [(second, 5, question)])
        self.assertEqual(unmatched.diagnostics["matches"], 0)
        self.assertEqual(list(unmatched.readings.values()), [[0, 156]])

    def test_dns_diagnostics_follow_capture_minute(self):
        second = int(self.cutoff.timestamp())
        query = udp(False, 53, "10.0.0.53", message())[0]
        intervals = capture([], [(second - 1, 0, query), (second, 0, query), (second, 1, query)])
        self.save(intervals)
        for cfg, count in ((self.old, 1), (self.new, 2)):
            info = traffic.status(self.db, cfg, totals=True)
            self.assertEqual(info["detection"]["queries"], count)
            self.assertEqual(info["observed"], 0)

    def test_no_personal_details_after_patrol_change(self):
        batch = observe.Interval(
            self.cutoff,
            {(*DEVICE, "site"): (0, 30)},
            {(DEVICE, "adult", "tls", "old.example"): 66_000},
            {(DEVICE, "old.example"): (0, 30)},
        )
        self.db.execute("UPDATE settings SET patrol=patrol+1")
        self.new["patrol"] += 1
        self.save((batch,), current={DEVICE: (0, 30)}, same_patrol=False)
        # A patrol transition preserves the vessel total and clears ownership.
        self.assertEqual(traffic.status(self.db, self.new, totals=True)["unassigned"], 30)
        self.save((), current={DEVICE: (0, 60)})
        self.assertEqual(traffic.status(self.db, self.new, totals=True)["unassigned"], 60)
        self.assertIsNone(self.db.execute("SELECT 1 FROM policy_events").fetchone())
        self.assertIsNone(self.db.execute("SELECT 1 FROM personal_sites").fetchone())

    def test_clock_correction_keeps_shared_totals_without_future_personal_charges(self):
        future = dict(self.new, as_of=self.new["as_of"] + timedelta(minutes=3))
        kernel_meter.commit(self.db, future, (self.previous, self.current), *self.policy)
        stamps = [self.new["as_of"] + timedelta(minutes=n) for n in (1, 2)]
        self.save(
            tuple(
                observe.Interval(t, {(*DEVICE, "site"): (1, 2), (*SERVER, "steam"): (3, 4)})
                for t in stamps
            ),
            current={DEVICE: (2, 4), SERVER: (6, 8)},
        )
        # A retired block carrying a different label can be older than the
        # first committed observation of the same hour.
        self.save(
            (observe.Interval(self.cutoff + timedelta(seconds=1), {(*SERVER, "youtube"): (1, 0)}),),
            current={DEVICE: (2, 4), SERVER: (7, 8)},
        )
        self.save(
            (observe.Interval(self.cutoff + timedelta(seconds=2), {(*SERVER, "steam"): (2, 0)}),),
            current={DEVICE: (2, 4), SERVER: (9, 8)},
        )
        report = pace.report(self.db, self.new, now=self.new["as_of"], sample=False)
        self.assertEqual((report.crew, report.unassigned, report.infrastructure), (0, 6, 17))
        self.assertEqual(traffic.status(self.db, self.new, totals=True)["observed"], report.used)

    def test_snapshot_bytes_are_authoritative_even_when_capture_is_missing_or_excessive(self):
        batch = observe.Interval(self.cutoff, {(*DEVICE, "steam"): (90, 910)})
        self.save((batch,))
        self.assertEqual(traffic.status(self.db, self.new, totals=True)["observed"], 0)
        self.save((), current={DEVICE: (1, 80)})
        self.save((batch,), current={DEVICE: (6, 94)})
        info = traffic.status(self.db, self.new, totals=True)
        self.assertEqual(
            {e.key: (e.up, e.down) for e in info["services"]},
            {"unknown": (1, 80), "steam": (5, 14)},
        )
        self.assertEqual(state.totals(self.db, self.new, 1), {"up": 6, "down": 94})
        self.assertFalse(list(traffic.allowed(self.db, self.new, *self.policy)))

    def test_detail_insert_failure_preserves_usage_and_never_reuses_failed_labels(self):
        # Exercise both a new usage row and an existing hourly anchor. Site
        # details can have been written before the service insert fails.
        batch = observe.Interval(
            self.cutoff,
            {(*DEVICE, "site"): (2, 30)},
            sites={(DEVICE, "example.org"): (2, 30)},
        )
        self.db.execute("""CREATE TEMP TRIGGER missing BEFORE INSERT ON service_usage
                           BEGIN SELECT RAISE(ABORT,'unavailable'); END""")
        for amount in (30, 60):
            with self.assertLogs(kernel_meter.LOG, "WARNING"):
                self.save((batch,), current={DEVICE: (amount // 15, amount)})
            self.assertEqual(
                state.totals(self.db, self.new, 1), {"up": amount // 15, "down": amount}
            )
            for table in ("service_usage", "service_estimates", "site_estimates", "personal_sites"):
                self.assertIsNone(self.db.execute(f"SELECT 1 FROM {table}").fetchone())
        self.db.execute("DROP TRIGGER missing")
        self.save((), current={DEVICE: (6, 90)})
        self.save((batch,), current={DEVICE: (8, 120)})
        self.save(())  # Retrying this checkpoint must not bill twice.
        info = traffic.status(self.db, self.new, totals=True)
        self.assertEqual((info["observed"], info["classified"]), (128, 32))
        self.assertEqual(state.totals(self.db, self.new, 1), {"up": 8, "down": 120})
        self.assertFalse(list(traffic.allowed(self.db, self.new, *self.policy)))

    def test_invalid_label_allocation_cannot_shift_or_erase_counter_bytes(self):
        for i, result in enumerate(
            ({}, {(*GUEST, "site"): (1, 3)}, {(*DEVICE, "steam"): (3, 1)}), 1
        ):
            with (
                patch.object(kernel_meter.service_estimates, "reconcile", return_value=result),
                self.assertLogs(kernel_meter.LOG, "WARNING"),
            ):
                self.save((), current={DEVICE: (i, 3 * i)})
        self.assertEqual(state.totals(self.db, self.new, 1), {"up": 3, "down": 9})
        self.assertEqual(traffic.status(self.db, self.new, totals=True)["unidentified"], 12)
