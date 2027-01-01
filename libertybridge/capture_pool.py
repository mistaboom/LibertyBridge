"""Client-affine packet readers with a single monitor and ledger connection.

Children inherit the offline policy index and one pair of queues each. Only
configuration and bounded aggregate observations cross the pipes. Packets
and per-connection evidence stay with the reader that inspected them.
"""

import math
import multiprocessing
import signal
import time
from collections import Counter, OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass

from .observe import CaptureState, Observer, _MAX_FLOWS
from .packet_fanout import Fanout
from .packet_ring import DEFAULT_RING_MIB
from .reader_placement import PLACEMENTS, spread

MAX_READERS = 16


@dataclass(slots=True)
class Report:
    intervals: tuple
    peers: dict
    attachments: set | None
    drops: int
    packets: int
    unsupported: dict
    samples: Counter
    cpu_seconds: float


def _reader(pipe, others, sources, position, index):
    """Forked by the single-threaded monitor outside any database transaction."""
    # Let the supervisor collect the final interval on a normal systemd stop.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    for other in others:
        other.close()
    source = sources[position]
    for other in sources:
        if other is not source:
            other.close()
    try:
        _serve(pipe, source, index)
    except (EOFError, BrokenPipeError, ConnectionResetError):
        # The supervisor closed its end of the private socket.
        return
    finally:
        source.close()
        pipe.close()


def _serve(pipe, source, index):
    pending = ()
    attachments = set()
    complete = True
    while True:
        networks, watched, deadline, clear, configured, samples, changed = pipe.recv()
        if clear:
            # A patrol change invalidates everything gathered during the write.
            source.clear_hints()
            pending, attachments, complete = (), set(), True
        if configured is not None:
            index.refresh(configured)
        source.watch_attachments(watched, changed)
        source._samples_left = max(0, samples - source._frame_samples.total())
        # Require a real socket poll, even after a slow policy refresh.
        intervals = source.poll_billing(networks, max(0.01, deadline - time.monotonic()))
        complete &= source.watch_macs == watched
        # A reused MAC may now belong to a different registration. Require
        # fresh LAN traffic before confirming a new owner or an approval.
        attachments = {a for a in attachments if a[1] in watched and a[1] not in changed}
        attachments.update(source.attachments)
        pipe.send(
            Report(
                pending + intervals,
                source.peer_snapshot(),
                attachments if complete else None,
                source.drops,
                source.packets,
                source.unsupported_reasons,
                source._frame_samples,
                time.process_time(),
            )
        )
        source._frame_samples.clear()
        # Keep scanning under the last confirmed settings while SQLite or
        # interface checks take time. One bounded batch, no backlog of jobs.
        pending = source.poll_billing(networks, 15, wake=pipe)
        for batch in pending:
            batch.prefetched = True
        if not pipe.poll():
            raise TimeoutError("Inspection supervisor stopped responding")
        attachments = source.attachments.copy()
        complete = source.watch_macs == watched


@contextmanager
def _deadline(timeout):
    """Bound even a blocked send or a partially written report on Linux.

    The monitor is single threaded and owns its process timer. Reader
    processes are started before arming it. Do not replace another timer.
    """

    def expired(*_):
        raise TimeoutError("An inspection reader missed its reporting deadline")

    if signal.getitimer(signal.ITIMER_REAL)[0]:
        raise RuntimeError("Monitor timer already in use")
    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, timeout)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class ParallelObserver(CaptureState):
    """Same poll contract as Observer. Never publish a partial capture heartbeat.

    placement="scheduler" preserves inherited scheduling. With "spread", try
    to distribute multiple readers across disjoint groups of eligible cores.
    reader_cpus contains the applied masks in queue order, empty by default.
    """

    def __init__(
        self,
        count,
        interface,
        portal_ip,
        router,
        local_macs=(),
        *,
        index=None,
        placement="scheduler",
        ring_mib=DEFAULT_RING_MIB,
    ):
        if type(count) is not int or not 1 <= count <= MAX_READERS:
            raise ValueError(f"Expected 1 to {MAX_READERS} packet readers")
        if placement not in PLACEMENTS:
            raise ValueError(f"Expected inspection placement in {PLACEMENTS}")
        super().__init__()
        self._children = []
        self._pipes = []
        self._clear = False
        self._configured = None
        self.cpu_seconds = 0.0
        self.reader_packets = ()
        self.reader_cpus = ()
        ctx = multiprocessing.get_context("fork")
        fanout = Fanout(count) if count > 1 else None
        sources = []
        try:
            for _ in range(count):
                sources.append(
                    Observer(
                        interface,
                        portal_ip,
                        router,
                        local_macs,
                        buffered=True,
                        fanout=fanout,
                        ring_mib=ring_mib,
                        policy_match=index.match if index is not None else None,
                    )
                )
            for position in range(count):
                parent, child = ctx.Pipe()
                self._pipes.append(parent)
                process = ctx.Process(
                    target=_reader,
                    args=(child, self._pipes, sources, position, index),
                    name=f"inspection-{position}",
                    daemon=True,
                )
                try:
                    process.start()
                    self._children.append(process)
                finally:
                    child.close()
            if fanout is not None:
                if placement == "spread":
                    self.reader_cpus = spread([child.pid for child in self._children])
                fanout.start()
        except BaseException:
            self.close()
            raise
        finally:
            # The mappings remain open in their respective readers.
            for source in sources:
                source.close()

    def close(self):
        for pipe in self._pipes:
            pipe.close()
        deadline = time.monotonic() + 2
        for child in self._children:
            child.join(max(0, deadline - time.monotonic()))
            if child.is_alive():
                child.kill()
                child.join()
            child.close()
        self._children.clear()
        self._pipes.clear()

    def clear_hints(self):
        self._peers.clear()
        self.attachments.clear()
        self._clear = True

    def refresh(self, configured):
        self._configured = configured

    def poll_billing(self, networks, timeout, *, changed=frozenset()):
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Expected a positive finite reporting interval")
        deadline = time.monotonic() + timeout
        request = (
            networks,
            self.watch_macs,
            deadline,
            self._clear,
            self._configured,
            self._samples_left,
            changed,
        )
        with _deadline(timeout + 3):
            for pipe in self._pipes:
                pipe.send(request)
            reports = [pipe.recv() for pipe in self._pipes]
        self._clear = False
        self._configured = None
        return self._combine(reports)

    def _combine(self, reports):
        # Every attachment belongs to a single reader. Preserve the kernel
        # timestamps of each batch, including late packets around a reset.
        self.reader_packets = tuple(report.packets for report in reports)
        self.packets = sum(self.reader_packets)
        self.drops = sum(report.drops for report in reports)
        self.cpu_seconds = sum(report.cpu_seconds for report in reports)
        self.unsupported_reasons = Counter()
        peers = {}
        self.attachments.clear()
        complete = True
        intervals = []
        for report in reports:
            intervals.extend(report.intervals)
            self.unsupported_reasons.update(report.unsupported)
            for detail, count in report.samples.items():
                if not self._samples_left:
                    break
                accepted = min(self._samples_left, count)
                self._frame_samples[detail] += accepted
                self._samples_left -= accepted
            if report.attachments is None:
                complete = False
            else:
                self.attachments.update(report.attachments)
            # Even an ambiguous endpoint must be included in the collision check.
            if not peers.keys().isdisjoint(report.peers):
                raise RuntimeError("Conflicting peer across inspection queues")
            peers.update(report.peers)
        if not complete or len(self.attachments) > _MAX_FLOWS:
            self.attachments.clear()
        recent = sorted(peers.items(), key=lambda item: item[1][0])[-_MAX_FLOWS:]
        self._peers = OrderedDict(recent)
        return tuple(sorted(intervals, key=lambda batch: batch.stamp))
