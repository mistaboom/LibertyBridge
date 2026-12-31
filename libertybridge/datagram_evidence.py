"""Short-lived, per-direction evidence from visible datagram headers.

Only a small number of counters per attachment and connection survive a
datagram. Detectors never need to save the frame, its contents or a port log.
"""

import struct
from collections import OrderedDict

# Leave space for several media sources and their control streams in both directions.
_MAX_STREAMS = 16
_MAX_FLOWS = 4096
_IDLE = 60
_TURN = struct.Struct("!HH")


def turn_channel(frame, start, end):
    """Return a TURN ChannelData envelope only for an exact or aligned size."""
    if end - start >= 4 and 64 <= frame[start] <= 79:  # RFC 8656 §12
        channel, size = _TURN.unpack_from(frame, start)
        remaining = end - start - 4
        if remaining == size or remaining == (size + 3) & ~3:
            return channel, size
    return None


class Evidence:
    """One bidirectional transport tuple. Each sequence belongs to just one side."""

    __slots__ = ("_streams", "down", "seen", "start", "state")

    def __init__(self):
        self.seen = 0
        self.down = False
        self.state = {}
        self._streams = None
        self.start = None

    def advance(self, label, stream_id, sequence, bits=32, required=3, gap=128):
        """Require distinct, advancing values. Ignore duplicates and modest reordering."""
        key = label, self.down, stream_id
        streams = self._streams
        if streams is None:
            streams = self._streams = {}
        old = streams.get(key)
        count, token = 1, None
        if old is not None:
            last, run, previous = old
            step = sequence - last
            if not 0 < step <= gap:
                modulus = 1 << bits
                step %= modulus
                if step == 0 or step >= modulus - gap:
                    return run >= required
            if step <= gap:
                count = run + 1 if run < required else required
                token = previous
            # Reinsert to maintain eviction order only when streams compete.
            # Updating a single stream in place also avoids growing its dict.
            if len(streams) > 1:
                del streams[key]
        elif len(streams) >= _MAX_STREAMS:
            del streams[next(iter(streams))]
        # An opaque token follows only this run, through its first confirmation.
        # A counter jump, reused identifier or a new direction starts afresh.
        if count == 1:
            token = object()
        if token is not None:
            self.start = label, token
        streams[key] = sequence, count, token if count < required else None
        return count >= required


class DatagramEvidence:
    """Bound detector state independently from the QUIC transfer cache."""

    def __init__(self, detectors, candidates=None, any_header_ports=(), *, recheck=None):
        self.detectors = detectors
        self.candidates = candidates
        self.recheck = recheck
        self.any_header_ports = any_header_ports
        self.flows = OrderedDict()

    def clear(self):
        self.flows.clear()

    def forget(self, key):
        self.flows.pop(key, None)

    def expire(self, now):
        while self.flows and now - next(iter(self.flows.values())).seen > _IDLE:
            self.flows.popitem(last=False)

    def detect(self, key, frame, start, end, server, down, now):
        """Return the detail and an optional token for provisional accounting."""
        flows = self.flows
        flow = flows.get(key) if flows else None
        # Remembered state can require a reset even for a nonmatching header.
        # Without a dedicated recheck index the full chain still runs.
        checks = self.recheck if flow is not None and flow.state else self.candidates
        if (
            checks is not None
            and server not in self.any_header_ports
            and 0 <= start < end <= len(frame)
        ):
            detectors = checks[frame[start]]
            if not detectors and flow is None:
                return "unknown", None
        else:
            detectors = self.detectors
        if flow is None or now - flow.seen > _IDLE:
            flow = flows[key] = Evidence()
            if len(flows) > _MAX_FLOWS:
                flows.popitem(last=False)
        flows.move_to_end(key)
        flow.seen = now
        flow.down = down
        flow.start = None
        for detect in detectors:
            label = detect(flow, frame, start, end, server, down, now)
            if label:
                return label, flow.start[1] if flow.start and flow.start[0] == label else None
        return "unknown", flow.start[1] if flow.start else None
