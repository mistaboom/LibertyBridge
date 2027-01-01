"""Recognize an ongoing TLS transfer from successive application record headers.

Prefer a TCP payload boundary. A large unaligned segment may contain the
start of a record that spans segments. Require extra evidence in that case.
Skip known bodies by length. A match suggests TLS, never a hostname.
The caller forgets both sides on SYN/RST and clears the cache on patrol change.
"""

import re
from collections import OrderedDict
from dataclasses import dataclass

_MAX_STREAMS = 4096
_IDLE = 60
_MASK = 0xFFFFFFFF
_HEADER = re.compile(rb"\x17\x03\x03")


@dataclass(slots=True)
class _Stream:
    """Only sequence positions, parsed lengths and progress survive a segment."""

    boundary: int
    seen: float = 0
    fields: int = 0
    length: int = 0
    records: int = 0
    required: int = 2

    @property
    def confirmed(self):
        return self.records == self.required

    def feed(self, frame, start, end, seq):
        # Signed distance from this record's first header byte, including wrap.
        offset = ((seq - self.boundary + 2**31) & _MASK) - 2**31
        if offset < 0:
            start -= offset  # Ignore retransmissions of older records.
            offset = 0
        for _ in range(64):  # Bound work even on large coalesced segments.
            if self.fields < 5 and offset > self.fields:
                return False  # Missing part of a header.
            while offset < 5 and start < end:
                value = frame[start]
                if offset < 3 or offset < self.fields:
                    # TLS 1.2 and 1.3 both use 17 03 03 here. Overlapping
                    # retransmissions must agree with previously parsed fields.
                    if value != (23, 3, 3, self.length >> 8, self.length & 255)[offset]:
                        return False
                elif offset == 3:
                    self.length = value << 8
                else:
                    self.length |= value
                    # RFC 5246 §6.2.3 and RFC 8446 §5.2. Ignore tiny records
                    # and use the larger of the two wire length limits.
                    if not 16 <= self.length <= 18432:
                        return False
                    self.records = min(self.required, self.records + 1)
                offset += 1
                start += 1
                self.fields = max(self.fields, offset)
            if start >= end:
                return True
            size = 5 + self.length
            if offset > size:
                return False  # A gap crossed the predicted boundary.
            start += size - offset
            if start >= end:
                return True
            self.boundary = (self.boundary + size) & _MASK
            self.fields = offset = 0
        return False


def _resync(frame, start, end, seq):
    """Try one candidate in the first 2 KiB of a large, unframed segment.

    A header-like string inside a file is insufficient. The record must
    continue into the next segment, then predict two more exact headers.
    """
    if end - start < 1024:
        return None
    match = _HEADER.search(frame, start + 1, min(start + 2048, end - 2))
    if match:
        pos = match.start()
        length = frame[pos + 3] * 256 + frame[pos + 4]
        if 1024 <= length <= 18432 and pos + 5 + length > end:
            return _Stream((seq + pos - start) & _MASK, required=3)
    return None


class RecordTracker:
    """Require successive record boundaries in one direction of a flow."""

    def __init__(self):
        self._streams = OrderedDict()

    def clear(self):
        self._streams.clear()

    def forget(self, key):
        for side in (False, True):
            self._streams.pop((key, side), None)

    def expire(self, now):
        while self._streams and now - next(iter(self._streams.values())).seen > _IDLE:
            self._streams.popitem(last=False)

    def observe(self, key, frame, start, end, seq, down, now):
        """A confirmed direction also identifies its peer and ACKs until expiry."""
        if not 0 <= start <= end <= len(frame):
            return False
        streams = self._streams
        if streams:
            self.expire(now)
        side = key, down
        stream = streams.get(side) if streams else None
        if stream is None and start < end:
            stream = _Stream(seq) if frame[start] == 23 else _resync(frame, start, end, seq)
        # No record in either direction can identify this segment or ACK.
        if stream is None and not streams:
            return False
        if start < end and stream is not None:
            if not stream.feed(frame, start, end, seq):
                streams.pop(side, None)
                return False
            stream.seen = now
            streams[side] = stream
            streams.move_to_end(side)
            if len(streams) > _MAX_STREAMS:
                streams.popitem(last=False)
        if stream and stream.confirmed:
            return True
        reverse = streams.get((key, not down))
        return bool(reverse and reverse.confirmed)
