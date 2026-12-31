"""Conservative estimates for QUIC connections already running at meter startup.

A short header doesn't declare its connection ID length (RFC 9000 §17.3).
Treat a recurring prefix in the CID position as supporting evidence only.
Never use this estimate to claim a site, count a download or create an alert.
"""

FIRST_BYTES = range(64, 128)

LABELS = {"proto_quic_likely": "Likely QUIC (midstream)"}
SHORT = {"proto_quic_likely": "likely QUIC"}


class _Side:
    __slots__ = ("seen", "token", "repeat", "flags", "first_size", "varied")

    def __init__(self):
        self.seen = self.repeat = self.flags = self.first_size = 0
        self.token = None
        self.varied = False

    def add(self, frame, start, size):
        # Keep only a process-local comparison token, never the connection ID.
        prefix = frame[start + 1 : start + 9]
        token = hash(bytes(prefix)) if len(set(prefix)) >= 4 else None
        self.repeat = self.repeat + 1 if token and token == self.token else 1
        self.token = token
        self.flags |= 1 << (frame[start] & 31)
        self.seen += 1
        if not self.first_size:
            self.first_size = size
        elif self.first_size != size:
            self.varied = True


def detect(flow, frame, start, end, server, down, now):
    if start < 0 or end > len(frame) or end - start < 21 or frame[start] >> 6 != 1:
        flow.state.pop("short_quic", None)
        return None
    sides = flow.state.get("short_quic")
    if not sides:
        sides = flow.state["short_quic"] = (_Side(), _Side())
    sides[down].add(frame, start, end - start)
    a, b = sides
    if (
        min(a.seen, b.seen) >= 3
        and max(a.repeat, b.repeat) >= 6
        and a.flags.bit_count() >= 3
        and b.flags.bit_count() >= 3
        and (a.varied or b.varied)
    ):
        return "proto_quic_likely"
    return None
