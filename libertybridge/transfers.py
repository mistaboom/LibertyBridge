"""Evidence of actual downloads rather than DNS requests or handshake attempts."""

from collections import OrderedDict
from dataclasses import dataclass
import struct

MIN_BYTES = 64 * 1024
_MAX_UDP = 2048


@dataclass(slots=True)
class Download:
    category: str
    site: str
    evidence: str
    server_seen: bool = False
    ready: bool = False
    invalid: bool = False
    position: int | None = None
    received: int = 0
    reported: int = 0

    def advance(self, count):
        self.received += count
        if self.received < MIN_BYTES:
            return 0
        delta = self.received - self.reported
        self.reported = self.received
        return delta

    def tcp(self, frame, offset, end, sequence, down):
        size = end - offset
        if self.invalid or not size:
            return 0
        if not down:
            if self.server_seen:
                self.ready = True
            return 0
        if self.evidence == "http" and not self.server_seen:
            if not frame.startswith((b"HTTP/1.1 200 ", b"HTTP/1.0 200 ", b"HTTP/1.1 206 ",
                                     b"HTTP/1.0 206 "), offset):
                self.invalid = True
                return 0
            self.ready = True
        self.server_seen = True
        if not self.ready:
            return 0
        if self.position is None:
            if self.evidence == "tls" and not frame.startswith(b"\x17\x03", offset):
                return 0
            self.position = sequence
        # Skip retransmissions and never infer bytes across a missing gap.
        relative = (sequence - self.position + 2**31) % 2**32 - 2**31
        size -= max(0, -relative)
        if size <= 0:
            return 0
        self.position = (sequence + end - offset) % 2**32
        return self.advance(size)


class DatagramDownloads:
    """Accept only fresh, bidirectional QUIC with one current device-specific DNS answer."""

    def __init__(self):
        self.flows = OrderedDict()

    def expire(self, now):
        while self.flows and now - next(iter(self.flows.values()))[0] > 60:
            self.flows.popitem(last=False)

    def observe(self, device, peer, frame, start, end, down, now, observer):
        if end - start < 9:
            return "unknown"
        src, dst, size = struct.unpack_from("!HHH", frame, start)
        client, server = (dst, src) if down else (src, dst)
        if server != 443 or size < 9 or start + size > end:
            return "unknown"
        key = device, peer, client
        flow = self.flows.get(key)
        header = frame[start+8]
        if not down and size >= 1208 and header & 0xf0 in (0xc0, 0xd0):
            version = struct.unpack_from("!I", frame, start+9)[0]
            if (header & 0xf0, version) in ((0xc0, 1), (0xd0, 0x6b3343cf)):
                self.flows.pop(key, None)
                name = observer.dns.site(device, peer, now)
                if name:
                    item = observer.download(name.encode("ascii"), "udp")
                    if item:
                        self.flows[key] = now, item
                        if len(self.flows) > _MAX_UDP:
                            self.flows.popitem(last=False)
                return "unknown"
        if not flow:
            return "unknown"
        seen, item = flow
        if now-seen > 60 or observer.dns.site(device, peer, now) != item.site:
            del self.flows[key]
            return "unknown"
        self.flows[key] = now, item
        self.flows.move_to_end(key)
        if down and header & 0x80:
            item.server_seen = True
        if not down and item.server_seen and header & 0xc0 == 0x40:
            item.ready = True
        delta = 0
        if down and item.ready and header & 0xc0 == 0x40:
            delta = item.advance(size - 8)
        return observer.delivery(device, item, delta, down, end-start)
