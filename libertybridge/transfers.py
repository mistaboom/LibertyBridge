"""Evidence of actual downloads rather than DNS requests or handshake attempts."""

import struct
from collections import OrderedDict
from dataclasses import dataclass

from . import classify, protocols
from .datagram_evidence import DatagramEvidence

MIN_BYTES = 64 * 1024
_MAX_UDP = 2048
_UDP = struct.Struct("!HHH")


@dataclass(slots=True)
class StreamStart:
    """Associate early bytes with a single candidate until it is confirmed."""

    label: str
    token: object
    confirmed: bool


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
            if not frame.startswith(
                (b"HTTP/1.1 200 ", b"HTTP/1.0 200 ", b"HTTP/1.1 206 ", b"HTTP/1.0 206 "),
                offset,
                end,
            ):
                self.invalid = True
                return 0
            self.ready = True
        self.server_seen = True
        if not self.ready:
            return 0
        if self.position is None:
            if self.evidence == "tls" and not frame.startswith(b"\x17\x03", offset, end):
                return 0
            self.position = sequence
        # Skip retransmissions and never infer bytes across a missing gap.
        relative = (sequence - self.position + 2**31) % 2**32 - 2**31
        size -= max(0, -relative)
        if size <= 0:
            return 0
        self.position = (sequence + end - offset) % 2**32
        return self.advance(size)


def dns_download(observer, device, peer, now, service, evidence, *, allow_policy=False):
    """Bind a candidate only at the handshake. The transfer must still prove delivery."""
    name = observer.dns.site(device, peer, now)
    if not name:
        return None
    item = observer.download(name.encode("ascii"), evidence)
    if item and item.category != "unknown":
        return item if allow_policy else None
    # A specific service from the full question outranks its main domain.
    return None if classify.identification(service) == "classified" else item


@dataclass(slots=True)
class _DatagramFlow:
    seen: float
    version: int
    service: str
    download: Download | None


class DatagramDownloads:
    """Identify QUIC by its Initial. Site evidence also needs live DNS and a two-way transfer."""

    def __init__(self):
        self.flows = OrderedDict()
        self.evidence = DatagramEvidence(protocols.DETECTORS)

    def clear(self):
        self.flows.clear()
        self.evidence.clear()

    def expire(self, now):
        self.evidence.expire(now)
        while self.flows and now - next(iter(self.flows.values())).seen > 60:
            self.flows.popitem(last=False)

    def observe(self, device, peer, frame, start, end, down, now, observer, *, length=0):
        if end - start < 9:
            return "unknown"
        client, server, size = _UDP.unpack_from(frame, start)
        if down:
            client, server = server, client
        if not client or not server or size < 9 or start + size != end:
            return "unknown"
        key = device, peer, client, server
        header = frame[start + 8]
        # A client Initial has high bits 1100 (v1) or 1101 (v2). Most large
        # datagrams on an established flow are short headers, even on upload.
        if (
            not down
            and size >= 1208
            and header & 0xE0 == 0xC0
            and protocols.quic_initial(frame, start + 8, end)
        ):
            self.flows.pop(key, None)
            self.evidence.forget(key)
            service = observer.dns.transfer(device, peer, now, length)
            item = dns_download(
                observer, device, peer, now, service, "udp", allow_policy=server == 443
            )
            version = struct.unpack_from("!I", frame, start + 9)[0]
            self.flows[key] = _DatagramFlow(now, version, service, item)
            if len(self.flows) > _MAX_UDP:
                self.flows.popitem(last=False)
            return classify.with_protocol(service, "proto_quic")
        flow = self.flows.get(key)
        if flow and now - flow.seen > 60:
            del self.flows[key]
            flow = None
        if not flow or not header & 0x40:
            # Only STUN (top two bits zero) or NTP (server port 123)
            # can match the stateless checks. Both still need full framing.
            if header < 64 or server == 123:
                label = protocols.datagram(frame, start + 8, end, server, down)
                if label != "unknown":
                    return label
            detail, token = self.evidence.detect(key, frame, start + 8, end, server, down, now)
            # A paired service or delivery name still has priority over a
            # protocol. One packet can enter only one ledger bucket.
            if detail != "unknown":
                service = observer.dns.transfer(device, peer, now, length)
                detail = classify.with_protocol(service, detail)
                if token is not None and classify.identification(detail) == "classified":
                    return detail
            return StreamStart(detail, token, detail != "unknown") if token is not None else detail
        if size < 8 + 21:
            return "unknown"
        if header & 0x80 and not protocols.quic_long(
            frame, start + 8, end, flow_version=flow.version, down=down
        ):
            return "unknown"
        flow.seen = now
        self.flows.move_to_end(key)
        # An unknown service can never acquire a DNS binding mid-flow. A site
        # candidate, if present, still needs its own independent TTL check.
        fallback = "proto_quic"
        if flow.service != "unknown":
            flow.service = observer.dns.transfer(device, peer, now, length, previous=flow.service)
            fallback = classify.with_protocol(flow.service, fallback)
        item = flow.download
        if not item:
            return fallback
        if observer.dns.site(device, peer, now) != item.site:
            flow.download = None
            return fallback
        if down and header & 0x80:
            item.server_seen = True
        if not down and item.server_seen and header & 0xC0 == 0x40:
            item.ready = True
        delta = 0
        if down and item.ready and header & 0xC0 == 0x40:
            delta = item.advance(size - 8)
        result = observer.delivery(device, item, delta)
        return fallback if result == "unknown" else result
