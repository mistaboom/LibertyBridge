"""Passive TCP handshake, stream and download evidence for the classifier."""

import struct
from collections import OrderedDict
from dataclasses import dataclass, field

from . import classify, protocols
from .tls_records import RecordTracker
from .transfers import Download, StreamStart, dns_download

_TCP = struct.Struct("!HHI")


@dataclass(slots=True)
class _Flow:
    seen: float
    started: float
    sequence: int | None
    prefix: classify.ClientPrefix | None
    service: str = "unknown"
    download: Download | None = None
    hidden: bool = False
    token: object = field(default_factory=object)

    def feed(self, sequence, payload, observer):
        prefix = self.prefix
        if sequence == self.sequence and protocols.ssh_banner(payload):
            self.service = "proto_ssh"
            self.prefix = None
            return
        self.sequence = None  # Never sniff a second protocol on a retransmission.
        name = prefix.feed(sequence, payload)
        if name is None:
            return
        self.prefix = None
        if name:
            # A visible name supersedes address-based DNS hints, even on a shared IP.
            service = classify.domain_service(name, shared=True)
            self.service = classify.with_protocol(service, "proto_" + prefix.evidence)
            self.download = observer.download(name, prefix.evidence)
            if service != "unknown" and self.download and self.download.category == "unknown":
                self.download = None  # Already identified. No second site counter.
        elif prefix.valid_hello:
            self.hidden = True

    @property
    def label(self):
        return classify.with_protocol(self.service, "proto_tls") if self.hidden else self.service


class StreamEvidence:
    """Bound connection evidence across packets, keeping provisional bytes poll-local."""

    def __init__(self, observer, limit):
        self.limit = limit
        self.observer = observer
        self.flows = OrderedDict()
        self.records = RecordTracker()

    def clear(self):
        self.flows.clear()
        self.records.clear()

    def expire(self, now):
        self.records.expire(now)
        for key, flow in list(self.flows.items()):
            if now - flow.seen > 180:
                del self.flows[key]
            elif flow.prefix and now - flow.started > 5:
                flow.prefix = None

    def label(self, device, peer, frame, start, end, down, now, length):
        if end - start < 20:
            return "unknown"
        src, dst, seq = _TCP.unpack_from(frame, start)
        port, server = (dst, src) if down else (src, dst)
        header = (frame[start + 12] >> 4) * 4
        if not port or not server or header < 20 or start + header > end:
            return "unknown"
        key = device, peer, port, server
        flags = frame[start + 13]
        flow = self.flows.get(key)
        if flags & 6:
            self.records.forget(key)
        if not down and flags & 2 and not flags & 16:
            seq = (seq + 1) & 0xFFFFFFFF
            flow = self.flows[key] = _Flow(now, now, seq, classify.ClientPrefix(seq))
            self.flows.move_to_end(key)
            if len(self.flows) > self.limit:
                self.flows.popitem(last=False)
        if flow and now - flow.seen > 180:
            del self.flows[key]
            flow = None
        if (
            not flags & 6
            and (flow is None or (not flow.prefix and flow.label == "unknown"))
            and self.records.observe(key, frame, start + header, end, seq, down, now)
        ):
            service = self.observer.dns.transfer(device, peer, now, length)
            return classify.with_protocol(service, "proto_tls_likely")
        if flow is None:
            return "unknown"
        pending = flow.prefix is not None
        previous = flow.service if flow.hidden else None
        flow.seen = now
        self.flows.move_to_end(key)
        if flags & 4:
            del self.flows[key]
        elif (
            flow.hidden
            and flow.download
            and self.observer.dns.site(device, peer, now) != flow.download.site
        ):
            flow.download = None  # Expired or shared. Never bind a new site midstream.
        elif flow.download:
            delta = flow.download.tcp(frame, start + header, end, seq, down)
            category = self.observer.delivery(device, flow.download, delta)
            if category != "unknown":
                return category
        elif not down and flow.prefix and start + header < end:
            if now - flow.started > 5:
                flow.prefix = None
            else:
                offset = start + header
                flow.feed(
                    seq,
                    # Application prefixes may span multiple ring retirements.
                    bytes(frame[offset : min(end, offset + classify.CLIENT_PREFIX_BYTES)]),
                    self.observer,
                )
        if flow.hidden:
            flow.service = self.observer.dns.transfer(device, peer, now, length, previous=previous)
            if previous is None:
                # Ordinary site estimates require a subsequent two-way transfer.
                # TLS policy alerts still require a visible name.
                flow.download = dns_download(self.observer, device, peer, now, flow.service, "tls")
        if pending and (flow.prefix or flow.label != "unknown"):
            return StreamStart(flow.label, flow.token, not flow.prefix)
        return flow.label
