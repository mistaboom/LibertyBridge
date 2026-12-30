"""Passive IP byte and service estimates. Only domain summaries leave the observer.

Counts exclude Ethernet framing and padding. Offloads, capture loss and traffic
outside the bridge can create differences from the ISP. Forwarding never
depends on these sockets.
"""

import math
import select
import socket
import struct
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from ipaddress import IPv4Address, IPv6Address, ip_address

from . import classify, domain_names, network, protocols
from .dns_hints import DnsHints
from .packet_ring import PacketRing, drain_ready
from .tls_records import RecordTracker
from .transfers import DatagramDownloads, Download, StreamStart, dns_download

# Linux <linux/if_packet.h>. Auxdata carries a VLAN stripped by the NIC.
_SOL_PACKET = 263
_PACKET_STATISTICS = 6
_PACKET_AUXDATA = 8
_AUX = struct.Struct("=IIIHHHH")
_VLAN_VALID = 1 << 4
_ETH_P_ALL = 3
_MAX_BUCKETS = 8192
_MAX_FLOWS = 4096
_FRAME_SAMPLE_LIMIT = 16
_IPV4 = struct.Struct("!BxH2xHxB2x4s4s")
_ZERO_MAC = bytes(6)


def _aux_vlan(controls):
    for level, kind, data in controls:
        if level == _SOL_PACKET and kind == _PACKET_AUXDATA:
            status, _, _, _, _, tci, _ = _AUX.unpack_from(data)
            if status & _VLAN_VALID:
                return tci & 0xFFF
    return None


def _frame_detail(reason, frame, vlan, lan, outgoing):
    """Keep only fixed labels and numbers from a rejected copy, never its contents."""
    port = "lan" if lan else "router"
    direction = "egress" if outgoing else "ingress"
    inline = frame[12:14] in (b"\x81\x00", b"\x88\xa8")
    if inline or vlan is not None:
        tag = "yes"
    elif len(frame) < 14 or reason == "short_vlan_metadata":
        tag = "unknown"
    else:
        tag = "no"
    detail = f"{reason} port={port} direction={direction} vlan={tag}"
    # Only a single IP layer has an unambiguous offset for these failures.
    # Use the same byte units for both lengths, even with a stripped VLAN.
    offset = 18 if inline else 14
    available = len(frame) - offset
    if reason in ("short_ipv4", "invalid_ipv4_length"):
        declared = struct.unpack_from("!H", frame, offset + 2)[0]
        protocol = frame[offset + 9]
    elif reason in ("short_ipv6", "zero_ipv6_payload"):
        if available < 40:
            return f"{detail} declared_ip=unknown available_ip={available} protocol=unknown"
        declared = 40 + struct.unpack_from("!H", frame, offset + 4)[0]
        protocol = frame[offset + 6]  # Base Next Header only. Do not follow extensions.
    else:
        return f"{detail} frame_bytes={len(frame)}"
    name = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(protocol, protocol)
    return f"{detail} declared_ip={declared} available_ip={available} protocol={name}"


def _unicast(address):
    if address.version == 4:
        top = int(address) >> 24
        return top not in (0, 127) and top < 224 and not address.is_link_local
    return (
        int(address) > 0xFFFFFFFF
        and address.ipv4_mapped is None
        and not address.is_multicast
        and not address.is_link_local
    )


@dataclass(slots=True)
class _Endpoints:
    device: tuple
    # Packed bytes are cheap, family-specific keys for TCP, UDP and DNS.
    peer: bytes
    origin: IPv4Address | IPv6Address
    portal: bool
    local: bool
    _label: str | None = None
    _protocol: int | None = None
    _key: tuple | None = None

    def bucket(self, label, protocol):
        # The detectors still run on every packet. Only the final mapping
        # from current evidence and routing origin to a bucket is reusable.
        if label != self._label or protocol != self._protocol:
            self._key = (*self.device, classify.estimate(label, self.origin, protocol))
            self._label, self._protocol = label, protocol
        return self._key


def _resolver(networks, portal, local_macs):
    """Resolve address pairs within one poll. Never hold a frame or payload."""

    @lru_cache(maxsize=_MAX_FLOWS)
    def attachment(vlan, mac, client):
        # A single device can contact many different destinations in a poll.
        address = ip_address(client)
        physical = mac.hex(":")
        if not _unicast(address) or address == portal or physical in local_macs:
            return None
        return vlan, physical, str(address)

    @lru_cache(maxsize=_MAX_FLOWS)
    def resolve(vlan, mac, client, remote):
        device = attachment(vlan, mac, client)
        peer = ip_address(remote)
        if device is None or not _unicast(peer):
            return None
        return _Endpoints(device, remote, peer, peer == portal, network.local_peer(peer, networks))

    return resolve


class _FrameError(ValueError):
    """A fixed category for aggregate diagnostics, never packet contents."""


def _decode(frame, vlan, down, resolve):
    """Identify the client and remote peer before looking at any TCP data."""
    if len(frame) < 14:
        raise _FrameError("short_ethernet")
    if frame[0] & 1 or frame[6] & 1:
        return None
    mac = bytes(frame[:6] if down else frame[6:12])
    if mac == _ZERO_MAC:
        return None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    if ethertype in (0x8100, 0x88A8):
        tci, ethertype = struct.unpack_from("!HH", frame, offset)
        # A single VLAN key cannot represent a stack. Never merge it into native.
        if vlan is not None or ethertype in (0x8100, 0x88A8):
            raise _FrameError("stacked_vlan")
        vlan = tci & 0xFFF
        offset += 4
    if vlan == 4095:
        raise _FrameError("reserved_vlan")
    if ethertype == 0x0800:
        version, length, fragment, protocol, src, dst = _IPV4.unpack_from(frame, offset)
        header = (version & 15) * 4
        if version >> 4 != 4 or header < 20:
            raise _FrameError("invalid_ipv4_header")
        if length < header:
            raise _FrameError("invalid_ipv4_length")
        if offset + length > len(frame):
            raise _FrameError("short_ipv4")
        if fragment & 0x3FFF:
            protocol = 0
    elif ethertype == 0x86DD:
        header = 40
        if len(frame) < offset + header:
            raise _FrameError("short_ipv6")
        if frame[offset] >> 4 != 6:
            raise _FrameError("invalid_ipv6_header")
        length = header + struct.unpack_from("!H", frame, offset + 4)[0]
        if length == header and frame[offset + 6] != 59:
            raise _FrameError("zero_ipv6_payload")
        if offset + length > len(frame):
            raise _FrameError("short_ipv6")
        # Skip only bounded hop-by-hop and destination option headers. Fragments,
        # routing and unrecognized extensions remain opaque but still count.
        protocol = frame[offset + 6]
        for _ in range(4):
            if protocol not in (0, 60):
                break
            if header + 2 > length:
                protocol = 0
                break
            extension = 8 * (frame[offset + header + 1] + 1)
            if header + extension > length:
                protocol = 0
                break
            protocol = frame[offset + header]
            header += extension
        # Neighbor advertisements can be unicast and use a global IPv6
        # address. They never leave the link, even on a public LAN prefix.
        if (
            protocol == 58
            and frame[offset + 7] == 255
            and length > header
            and frame[offset + header] in (133, 134, 135, 136, 137)
        ):
            return None
        src, dst = struct.unpack_from("!16s16s", frame, offset + 8)
    else:
        return None
    client, remote = (dst, src) if down else (src, dst)
    endpoints = resolve(vlan or 0, mac, client, remote)
    if endpoints is None:
        return None
    return endpoints, length, protocol, offset + header, offset + length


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


class _Hints:
    def __init__(self, observer):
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
        src, dst, seq = struct.unpack_from("!HHI", frame, start)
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
            if len(self.flows) > _MAX_FLOWS:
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
                    frame[offset : min(end, offset + classify.CLIENT_PREFIX_BYTES)],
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


def _account_start(starts, totals, key, packet, length, down):
    """Move only this stream's accepted fallback bytes within the same poll."""
    if not packet.confirmed:
        if classify.identification(key[-1]) not in ("network", "unidentified"):
            return
        if packet.token not in starts and len(starts) >= _MAX_FLOWS:
            return
        old, counts = starts.setdefault(packet.token, (key, [0, 0]))
        if old == key:
            counts[down] += length
        return
    prior = starts.pop(packet.token, None)
    if prior:
        old, counts = prior
        for i, count in enumerate(counts):
            totals[old][i] -= count
            totals[key][i] += count
        if not any(totals[old]):
            del totals[old]


@dataclass(slots=True)
class Interval:
    """Aggregates for one poll within one UTC minute, never individual frames."""

    stamp: datetime
    readings: dict = field(default_factory=dict)
    events: dict = field(default_factory=dict)
    sites: dict = field(default_factory=dict)
    diagnostics: Counter = field(default_factory=Counter)


class Observer:
    """Read packet copies without changing promiscuity, firewall or link state.

    In two-port mode read only egress for accounting on each side. LAN ingress
    supplies HTTPS peer hints and watched attachments. In single-port mode LAN ingress upload
    totals will include any traffic blocked farther upstream.
    """

    def __init__(
        self,
        interface: str,
        portal_ip=None,
        router=None,
        local_macs=(),
        *,
        buffered=False,
        policy_match=None,
    ):
        self.interface = interface
        self.router = router
        self.portal = IPv4Address(portal_ip) if portal_ip is not None else None
        self.local_macs = {mac.lower() for mac in local_macs}
        self._local_sources = {bytes.fromhex(mac.replace(":", "")) for mac in self.local_macs}
        self.drops = self.packets = 0
        self.unsupported_reasons = {}
        self._frame_samples = Counter()
        self._samples_left = _FRAME_SAMPLE_LIMIT
        self._reported_unsupported = 0
        self._policy_match = policy_match
        self.events = {}
        self.sites = {}
        self._udp = DatagramDownloads()
        self._starts = {}
        self.diagnostics = Counter()
        self.dns = DnsHints(track_sites=True)
        self._hints = _Hints(self)
        self._peers = OrderedDict()
        self.watch_macs = frozenset()
        self.attachments = set()
        self._sockets = []
        self._rings = {}
        if router == interface:
            raise ValueError("Expected different LAN and router interfaces")
        try:
            for name in [interface, router] if router is not None else [interface]:
                if not name or "\0" in name:
                    raise ValueError("An interface name is required")
                # Protocol zero disables delivery until bind selects one interface.
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
                self._sockets.append(sock)
                if buffered:
                    self._rings[sock] = PacketRing(sock, name, name == router)
                else:
                    sock.setsockopt(_SOL_PACKET, _PACKET_AUXDATA, 1)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                sock.bind((name, _ETH_P_ALL))
                sock.setblocking(False)
        except BaseException:
            self.close()
            raise

    def close(self):
        for ring in self._rings.values():
            ring.close()
        for sock in self._sockets:
            sock.close()
        self.clear_hints()

    def clear_hints(self):
        """Discard connection evidence and peer hints at a patrol boundary."""
        self.dns.clear()
        self.events.clear()
        self.sites.clear()
        self._udp.clear()
        self._starts.clear()
        self._hints.clear()
        self._peers.clear()
        self.attachments.clear()

    def download(self, name, evidence):
        if self._policy_match:
            category, site = self._policy_match(name)
            if category != "unknown" and site:
                return Download(category, site, evidence)
        domain = domain_names.registrable(name)
        return Download("unknown", domain, evidence) if domain else None

    def delivery(self, device, item, delta):
        # No site row or policy label for lookups, denials or handshakes.
        sensitive = item.category != "unknown"
        if not item.received or (sensitive and not item.reported):
            return "unknown"
        if sensitive and delta:
            key = (device, item.qualified, item.evidence, item.site)
            if item.pending:
                # Revalidate the full match, including policies still below threshold.
                key += (item.category,)
            if key in self.events or len(self.events) < 1024:
                self.events[key] = self.events.get(key, 0) + delta
            else:
                self.diagnostics["missed_events"] += 1
        # Ordinary sites get the same datagram length as the ledger, and only
        # after the packet has passed all accounting checks.
        # A custom policy name and its sources belong only in the alert history.
        # Never interpolate the snapshot into accounting, CSV or patrol archives.
        if not sensitive:
            return item
        return item.category if item.category in ("adult", "gambling") else "policy"

    def _inspect_dns(self, protocol, device, peer, frame, start, end, down, now):
        if protocol not in (6, 17) or start + 8 > end:
            return
        src, dst = struct.unpack_from("!HH", frame, start)
        client, server = (dst, src) if down else (src, dst)
        if server != 53:
            return
        if protocol == 17:
            size = struct.unpack_from("!H", frame, start + 4)[0]
            if not 20 <= size <= 4104 or start + size != end:
                return
            return self.dns.observe(
                device, peer, client, frame[start + 8 : start + size], down, now
            )
        elif end - start >= 20:
            # Only a complete length-prefixed message in one TCP segment.
            header = (frame[start + 12] >> 4) * 4
            if header >= 20 and start + header + 2 <= end:
                size = struct.unpack_from("!H", frame, start + header)[0]
                if start + header + 2 + size == end:
                    return self.dns.observe(
                        device,
                        peer,
                        client,
                        frame[start + header + 2 : end],
                        down,
                        now,
                        transport=protocol,
                    )

    def _remember(self, device, frame, start, end, now):
        if start is None or end - start < 20:
            return
        src, dst = struct.unpack_from("!HH", frame, start)
        header = (frame[start + 12] >> 4) * 4
        if not src or dst != 443 or header < 20 or start + header > end:
            return
        vlan, mac, address = device
        key = (address, src)
        identity = (vlan, mac)
        previous = self._peers.get(key)
        if previous and now - previous[0] <= 45 and previous[1] != identity:
            identity = None
        self._peers[key] = (now, identity)
        self._peers.move_to_end(key)
        if len(self._peers) > _MAX_FLOWS:
            self._peers.popitem(last=False)

    def peers(self, *, max_age=45):
        """Recent direct LAN HTTPS peer hints. A hint alone cannot authenticate."""
        now = time.monotonic()
        while self._peers and now - next(iter(self._peers.values()))[0] > 45:
            self._peers.popitem(last=False)
        return {
            key: value
            for key, (stamp, value) in self._peers.items()
            if value is not None and now - stamp <= max_age
        }

    @property
    def unsupported(self):
        return sum(self.unsupported_reasons.values())

    def _reject(self, reason, side, kind, frame, vlan):
        counts = self.unsupported_reasons
        counts[reason] = counts.get(reason, 0) + 1
        # Bound work by copies, even if every rejected header is different.
        if self._samples_left:
            self._samples_left -= 1
            detail = _frame_detail(
                reason, frame, vlan, side == self.interface, kind == socket.PACKET_OUTGOING
            )
            self._frame_samples[detail] += 1

    def take_frame_details(self):
        """Drain one interval's sample without resetting the worker's reason totals."""
        if not self._frame_samples:
            return ""
        total = self.unsupported
        count = total - self._reported_unsupported
        report = f"sampled={self._frame_samples.total()}/{count}"
        for detail, copies in self._frame_samples.items():
            report += f" | {detail} copies={copies}"
        self._frame_samples.clear()
        self._samples_left = _FRAME_SAMPLE_LIMIT
        self._reported_unsupported = total
        return report

    def _record(self, totals, resolve, frame, controls, flags, sender, now):
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            self.drops += 1
            return
        side, _, kind = sender[:3]
        try:
            vlan = _aux_vlan(controls)
        except struct.error:
            self._reject("short_vlan_metadata", side, kind, frame, None)
            return
        self._frame(totals, resolve, side, kind, frame, vlan, now)

    def _frame(self, totals, resolve, side, kind, frame, vlan, now):
        outgoing = kind == socket.PACKET_OUTGOING
        if side == self.interface:
            if not outgoing and kind not in (socket.PACKET_HOST, socket.PACKET_OTHERHOST):
                return
            down = outgoing
            # NAT reverses the IP on a local HTTP reply. Its Ethernet source
            # still identifies the bridge, so it must never count as a download.
            if down and self._local_sources and bytes(frame[6:12]) in self._local_sources:
                return
        elif side == self.router and outgoing:
            down = False
        else:
            return
        try:
            packet = _decode(frame, vlan, down, resolve)
        except _FrameError as error:
            self._reject(str(error), side, kind, frame, vlan)
            return
        except struct.error:
            self._reject("short_header", side, kind, frame, vlan)
            return
        except ValueError:
            self._reject("invalid_address", side, kind, frame, vlan)
            return
        if packet is None:
            return
        endpoints, length, protocol, start, end = packet
        device, peer = endpoints.device, endpoints.peer
        # A client without a browser must be visible even if the forwarding
        # gate drops its first attempt. Never account ingress as forwarded bytes.
        if not outgoing and device[1] in self.watch_macs and len(peer) == 4:
            if len(self.attachments) < _MAX_FLOWS:
                self.attachments.add(device)
            else:
                # Discard an incomplete batch rather than infer uniqueness.
                self.attachments.clear()
                self.watch_macs = frozenset()
        if endpoints.portal:
            if not outgoing and protocol == 6:
                self._remember(device, frame, start, end, now)
            return
        if self.router and not outgoing:
            return
        # Observe local DNS before excluding onboard bytes. With a two-port
        # bridge only the forwarded client leg of a routed exchange qualifies.
        dns = self._inspect_dns(protocol, device, peer, frame, start, end, down, now)
        if endpoints.local:
            return
        if dns:
            label = "proto_dns"
        elif protocol == 6:
            label = self._hints.label(device, peer, frame, start, end, down, now, length)
        elif protocol == 17:
            label = self._udp.observe(
                device, peer, frame, start, end, down, now, self, length=length
            )
        else:
            label = protocols.ip(protocol, end - start)
        pending = label if isinstance(label, StreamStart) else None
        if pending:
            label = pending.label
        if label == "unknown" and protocol in (6, 17):
            label = self.dns.transfer(device, peer, now, length)
        site = None
        if isinstance(label, Download):
            site = label.site
            label = "site"
        key = endpoints.bucket(label, protocol)
        counts = totals.get(key)
        if counts is None:
            if len(totals) >= _MAX_BUCKETS:
                self.drops += 1
                return
            counts = totals[key] = [0, 0]
        counts[down] += length
        if pending:
            _account_start(self._starts, totals, key, pending, length, down)
        if site:
            site_key = device, site
            counts = self.sites.get(site_key)
            if counts is None and len(self.sites) < _MAX_BUCKETS:
                counts = self.sites[site_key] = [0, 0]
            if counts is not None:
                counts[down] += length
        self.packets += 1

    def poll(self, networks, timeout: float):
        """Return interval (VLAN, MAC, client IP, service) -> (up, down) IP bytes.

        Pass a tuple of local ipaddress networks. VLAN zero denotes untagged
        or priority-only traffic. Packet and drop counters are cumulative.
        """
        (batch,) = self._poll(networks, timeout, split=False)
        return {key: tuple(pair) for key, pair in batch.readings.items()}

    def poll_billing(self, networks, timeout: float) -> tuple[Interval, ...]:
        """Partition by kernel capture time, even for late or interleaved blocks.

        Plan cutoffs have minute precision. Keeping each UTC minute separate
        also permits a new reset schedule to take effect at commit. Only the
        buffered live worker has a capture timestamp for every frame.
        """
        if not self._rings:
            raise ValueError("Billing requires timestamped packet rings")
        return self._poll(networks, timeout, split=True)

    def _poll(self, networks, timeout, *, split):
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("Expected a finite nonnegative timeout")
        self.attachments.clear()
        self._starts.clear()
        resolve = _resolver(networks, self.portal, self.local_macs)
        batches = {}
        active = Interval(datetime.now(UTC))
        self.events, self.sites, self.diagnostics = active.events, active.sites, active.diagnostics
        minute = None
        queries, responses, answers = self.dns.queries, self.dns.responses, self.dns.matches
        dns_bytes = self.dns.matched_bytes

        def finish():
            nonlocal queries, responses, answers, dns_bytes
            # The next block may come from the other ring, on either side of
            # reset. Never move a stream's earlier bytes into a later bucket.
            self._starts.clear()
            active.diagnostics.update(
                queries=self.dns.queries - queries,
                replies=self.dns.responses - responses,
                matches=self.dns.matches - answers,
                dns_bytes=self.dns.matched_bytes - dns_bytes,
            )
            queries, responses, answers = self.dns.queries, self.dns.responses, self.dns.matches
            dns_bytes = self.dns.matched_bytes

        def visit(side, kind, frame, vlan, seconds, nanos):
            nonlocal active, minute
            if split and seconds // 60 != minute:
                finish()
                minute = seconds // 60
                if minute not in batches:
                    # Floor the subseconds. A float conversion can round the
                    # final nanosecond of a month into the following month.
                    stamp = datetime.fromtimestamp(seconds, UTC).replace(microsecond=nanos // 1000)
                    batches[minute] = Interval(stamp)
                active = batches[minute]
                self.events, self.sites, self.diagnostics = (
                    active.events,
                    active.sites,
                    active.diagnostics,
                )
            self._frame(active.readings, resolve, side, kind, frame, vlan, time.monotonic())

        deadline = time.monotonic() + timeout
        while (now := time.monotonic()) < deadline:
            ready = select.select(self._sockets, [], [], deadline - now)[0]
            if self._rings:
                self.drops += drain_ready([self._rings[sock] for sock in ready], visit)
                continue
            for sock in ready:
                for _ in range(64):
                    try:
                        message = sock.recvmsg(65600, socket.CMSG_SPACE(_AUX.size))
                    except BlockingIOError:
                        break
                    self._record(active.readings, resolve, *message, time.monotonic())
                    del message
        finish()
        self._hints.expire(time.monotonic())
        self.dns.expire(time.monotonic())
        self._udp.expire(time.monotonic())
        # Linux resets each packet socket's counts when read.
        for sock in self._sockets:
            stats = sock.getsockopt(_SOL_PACKET, _PACKET_STATISTICS, 8)
            self.drops += struct.unpack("=II", stats)[1]
        return tuple(batches[k] for k in sorted(batches)) if split else (active,)
