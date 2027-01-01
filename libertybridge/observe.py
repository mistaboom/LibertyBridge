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
from .packet_decode import FrameError, decode
from .packet_ring import DEFAULT_RING_MIB, PacketRing, process_ready
from .portal import PEER_HINT_SECONDS
from .stream_evidence import StreamEvidence
from .transfers import DatagramDownloads, Download, StreamStart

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
    _buckets: dict = field(default_factory=dict)

    def bucket(self, label, protocol):
        # Shared addresses often alternate between streams and protocols.
        # Cache only the result of mapping the *current* evidence to a key.
        identity = label, protocol
        key = self._buckets.get(identity)
        if key is None:
            key = (*self.device, classify.estimate(label, self.origin, protocol))
            if len(self._buckets) >= 8:
                self._buckets.clear()
            self._buckets[identity] = key
        return key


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
    prefetched: bool = False


class CaptureState:
    """Poll-level diagnostics and matching evidence shared by one or more readers."""

    def __init__(self):
        self.drops = self.packets = 0
        self.unsupported_reasons = {}
        self._frame_samples = Counter()
        self._samples_left = _FRAME_SAMPLE_LIMIT
        self._reported_unsupported = 0
        self._peers = OrderedDict()
        self.watch_macs = frozenset()
        self.attachments = set()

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

    def peer_snapshot(self):
        """Include ambiguous hints so a merge cannot credit another attachment."""
        now = time.monotonic()
        while self._peers and now - next(iter(self._peers.values()))[0] > 45:
            self._peers.popitem(last=False)
        return self._peers

    def peers(self, *, max_age=45):
        """Recent direct LAN HTTPS peer hints. A hint alone cannot authenticate."""
        now = time.monotonic()
        return {
            key: value
            for key, (stamp, value) in self.peer_snapshot().items()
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


class Observer(CaptureState):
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
        fanout=None,
        ring_mib=DEFAULT_RING_MIB,
    ):
        self.interface = interface
        self.router = router
        self.portal = IPv4Address(portal_ip) if portal_ip is not None else None
        self.local_macs = {mac.lower() for mac in local_macs}
        self._local_sources = tuple(
            bytes.fromhex(mac.replace(":", "")) for mac in self.local_macs if mac
        )
        super().__init__()
        self._policy_match = policy_match
        self.events = {}
        self.sites = {}
        self._udp = DatagramDownloads()
        self._starts = {}
        self.diagnostics = Counter()
        self.dns = DnsHints(track_sites=True)
        self._hints = StreamEvidence(self, _MAX_FLOWS)
        self._sockets = []
        self._rings = {}
        self._lan_ingress = None
        self._watch_since = {}
        self._patrol_since = 0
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
                    self._rings[sock] = PacketRing(sock, name, name == router, ring_mib=ring_mib)
                    if router is not None and name == interface:
                        self._lan_ingress = sock
                else:
                    sock.setsockopt(_SOL_PACKET, _PACKET_AUXDATA, 1)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                if fanout is None:
                    sock.bind((name, _ETH_P_ALL))
                else:
                    fanout.bind(sock, (name, _ETH_P_ALL), name == router)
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
        self._patrol_since = time.monotonic()
        self._watch_since.clear()
        self.dns.clear()
        self.events.clear()
        self.sites.clear()
        self._udp.clear()
        self._starts.clear()
        self._hints.clear()
        self._peers.clear()
        self.attachments.clear()

    def watch_attachments(self, watched, changed):
        """A queued packet predating a new registration cannot confirm it."""
        if watched != self.watch_macs or changed:
            now = time.monotonic()
            self._watch_since = {
                mac: now if mac in changed else self._watch_since.get(mac, now) for mac in watched
            }
            self.watch_macs = watched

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

    def _envelope(self, resolve, side, kind, frame, vlan, now, captured_ns=None, wire_size=None):
        """Validate the link and IP headers and process any ingress-only evidence."""
        outgoing = kind == socket.PACKET_OUTGOING
        if side == self.interface:
            if not outgoing and kind not in (socket.PACKET_HOST, socket.PACKET_OTHERHOST):
                return
            down = outgoing
            # NAT reverses the IP on a local HTTP reply. Its Ethernet source
            # still identifies the bridge, so it must never count as a download.
            if down and self._local_sources and frame[6:12] in self._local_sources:
                return
        elif side == self.router and outgoing:
            down = False
        else:
            return
        try:
            packet = decode(frame, vlan, down, resolve, wire_size=wire_size)
        except FrameError as error:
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
        endpoints, _, protocol, start, end = packet
        device, peer = endpoints.device, endpoints.peer
        if captured_ns is not None and (endpoints.portal or device[1] in self.watch_macs):
            # A recovered block may be much older than the current poll.
            # Return no reusable result: the next matching copy may be fresh.
            age = time.time_ns() - captured_ns
            if not 0 <= age <= PEER_HINT_SECONDS * 1_000_000_000:
                return
            # Compare in the clock used for peer expiry. A wall clock step
            # backwards must not silence fresh hints until it catches up.
            now -= age / 1_000_000_000
            if now < self._patrol_since or now < self._watch_since.get(device[1], 0):
                return
        # A client without a browser must be visible even if the forwarding
        # gate drops its first attempt. Never account ingress as forwarded bytes.
        if not outgoing and device[1] in self.watch_macs and len(peer) == 4:
            if len(self.attachments) < _MAX_FLOWS or device in self.attachments:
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
            # A repeat of this validated ingress envelope can only add
            # the same attachment to the set. Portal flows returned above.
            return True
        return packet

    def _frame(self, totals, resolve, side, kind, frame, vlan, now, packet=None):
        # A repeated envelope has identical addresses, direction, protocol,
        # offsets and bounds. The transport header and payload are always new.
        if packet is None:
            packet = self._envelope(resolve, side, kind, frame, vlan, now)
            if packet is None or packet is True:
                return packet
        down = side == self.interface and kind == socket.PACKET_OUTGOING
        endpoints, length, protocol, start, end = packet
        device, peer = endpoints.device, endpoints.peer
        # Observe local DNS before excluding onboard bytes. With a two-port
        # bridge only the forwarded client leg of a routed exchange qualifies.
        server = start if down else start + 2
        dns = (
            protocol in (6, 17)
            and server + 2 <= end
            and frame[server] == 0
            and frame[server + 1] == 53
            and self.dns.inspect(protocol, device, peer, frame, start, end, down, now)
        )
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
        pending = site = None
        if not isinstance(label, str):
            if isinstance(label, StreamStart):
                pending = label
                label = pending.label
            elif isinstance(label, Download):
                site = label.site
                label = "site"
        if label == "unknown" and protocol in (6, 17):
            label = self.dns.transfer(device, peer, now, length)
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
        return packet

    def poll(self, networks, timeout: float):
        """Return interval (VLAN, MAC, client IP, service) -> (up, down) IP bytes.

        Pass a tuple of local ipaddress networks. VLAN zero denotes untagged
        or priority-only traffic. Packet and drop counters are cumulative.
        """
        (batch,) = self._poll(networks, timeout, split=False)
        return {key: tuple(pair) for key, pair in batch.readings.items()}

    def poll_billing(self, networks, timeout: float, *, wake=None) -> tuple[Interval, ...]:
        """Partition by kernel capture time, even for late or interleaved blocks.

        Plan cutoffs have minute precision. Keeping each UTC minute separate
        also permits a new reset schedule to take effect at commit. Only the
        buffered live worker has a capture timestamp for every frame.
        An optional control descriptor ends a background poll when the next
        configuration is ready. The caller reads that descriptor.
        """
        if not self._rings:
            raise ValueError("Billing requires timestamped packet rings")
        return self._poll(networks, timeout, split=True, wake=wake)

    def _ready(self, inputs, wake, remaining, previous):
        # After an overrun, a socket can stop signalling readability with
        # retired blocks still at the cursor. Check both ports before sleeping,
        # keeping their merge order and the supervisor's priority on every pass.
        if self._rings:
            # Once per poll, check the whole ring. Between blocks only look
            # one slot ahead on a port we just drained, never scan an idle
            # port in a tight loop while its peer is busy.
            queued = []
            for sock, ring in self._rings.items():
                if ring.ready() or (
                    (previous is None or sock in previous)
                    and ring.recover(adjacent=previous is not None)
                ):
                    queued.append(sock)
            if queued:
                if wake is not None and select.select([wake], [], [], 0)[0]:
                    return [wake]
                return queued
        ready = select.select(inputs, [], [], max(0, remaining))[0]
        if self._rings and wake not in ready:
            for sock in ready:
                ring = self._rings[sock]
                if not ring.ready():
                    ring.recover()
        return ready

    def _poll(self, networks, timeout, *, split, wake=None):
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("Expected a finite nonnegative timeout")
        # The parent enables fanout after forking. Only the owning reader
        # can replace its LAN filter once that setup is complete.
        if self._lan_ingress is not None:
            self._rings[self._lan_ingress].limit_ingress(self._lan_ingress)
            self._lan_ingress = None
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

        def visit(side, kind, frame, vlan, seconds, nanos, packet=None, wire_size=None):
            nonlocal active, minute
            if self.router and kind != socket.PACKET_OUTGOING:
                # In two-port mode ingress contributes only attachment evidence.
                # It must never set the timestamp of a newer egress estimate.
                return self._envelope(
                    resolve,
                    side,
                    kind,
                    frame,
                    vlan,
                    time.monotonic(),
                    seconds * 1_000_000_000 + nanos,
                    wire_size,
                )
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
            return self._frame(
                active.readings, resolve, side, kind, frame, vlan, time.monotonic(), packet
            )

        deadline = time.monotonic() + timeout
        inputs = self._sockets if wake is None else [*self._sockets, wake]
        ready = None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 and (ready is not None or timeout == 0):
                break
            # Even a reader delayed by scheduling must check its sockets.
            ready = self._ready(inputs, wake, remaining, ready)
            if wake is not None and wake in ready:
                break
            if self._rings:
                self.drops += process_ready([self._rings[sock] for sock in ready], visit)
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
