"""Short-lived, device-specific hints from observed DNS questions and replies.

No active DNS lookup or packet recording. Matched domain hints expire within five minutes.
An inferred service is for display only, never an input to access or byte counts.
"""

import re
import struct
from collections import OrderedDict
from dataclasses import dataclass
from hashlib import blake2s
from ipaddress import IPv4Address, IPv6Address

from . import classify, domain_names

_QUERY_SECONDS = 10
_MAX_TTL = 300
_MAX_PENDING = 4096
_MAX_ADDRESSES = 32768
_ADDRESS_SIZE = {1: 4, 28: 16}
_CNAME = 5
_HEADER = struct.Struct("!6H")
_QUESTION = struct.Struct("!HH")
_RECORD = struct.Struct("!HHIH")
# Include service labels such as _sip._tcp. Never pass binary DNS labels,
# terminal escapes or embedded separators to a question consumer.
_QUERY_LABEL = re.compile(rb"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")


def _name(data, offset, starts):
    """Accept pointers to previously parsed label boundaries only."""
    labels = []
    end = None
    size = 1
    jumps = 0
    while offset < len(data):
        count = data[offset]
        if count >= 192:
            target = (count & 63) << 8 | data[offset + 1]
            jumps += 1
            if jumps > 16 or target >= offset or target not in starts:
                raise ValueError
            starts.add(offset)
            if end is None:
                end = offset + 2
            offset = target
            continue
        starts.add(offset)
        offset += 1
        if count == 0:
            return b".".join(labels).lower(), end or offset
        size += count + 1
        if count > 63 or size > 255 or offset + count > len(data):
            raise ValueError
        label = data[offset : offset + count]
        if b"." in label:  # A literal dot in a single wire label is not a separator.
            raise ValueError
        labels.append(label)
        offset += count
    raise ValueError


def _parse(data, reply):
    if not isinstance(data, (bytes, bytearray, memoryview)) or not 12 <= len(data) <= 4096:
        raise ValueError
    data = bytes(data)
    tx, flags, questions, answers, authority, extra = _HEADER.unpack_from(data)
    if (
        bool(flags & 0x8000) != reply
        or flags & 0x7A40  # Nonstandard opcode, truncation or reserved bit.
        or questions != 1
        or answers + authority + extra > 64
        or (not reply and (answers or authority or flags & 15))
    ):
        raise ValueError
    starts = set()
    question, offset = _name(data, _HEADER.size, starts)
    qtype, qclass = _QUESTION.unpack_from(data, offset)
    if (
        qclass != 1
        or qtype in (0, 41, 65535)
        or not all(_QUERY_LABEL.fullmatch(part) for part in question.split(b"."))
    ):
        raise ValueError
    offset += _QUESTION.size
    aliases = {}
    addresses = {}
    for index in range(answers + authority + extra):
        owner, offset = _name(data, offset, starts)
        kind, group, ttl, size = _RECORD.unpack_from(data, offset)
        offset += _RECORD.size
        end = offset + size
        if end > len(data) or (kind == 41 and ttl >> 24):
            raise ValueError
        # Never seed the cache from unrelated glue or authority records.
        if index < answers and group == 1:
            if ttl >= 2**31:
                ttl = 0
            if kind == _CNAME:
                target, next_offset = _name(data, offset, starts)
                if not target or next_offset != end or owner in aliases:
                    raise ValueError
                aliases[owner] = target, ttl
            elif kind == qtype and kind in _ADDRESS_SIZE:
                if size != _ADDRESS_SIZE[kind]:
                    raise ValueError
                peer = bytes(data[offset:end])
                addresses.setdefault(owner, []).append((peer, ttl))
        offset = end
    if offset != len(data):
        raise ValueError
    if not reply or flags & 15 or qtype not in _ADDRESS_SIZE:
        return tx, qtype, question, (), "unknown"

    name = question
    limit = _MAX_TTL
    services = set()
    networks = set()
    for _ in range(16):
        label = classify.domain_service(name, shared=True)
        if classify.identification(label) == "network":
            networks.add(label)
        elif label != "unknown":
            services.add(label)
        if name not in aliases:
            break
        if name in addresses:
            raise ValueError
        name, ttl = aliases[name]
        limit = min(limit, ttl)
    else:
        raise ValueError
    # One service anywhere on this chain outweighs shared delivery hosts.
    # Conflicting services must not fall back to an apparently unique CDN.
    candidates = services or networks
    label = candidates.pop() if len(candidates) == 1 else "unknown"
    results = [(peer, min(ttl, limit)) for peer, ttl in addresses.get(name, ()) if ttl and limit]
    return tx, qtype, question, results, label


def _address_key(peer):
    """Accept address objects from callers and packed addresses from the observer."""
    return peer.packed if isinstance(peer, (IPv4Address, IPv6Address)) else peer


@dataclass(slots=True)
class _AddressHints:
    """Reuse a device's service and site until the next answer expires."""

    labels: dict
    checked: float
    expires: float
    service: str
    site: str

    @classmethod
    def resolve(cls, labels, now):
        # A shared address may have one service but several sites, or vice versa.
        # Keep the underlying answers so a conflict can clear when one expires.
        services, sites = set(), set()
        expires = now + _MAX_TTL
        for (label, site), expiry in labels.items():
            if expiry > now:
                services.add(label)
                sites.add(site)
                expires = min(expires, expiry)
        if not services:
            return None
        return cls(
            labels,
            now,
            expires,
            services.pop() if len(services) == 1 else "unknown",
            sites.pop() if len(sites) == 1 else "",
        )


class DnsHints:
    """Pair DNS messages by client, resolver, port, transaction and question.

    Queries and responses count parsed A/AAAA messages. Matches count paired
    responses supplying at least one usable address, once per response.
    The optional synchronous on_query(device, name) callback runs once per
    valid Internet-class request, even without an answer. It receives at most
    253 lowercase ASCII bytes. It must return promptly and avoid retaining names.
    """

    def __init__(self, on_query=None, *, track_sites=False):
        self.track_sites = track_sites
        self._on_query = on_query
        self.queries = self.responses = self.matches = self.matched_bytes = 0
        self._pending = OrderedDict()
        self._addresses = OrderedDict()

    def clear(self):
        self._pending.clear()
        self._addresses.clear()

    def expire(self, now):
        """Trim inactive keys in insertion order. Lookups also check exact TTLs."""
        for cache in (self._pending, self._addresses):
            while cache and next(iter(cache.values()))[0] <= now:
                cache.popitem(last=False)

    def inspect(self, protocol, device, peer, frame, start, end, down, now):
        """Only complete DNS messages from the server port can seed an address."""
        if start + 8 > end:
            return
        src, dst = struct.unpack_from("!HH", frame, start)
        client, server = (dst, src) if down else (src, dst)
        if server != 53:
            return
        if protocol == 17:
            size = struct.unpack_from("!H", frame, start + 4)[0]
            if not 20 <= size <= 4104 or start + size != end:
                return
            return self.observe(device, peer, client, frame[start + 8 : start + size], down, now)
        elif end - start >= 20:
            # Only a complete length-prefixed message in one TCP segment.
            header = (frame[start + 12] >> 4) * 4
            if header >= 20 and start + header + 2 <= end:
                size = struct.unpack_from("!H", frame, start + header)[0]
                if start + header + 2 + size == end:
                    return self.observe(
                        device,
                        peer,
                        client,
                        frame[start + header + 2 : end],
                        down,
                        now,
                        transport=protocol,
                    )

    def observe(self, device, resolver, port, payload, reply, now, *, transport=17):
        """Return true for a parsed DNS body. Only paired answers can seed hints."""
        if type(port) is not int or not 0 < port <= 65535:
            return
        try:
            tx, qtype, name, results, label = _parse(payload, reply)
        except (ValueError, IndexError, struct.error):
            return
        self.expire(now)
        if not reply and self._on_query is not None:
            self._on_query(device, name)
        if qtype not in _ADDRESS_SIZE:
            return True
        # The digest and question type suffice to match the echoed question.
        question = qtype, blake2s(name, digest_size=16).digest()
        key = device, _address_key(resolver), port, transport, tx
        previous = self._pending.get(key)
        if not reply:
            self.queries += 1
            if previous and previous[1] != question:
                question = None  # Ambiguous transaction until its deadline.
            self._pending[key] = (now + _QUERY_SECONDS, question)
            self._pending.move_to_end(key)
            if len(self._pending) > _MAX_PENDING:
                self._pending.popitem(last=False)
            return True

        self.responses += 1
        if previous is None or previous[1] != question:
            return True
        del self._pending[key]
        site = ""
        # A site's alias may point to a CDN. Keep the requested site as a
        # candidate without turning a shared delivery host into a site.
        if (
            self.track_sites
            and results
            and classify.identification(classify.domain_service(name, shared=True)) != "network"
        ):
            site = domain_names.registrable(name)
        useful = False
        for peer, ttl in results:
            key = device, peer
            # A response for an unrecognized service can still disqualify a
            # shared address. Expire each service and main domain independently.
            previous = self._addresses.get(key)
            labels = previous[1].labels if previous else {}
            token = (label, site)
            if len(labels) >= 8:
                labels = {key: expiry for key, expiry in labels.items() if expiry > now}
            if len(labels) >= 8 and token not in labels:
                # Bound even adversarially shared destinations.
                token = ("unknown", "")
            labels[token] = max(now + ttl, labels.get(token, 0))
            hints = _AddressHints.resolve(labels, now)
            self._addresses[key] = (now + _MAX_TTL, hints)
            self._addresses.move_to_end(key)
            if len(self._addresses) > _MAX_ADDRESSES:
                self._addresses.popitem(last=False)
            useful |= hints.service != "unknown"
        if useful:
            self.matches += 1
        return True

    def _current(self, device, peer, now):
        key = device, _address_key(peer)
        entry = self._addresses.get(key)
        if entry is None:
            return None
        deadline, hints = entry
        if not hints.checked <= now < hints.expires:
            hints = _AddressHints.resolve(hints.labels, now)
            if hints is None:
                del self._addresses[key]
            else:
                # Rechecking a TTL must not renew the overall eviction deadline.
                self._addresses[key] = (deadline, hints)
        return hints

    def lookup(self, device, peer, now):
        """Return the sole current service, or unknown on conflict or expiry."""
        if not self._addresses:
            return "unknown"
        hints = self._current(device, peer, now)
        return hints.service if hints else "unknown"

    def transfer(self, device, peer, now, size, *, previous=None):
        """A bound service can expire or become ambiguous, never switch mid-flow."""
        if previous == "unknown":
            return "unknown"
        label = self.lookup(device, peer, now)
        if label == "unknown" or (previous is not None and previous != label):
            return "unknown"
        self.matched_bytes += size
        return label

    def site(self, device, peer, now):
        """A shared endpoint with multiple live names is too ambiguous."""
        hints = self._current(device, peer, now)
        return hints.site if hints else ""
