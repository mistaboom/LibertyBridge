"""Offline routing-origin estimates. Never used for admission or billing.

The IPtoASN feed has already resolved overlapping routes into disjoint
address intervals. Keep exact endpoints so holes, mixed networks and more
specific routes are never bridged by an aggregate match. A routing origin can
serve thousands of unrelated customers. It is not an application identity.
"""

import base64
import struct
import zlib
from bisect import bisect_right
from functools import lru_cache
from ipaddress import IPv4Address, IPv6Address

from . import provider_data

LABELS = {key: label for key, (label, _) in provider_data.ORIGINS.items()}
SOURCE_DATE = provider_data.SOURCE_DATE
_OWNER = {asn: key for key, (_, asns) in provider_data.ORIGINS.items() for asn in asns}


@lru_cache(maxsize=2)
def _index(version):
    """Only the fixed public snapshots are cached, never traffic destinations."""
    encoded = provider_data.IPV4 if version == 4 else provider_data.IPV6
    width = 4 if version == 4 else 16
    records = struct.Struct(f"!{width}s{width}sI")
    starts, ends, labels = [], [], []
    for first, last, asn in records.iter_unpack(zlib.decompress(base64.b64decode(encoded))):
        starts.append(int.from_bytes(first, "big"))
        ends.append(int.from_bytes(last, "big"))
        labels.append(_OWNER[asn])
    return starts, ends, labels


def prepare():
    """Build both immutable network indexes before opening packet queues."""
    for version in (4, 6):
        _index(version)


def lookup(peer: IPv4Address | IPv6Address) -> str:
    """Return a net_* label key or unknown, without contacting any service."""
    if not isinstance(peer, (IPv4Address, IPv6Address)):
        return "unknown"
    starts, ends, labels = _index(peer.version)
    number = int(peer)
    i = bisect_right(starts, number) - 1
    if i >= 0 and number <= ends[i]:
        return labels[i]
    return "unknown"
