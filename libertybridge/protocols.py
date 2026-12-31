"""Bounded protocol evidence for the passive meter, independent of service names.

No port by itself identifies a protocol. These labels never imply an app.
"""

import re
import struct

from . import media, short_quic, tunnels

# TURN channels overlap the OpenVPN data opcode. Prefer a validated inner
# media stream. Leave estimates without a visible handshake until last.
_DATAGRAM = (media, tunnels, short_quic)
DETECTORS = tuple(module.detect for module in _DATAGRAM)


def _candidates(always=()):
    """Index detectors by the current header, retaining their priority order."""
    return tuple(
        tuple(
            module.detect
            for module in _DATAGRAM
            if module in always or first in getattr(module, "FIRST_BYTES", range(256))
        )
        for first in range(256)
    )


CANDIDATES = _candidates()
# Include detectors that need to invalidate earlier evidence on any mismatch.
# A short QUIC prefix loses its continuity even on an unrelated header.
RECHECK = _candidates((short_quic,))
ANY_HEADER_PORTS = frozenset().union(*(getattr(m, "ANY_HEADER_PORTS", ()) for m in _DATAGRAM))
STUN_COOKIE = b"\x21\x12\xa4\x42"
_STUN = struct.Struct("!HH4s")
SHORT = {"proto_icmpv6": "ICMPv6", "proto_tls_likely": "likely TLS"}

# The IP protocol field can name a control or encapsulation protocol directly.
# Check for room for its header. Never infer anything about an inner service.
_IP = {
    1: ("proto_icmp", 8, "Control messages (ICMP)"),
    47: ("proto_gre", 4, "Tunneled traffic (GRE)"),
    50: ("proto_esp", 8, "IPsec (ESP)"),
    51: ("proto_ah", 12, "IPsec (AH)"),
    58: ("proto_icmpv6", 8, "Control messages (ICMPv6)"),
}

# Keep transport hints separate. They never increase identification coverage.
TRANSPORT = {6: "unknown_tcp", 17: "unknown_udp"}

LABELS = {
    **{key: name for key, _, name in _IP.values()},
    "proto_dns": "DNS lookups",
    "proto_ntp": "Time sync (NTP)",
    "proto_stun": "Connection setup (STUN)",
    "proto_ssh": "Secure Shell (SSH)",
    "proto_tls": "Encrypted traffic (TLS)",
    "proto_tls_likely": "Likely TLS (midstream)",
    "proto_http": "Web traffic (HTTP)",
    "proto_quic": "Encrypted traffic (QUIC)",
}
for _module in _DATAGRAM:
    LABELS.update(_module.LABELS)
    SHORT.update(_module.SHORT)

_SSH = re.compile(rb"SSH-(?:2\.0|1\.99)-[!-~]+(?: [ -~]*)?\r\n")


def ip(protocol, size):
    item = _IP.get(protocol)
    return item[0] if item and size >= item[1] else "unknown"


def ssh_banner(prefix):
    """Only at the beginning of a TCP stream, never search application data."""
    return _SSH.match(prefix, 0, 255) is not None


def datagram(frame, start, end, server, down):
    """Check an entire UDP body. Avoid copying packet contents."""
    if start < 0 or end > len(frame):
        return "unknown"
    size = end - start
    if server == 123 and 48 <= size <= 1232 and size % 4 == 0:
        mode = frame[start] & 7
        version = frame[start] >> 3 & 7
        if version in (3, 4) and mode == (4 if down else 3) and any(frame[start + 40 : start + 48]):
            return "proto_ntp"
    if size >= 20 and size % 4 == 0:
        kind, length, cookie = _STUN.unpack_from(frame, start)
        if cookie == STUN_COOKIE and kind and not kind & 0xC000 and length + 20 == size:
            return "proto_stun"
    return "unknown"


def _varint(frame, offset, end):
    if offset >= end:
        raise ValueError
    width = 1 << (frame[offset] >> 6)
    if offset + width > end:
        raise ValueError
    value = int.from_bytes(frame[offset : offset + width], "big") & ((1 << (width * 8 - 2)) - 1)
    return value, offset + width


def quic_initial(frame, start, end):
    """Check a complete client Initial with its minimum UDP datagram size."""
    return end - start >= 1200 and quic_long(frame, start, end)


def quic_long(frame, start, end, *, flow_version=None, down=False):
    """Validate a client Initial or follow-up long header (RFC 9000, 9369).

    Stop at the length field. Never inspect protected packet numbers or bodies.
    """
    if start < 0 or end > len(frame) or end - start < 7:
        return False
    version = struct.unpack_from("!I", frame, start + 1)[0]
    kind = frame[start] & 0xF0
    initial = (kind, version) in ((0xC0, 1), (0xD0, 0x6B3343CF))
    if flow_version is None:
        if not initial:
            return False
    else:
        # Client Initials are handled separately with the datagram size check.
        handshake = (kind, version) in ((0xE0, 1), (0xF0, 0x6B3343CF))
        early_data = (kind, version) in ((0xD0, 1), (0xE0, 0x6B3343CF))
        if version != flow_version or not (handshake or (initial if down else early_data)):
            return False
    destination = frame[start + 5]
    if destination > 20 or start + 6 + destination >= end:
        return False
    if flow_version is None and destination < 8:
        return False
    source = frame[start + 6 + destination]
    if source > 20:
        return False
    try:
        offset = start + 7 + destination + source
        if initial:
            token, offset = _varint(frame, offset, end)
            if down and token:
                return False
            offset += token
        size, offset = _varint(frame, offset, end)
    except ValueError:
        return False
    return 20 <= size <= end - offset
