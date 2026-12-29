"""Bounded protocol evidence for the passive meter, independent of service names.

No port by itself identifies a protocol. These labels never imply an app.
"""

import re
import struct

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
    "proto_http": "Web traffic (HTTP)",
    "proto_quic": "Encrypted traffic (QUIC)",
}

_SSH = re.compile(rb"SSH-(?:2\.0|1\.99)-[!-~]+(?: [ -~]*)?\r\n")


def ip(protocol, size):
    item = _IP.get(protocol)
    return item[0] if item and size >= item[1] else "unknown"


def ssh_banner(prefix):
    """Only at the beginning of a TCP stream, never search application data."""
    return _SSH.match(prefix, 0, 255) is not None


def datagram(frame, start, end, server, down):
    """Check an entire UDP body. Avoid copying packet contents."""
    size = end - start
    if server == 123 and 48 <= size <= 1232 and size % 4 == 0:
        mode = frame[start] & 7
        version = frame[start] >> 3 & 7
        if (
            version in (3, 4)
            and mode == (4 if down else 3)
            and any(frame[start + 40 : start + 48])
        ):
            return "proto_ntp"
    if (
        size >= 20
        and size % 4 == 0
        and frame[start + 4 : start + 8] == b"\x21\x12\xa4\x42"
    ):
        kind, length = struct.unpack_from("!HH", frame, start)
        if kind and not kind & 0xC000 and length + 20 == size:
            return "proto_stun"
    return "unknown"


def _varint(frame, offset, end):
    if offset >= end:
        raise ValueError
    width = 1 << (frame[offset] >> 6)
    if offset + width > end:
        raise ValueError
    value = int.from_bytes(frame[offset : offset + width], "big") & (
        (1 << (width * 8 - 2)) - 1
    )
    return value, offset + width


def quic_initial(frame, start, end):
    """Check public QUIC v1/v2 client Initial framing (RFC 9000 and 9369).

    Stop at the length field. Never inspect protected packet numbers or bodies.
    """
    if end - start < 1200:
        return False
    version = struct.unpack_from("!I", frame, start + 1)[0]
    if (frame[start] & 0xF0, version) not in ((0xC0, 1), (0xD0, 0x6B3343CF)):
        return False
    destination = frame[start + 5]
    if not 8 <= destination <= 20:
        return False
    source = frame[start + 6 + destination]
    if source > 20:
        return False
    try:
        token, offset = _varint(frame, start + 7 + destination + source, end)
        size, offset = _varint(frame, offset + token, end)
    except ValueError:
        return False
    return 20 <= size <= end - offset
