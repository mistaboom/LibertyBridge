"""Decode a native or single-tagged frame and validate its IP envelope.

The caller supplies address resolution, including any local policy or cache.
No dependency on packet sockets, a particular observer or a database.
"""

import struct

# Unpack just the client MAC and EtherType in one operation. Both mmap
# copies and synthetic memory views then supply an immutable address key.
_ETHERNET = (struct.Struct("!6x6sH").unpack_from, struct.Struct("!6s6xH").unpack_from)
_TAGGED = struct.Struct("!HH")
_IPV4 = struct.Struct("!BxH2xHxB2x4s4s")
_ZERO_MAC = bytes(6)


class FrameError(ValueError):
    """A fixed category for aggregate diagnostics, never packet contents."""


def decode(frame, vlan, down, resolve):
    """Identify the client and remote peer before looking at any TCP data."""
    if len(frame) < 14:
        raise FrameError("short_ethernet")
    if frame[0] & 1 or frame[6] & 1:
        return None
    mac, ethertype = _ETHERNET[down](frame)
    if mac == _ZERO_MAC:
        return None
    offset = 14
    if ethertype in (0x8100, 0x88A8):
        tci, ethertype = _TAGGED.unpack_from(frame, offset)
        # A single VLAN key cannot represent a stack. Never merge it into native.
        if vlan is not None or ethertype in (0x8100, 0x88A8):
            raise FrameError("stacked_vlan")
        vlan = tci & 0xFFF
        offset += 4
    if vlan == 4095:
        raise FrameError("reserved_vlan")
    if ethertype == 0x0800:
        version, length, fragment, protocol, src, dst = _IPV4.unpack_from(frame, offset)
        header = (version & 15) * 4
        if version >> 4 != 4 or header < 20:
            raise FrameError("invalid_ipv4_header")
        if length < header:
            raise FrameError("invalid_ipv4_length")
        if offset + length > len(frame):
            raise FrameError("short_ipv4")
        if fragment & 0x3FFF:
            protocol = 0
    elif ethertype == 0x86DD:
        header = 40
        if len(frame) < offset + header:
            raise FrameError("short_ipv6")
        if frame[offset] >> 4 != 6:
            raise FrameError("invalid_ipv6_header")
        length = header + struct.unpack_from("!H", frame, offset + 4)[0]
        if length == header and frame[offset + 6] != 59:
            raise FrameError("zero_ipv6_payload")
        if offset + length > len(frame):
            raise FrameError("short_ipv6")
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
