"""Decode a native or single-tagged frame and validate its IP envelope.

The caller supplies address resolution, including any local policy or cache.
No dependency on packet sockets, a particular observer or a database.
"""

import struct

# Unpack just the client MAC and EtherType in one operation. Both mmap
# copies and synthetic memory views then supply an immutable address key.
_ETHERNET = (struct.Struct("!6x6sH").unpack_from, struct.Struct("!6s6xH").unpack_from)
_TAGGED = struct.Struct("!HH").unpack_from
_IPV4 = struct.Struct("!BxH2xHxB2x4s4s").unpack_from
_IPV6 = struct.Struct("!B3xHBB16s16s").unpack_from
_ZERO_MAC = bytes(6)


class FrameError(ValueError):
    """A fixed category for aggregate diagnostics, never packet contents."""


def decode(frame, vlan, down, resolve, *, wire_size=None):
    """Resolve one frame, or an explicitly limited IPv4 attachment copy.

    For a limited copy validate the IP length against the original frame
    length. No returned payload boundary may extend beyond captured data.
    """
    size = len(frame)
    if size < 14:
        raise FrameError("short_ethernet")
    if (frame[0] | frame[6]) & 1:
        return None
    mac, ethertype = _ETHERNET[down](frame)
    if mac == _ZERO_MAC:
        return None
    offset = 14
    if ethertype in (0x8100, 0x88A8):
        tci, ethertype = _TAGGED(frame, offset)
        # A single VLAN key cannot represent a stack. Never merge it into native.
        if vlan is not None or ethertype in (0x8100, 0x88A8):
            raise FrameError("stacked_vlan")
        vlan = tci & 0xFFF
        offset += 4
    if vlan == 4095:
        raise FrameError("reserved_vlan")
    if ethertype == 0x0800:
        version, length, fragment, protocol, src, dst = _IPV4(frame, offset)
        if version == 0x45:
            header = 20
        elif 0x46 <= version <= 0x4F:
            header = (version & 15) * 4
        else:
            raise FrameError("invalid_ipv4_header")
        if length < header:
            raise FrameError("invalid_ipv4_length")
        end = offset + length
        if end > (size if wire_size is None else wire_size) or offset + header > size:
            raise FrameError("short_ipv4")
        if wire_size is not None:
            end = min(end, size)
        if fragment & 0x3FFF:
            protocol = 0
    elif ethertype == 0x86DD:
        header = 40
        if size < offset + header:
            raise FrameError("short_ipv6")
        version, payload, protocol, hop, src, dst = _IPV6(frame, offset)
        if version >> 4 != 6:
            raise FrameError("invalid_ipv6_header")
        length = header + payload
        if not payload and protocol != 59:
            raise FrameError("zero_ipv6_payload")
        end = offset + length
        if end > size:
            raise FrameError("short_ipv6")
        # Skip only bounded hop-by-hop and destination option headers. Fragments,
        # routing and unrecognized extensions remain opaque but still count.
        remaining = 4
        while protocol in (0, 60) and remaining:
            remaining -= 1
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
            and hop == 255
            and length > header
            and frame[offset + header] in (133, 134, 135, 136, 137)
        ):
            return None
    else:
        return None
    if down:
        src, dst = dst, src
    endpoints = resolve(vlan or 0, mac, src, dst)
    if endpoints is None:
        return None
    return endpoints, length, protocol, offset + header, end
