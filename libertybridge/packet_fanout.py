"""Assign both directions of a client's traffic to one passive inspection queue.

Linux if_packet.h + filter.h. Fanout happens before the copy into a TPACKET
ring. Nothing here can redirect, truncate or drop a forwarded packet. The
selector returns a queue number, never a sampling decision.
"""

import socket
import struct
from array import array

_PACKET = 263
_FANOUT = 18
_FANOUT_DATA = 22
_CBPF = 6
_UNIQUE_ID = 0x2000
_ATTACH_FILTER = getattr(socket, "SO_ATTACH_FILTER", 26)
_PACKET_TYPE = -4096 + 4  # SKF_AD_OFF + SKF_AD_PKTTYPE
_MAC = -0x200000  # SKF_LL_OFF, also valid before the socket pulls the link header.
_FULL = (0x06, 0, 0, -1)  # RET K
_NONE = (0x06, 0, 0, 0)
_OUTGOING = (
    (0x20, 0, 0, _PACKET_TYPE),  # LD W ABS
    (0x15, 0, 1, socket.PACKET_OUTGOING),  # JEQ K
    _FULL,
    _NONE,
)


def lan_headers(sock, prefix):
    """Limit only the extra IPv4 copy used for inbound device evidence.

    Keep every outgoing frame whole, including local traffic. Check the
    length before loading the EtherType so even runt frames reach diagnostics.
    Inline tags and IPv6 extension chains use full copies.
    """
    attach(
        sock,
        (
            (0x20, 0, 0, _PACKET_TYPE),
            (0x15, 1, 0, socket.PACKET_HOST),
            (0x15, 0, 5, socket.PACKET_OTHERHOST),
            (0x80, 0, 0, 0),  # LD LEN
            (0x25, 0, 3, prefix),  # JGT K
            (0x28, 0, 0, _MAC + 12),  # LD H ABS
            (0x15, 0, 1, 0x0800),
            (0x06, 0, 0, prefix),
            _FULL,
        ),
    )


def attach(sock, instructions, *, selector=False):
    # sock_fprog contains a native pointer. setsockopt copies the program
    # synchronously while the backing array of sock_filter records is alive.
    code = array("B", b"".join(struct.pack("=HBBi", *row) for row in instructions))
    program = struct.pack("@HP", len(instructions), code.buffer_info()[0])
    if selector:
        sock.setsockopt(_PACKET, _FANOUT_DATA, program)
    else:
        sock.setsockopt(socket.SOL_SOCKET, _ATTACH_FILTER, program)


def _address(destination):
    # Last address word, independent of TCP ports, fragments and VLAN offload.
    # The portal uses (IPv4, port), so conflicting MACs MUST meet in one queue.
    # DNS and application traffic also need the same client, even when the
    # remote endpoint changes. Other EtherTypes are ignored by the decoder.
    ipv4 = _MAC + 14 + (16 if destination else 12)
    ipv6 = _MAC + 14 + (36 if destination else 20)
    return (
        (0x28, 0, 0, _MAC + 12),  # LD H ABS
        (0x15, 3, 0, 0x0800),
        (0x15, 4, 0, 0x86DD),
        (0x28, 0, 0, _MAC + 16),
        (0x15, 6, 4, 0x86DD),
        (0x20, 0, 0, ipv4),
        (0x16, 0, 0, 0),  # RET A. Linux reduces this modulo the queue count.
        (0x20, 0, 0, ipv6),
        (0x16, 0, 0, 0),
        (0x20, 0, 0, ipv4 + 4),
        (0x16, 0, 0, 0),
        (0x20, 0, 0, ipv6 + 4),
        (0x16, 0, 0, 0),
    )


def _selector(router):
    source = _address(False)
    if router:
        return source
    return (
        (0x20, 0, 0, _PACKET_TYPE),
        (0x15, len(source), 0, socket.PACKET_OUTGOING),
        *source,
        *_address(True),
    )


class Fanout:
    """Build private, fixed-size groups in identical order on both ports."""

    def __init__(self, count):
        self.count = count
        self.groups = {}

    def bind(self, sock, address, router):
        # PACKET_FANOUT requires bind first. Don't enqueue duplicates while
        # the new socket is still listening outside the group.
        attach(sock, (_NONE,))
        sock.bind(address)
        group = self.groups.setdefault(router, [])
        flags = _CBPF if group else _CBPF | _UNIQUE_ID
        ident = group[0].getsockopt(_PACKET, _FANOUT) & 0xFFFF if group else 0
        sock.setsockopt(_PACKET, _FANOUT, struct.pack("=II", flags << 16 | ident, self.count))
        if not group:
            attach(sock, _selector(router), selector=True)
        group.append(sock)

    def start(self):
        if len(self.groups) != 2 or any(len(g) != self.count for g in self.groups.values()):
            raise RuntimeError("Incomplete packet fanout group")
        for router, group in self.groups.items():
            for sock in group:
                attach(sock, _OUTGOING if router else (_FULL,))
