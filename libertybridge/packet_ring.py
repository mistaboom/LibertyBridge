"""Bounded Linux PACKET_RX_RING receive queue for a passive meter.

Layout follows linux/if_packet.h, TPACKET_V3. One kernel-owned queue per
adapter. Only completely retired blocks are read. No filesystem mapping.
"""

import logging
import mmap
import socket
import struct
from array import array
from operator import itemgetter

_SOL_PACKET = 263
_PACKET_VERSION = 10
_PACKET_RX_RING = 5
_TPACKET_V3 = 2
_BLOCK = 128 * 1024
_COUNT = 64
_FRAME = 2048
# tpacket_block_desc.hdr.bh1 starts after version and offset_to_priv.
_DESCRIPTOR = struct.Struct("=IIII")  # status, count, first frame, block length
# next, capture seconds/nanoseconds, snaplen, length, status, MAC offset, VLAN TCI
_HEADER = struct.Struct("=IIIIIIH6xI")
_KIND = 48 + 10  # TPACKET_ALIGN(sizeof(tpacket3_hdr)) + sockaddr_ll.sll_pkttype
_USER = 1
_VLAN = 1 << 4
_ATTACH_FILTER = getattr(socket, "SO_ATTACH_FILTER", 26)


def _outgoing_only(sock):
    """Avoid filling the router ring with duplicate incoming downloads.

    Linux filter.h, classic socket filter on this passive socket only. Load
    skb packet type, compare with PACKET_OUTGOING, keep the entire copy on
    equality. The regular direction check in drain also covers older kernels.
    """
    instructions = (
        (0x20, 0, 0, -4096 + 4),  # LD W ABS, SKF_AD_OFF + SKF_AD_PKTTYPE
        (0x15, 0, 1, socket.PACKET_OUTGOING),  # JEQ K
        (0x06, 0, 0, -1),  # RET K, full frame
        (0x06, 0, 0, 0),  # RET K, skip the copy
    )
    # sock_fprog has a native pointer to the array of sock_filter records.
    # setsockopt copies the instructions while the backing array is alive.
    code = array("B", b"".join(struct.pack("=HBBi", *row) for row in instructions))
    program = struct.pack("@HP", len(instructions), code.buffer_info()[0])
    try:
        sock.setsockopt(socket.SOL_SOCKET, _ATTACH_FILTER, program)
    except OSError:
        logging.getLogger(__name__).warning(
            "Using software direction checks on the router capture queue"
        )


def drain_ready(rings, visit):
    """Order concurrently ready blocks by capture time, independent of port.

    Reading a whole LAN block ahead of an earlier router block can hide a
    DNS question or a handshake. Keep at most one block per port in memory.
    There is no wait for an idle port and no sorting on a single ready ring.
    """
    if not rings:
        return 0
    if len(rings) == 1:
        return rings[0].drain(visit)
    frames = []
    lost = 0
    for ring in rings:
        lost += ring.drain(lambda *record: frames.append(record))
    frames.sort(key=itemgetter(4, 5))
    for record in frames:
        visit(*record)
    return lost


class PacketRing:
    """Drain a single block at a time so both bridge members get serviced."""

    def __init__(self, sock, interface, egress_only):
        self.interface = interface
        self.egress_only = egress_only
        self.index = 0
        if egress_only:
            _outgoing_only(sock)
        sock.setsockopt(_SOL_PACKET, _PACKET_VERSION, _TPACKET_V3)
        req = struct.pack("=7I", _BLOCK, _COUNT, _FRAME, _COUNT * _BLOCK // _FRAME, 24, 0, 0)
        sock.setsockopt(_SOL_PACKET, _PACKET_RX_RING, req)
        self.queue = mmap.mmap(
            sock.fileno(),
            _COUNT * _BLOCK,
            flags=mmap.MAP_SHARED,
            prot=mmap.PROT_READ | mmap.PROT_WRITE,
        )

    def close(self):
        self.queue.close()

    def drain(self, visit):
        queue = self.queue
        offset = self.index * _BLOCK
        status, count, first, length = _DESCRIPTOR.unpack_from(queue, offset + 8)
        if not status & _USER:
            return 0
        lost = 0
        try:
            cursor = offset + first
            end = offset + length
            for i in range(count):
                if length > _BLOCK or cursor + 68 > end:
                    return lost + count - i
                step, seconds, nanos, snap, size, flags, header, tag = _HEADER.unpack_from(
                    queue, cursor
                )
                start = cursor + header
                kind = queue[cursor + _KIND]
                if header < 68 or start + snap > end or snap != size or nanos >= 1_000_000_000:
                    lost += 1
                elif kind == socket.PACKET_OUTGOING or not self.egress_only:
                    visit(
                        self.interface,
                        kind,
                        queue[start : start + snap],
                        (tag & 0xFFF) if flags & _VLAN else None,
                        seconds,
                        nanos,
                    )
                if step < 68 and i + 1 < count:
                    return lost + count - i - 1
                cursor += step
            return lost
        finally:
            # TP_STATUS_KERNEL hands ownership back only after the visit ends.
            struct.pack_into("=I", queue, offset + 8, 0)
            self.index = (self.index + 1) % _COUNT
