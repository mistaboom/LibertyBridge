"""Bounded Linux PACKET_RX_RING receive queue for a passive meter.

Layout follows linux/if_packet.h, TPACKET_V3. One kernel-owned queue per
adapter. Only completely retired blocks are read. No filesystem mapping.
"""

import mmap
import socket
import struct

_SOL_PACKET = 263
_PACKET_VERSION = 10
_PACKET_RX_RING = 5
_TPACKET_V3 = 2
_BLOCK = 128 * 1024
_COUNT = 64
_FRAME = 2048
# tpacket_block_desc.hdr.bh1 starts after version and offset_to_priv.
_DESCRIPTOR = struct.Struct("=IIII")  # status, count, first frame, block length
_HEADER = struct.Struct("=I8xIIIH6xI")  # next, snaplen, length, status, MAC offset, VLAN TCI
_KIND = 48 + 10  # TPACKET_ALIGN(sizeof(tpacket3_hdr)) + sockaddr_ll.sll_pkttype
_USER = 1
_VLAN = 1 << 4


class PacketRing:
    """Drain a single block at a time so both bridge members get serviced."""

    def __init__(self, sock, interface, egress_only):
        self.interface = interface
        self.egress_only = egress_only
        self.index = 0
        sock.setsockopt(_SOL_PACKET, _PACKET_VERSION, _TPACKET_V3)
        req = struct.pack("=7I", _BLOCK, _COUNT, _FRAME, _COUNT * _BLOCK // _FRAME, 24, 0, 0)
        sock.setsockopt(_SOL_PACKET, _PACKET_RX_RING, req)
        self.queue = mmap.mmap(sock.fileno(), _COUNT * _BLOCK, flags=mmap.MAP_SHARED,
                               prot=mmap.PROT_READ | mmap.PROT_WRITE)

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
                step, snap, size, flags, header, tag = _HEADER.unpack_from(queue, cursor)
                start = cursor + header
                kind = queue[cursor + _KIND]
                if header < 68 or start + snap > end or snap != size:
                    lost += 1
                elif kind == socket.PACKET_OUTGOING or not self.egress_only:
                    visit(self.interface, kind, queue[start:start + snap],
                          (tag & 0xFFF) if flags & _VLAN else None)
                if step < 68 and i + 1 < count:
                    return lost + count - i - 1
                cursor += step
            return lost
        finally:
            # TP_STATUS_KERNEL hands ownership back only after the visit ends.
            struct.pack_into("=I", queue, offset + 8, 0)
            self.index = (self.index + 1) % _COUNT
