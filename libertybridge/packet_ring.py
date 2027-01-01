"""Bounded Linux PACKET_RX_RING receive queue for a passive meter.

Layout follows linux/if_packet.h, TPACKET_V3. One kernel-owned queue per
adapter. Only completely retired blocks are read. No filesystem mapping.
"""

import logging
import mmap
import socket
import struct
from contextlib import ExitStack, contextmanager

from .packet_fanout import _ATTACH_FILTER as _ATTACH_FILTER, _OUTGOING, attach, lan_headers

try:
    from . import _packet_reader
except ImportError:
    _scan = None
    _LAN_PREFIX = 0
else:
    _scan = _packet_reader.scan_views
    _LAN_PREFIX = getattr(_packet_reader, "LAN_PREFIX", 0)

_SOL_PACKET = 263
_PACKET_VERSION = 10
_PACKET_RX_RING = 5
_TPACKET_V3 = 2
_BLOCK = 128 * 1024
# Keep block retirement latency unchanged while absorbing short stalls.
# Each reader has two independent rings, one on each bridge port.
DEFAULT_RING_MIB = 16
RING_SIZES = range(2, 33)
_FRAME = 2048
# tpacket_block_desc.hdr.bh1 starts after version and offset_to_priv.
_DESCRIPTOR = struct.Struct("=IIII")  # status, count, first frame, block length
# next, capture seconds/nanoseconds, snaplen, length, status, MAC offset, VLAN TCI
# and sockaddr_ll.sll_pkttype at byte 58 (aligned tpacket3_hdr size 48 + 10).
_HEADER = struct.Struct("=IIIIIIH6xI22xB").unpack_from
_USER = 1
_VLAN = 1 << 4
_STATUS = struct.Struct("=I").unpack_from


def _outgoing_only(sock):
    """Avoid filling the router ring with duplicate incoming downloads.

    Linux filter.h, classic socket filter on this passive socket only. Load
    skb packet type, compare with PACKET_OUTGOING, keep the entire copy on
    equality. The regular direction check in drain also covers older kernels.
    """
    try:
        attach(sock, _OUTGOING)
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
        lost += ring.drain(visit, batch=frames)
    # Each tuple begins with the kernel time and the insertion position.
    # Tied timestamps keep arrival order. Payload bytes are never compared.
    frames.sort()
    for seconds, nanos, _, interface, kind, frame, vlan in frames:
        visit(interface, kind, frame, vlan, seconds, nanos)
    return lost


def process_ready(rings, visit):
    """Use the native reader for timestamped observations when installed.

    Frame views are read-only and valid for one synchronous call. Detectors
    must copy any bounded evidence they retain, never the view or a subview.
    The visitor may return a validated envelope for reuse within this block
    or True for an already handled LAN attachment. The portable reader
    always visits complete copies without supplying a prior envelope.
    """
    if _scan is None or len(rings) > 2:
        return drain_ready(rings, visit)
    with ExitStack() as stack:
        blocks = tuple(stack.enter_context(ring.borrow_block()) for ring in rings)
        return _scan(blocks, visit) if blocks else 0


class PacketRing:
    """Drain a single block at a time so both bridge members get serviced."""

    lan_headers = False

    def __init__(self, sock, interface, egress_only, *, ring_mib=DEFAULT_RING_MIB):
        if type(ring_mib) is not int or ring_mib not in RING_SIZES:
            raise ValueError("Expected 2 to 32 MiB per packet ring")
        size = ring_mib * 1024**2
        self.blocks = size // _BLOCK
        self.interface = interface
        self.egress_only = egress_only
        self.index = 0
        if egress_only:
            _outgoing_only(sock)
        sock.setsockopt(_SOL_PACKET, _PACKET_VERSION, _TPACKET_V3)
        req = struct.pack("=7I", _BLOCK, self.blocks, _FRAME, size // _FRAME, 24, 0, 0)
        sock.setsockopt(_SOL_PACKET, _PACKET_RX_RING, req)
        self.queue = mmap.mmap(
            sock.fileno(),
            size,
            flags=mmap.MAP_SHARED,
            prot=mmap.PROT_READ | mmap.PROT_WRITE,
        )

    def close(self):
        self.queue.close()

    def limit_ingress(self, sock):
        """Opt in only after fanout has started and the native reader supports it."""
        if self.egress_only or _scan is None or _LAN_PREFIX < 14 + 60 + 60:
            return
        try:
            lan_headers(sock, _LAN_PREFIX)
        except OSError:
            logging.getLogger(__name__).warning("Using full LAN attachment copies")
        else:
            self.lan_headers = True

    def ready(self):
        """Check ownership without touching a block's packet data."""
        return bool(_STATUS(self.queue, self.index * _BLOCK + 8)[0] & _USER)

    def recover(self, *, adjacent=False):
        """Find the first retired block after a gap, including across a wrap.

        An overrun can leave a kernel-owned slot at the cursor with retired
        blocks beyond it. Only examine ownership words. Recheck earlier slots
        before advancing in case the kernel handed them over during the scan.
        """
        limit = min(self.blocks, 2) if adjacent else self.blocks
        for distance in range(1, limit):
            slot = (self.index + distance) % self.blocks
            if _STATUS(self.queue, slot * _BLOCK + 8)[0] & _USER:
                for step in range(distance):
                    earlier = (self.index + step) % self.blocks
                    if _STATUS(self.queue, earlier * _BLOCK + 8)[0] & _USER:
                        slot = earlier
                        break
                self.index = slot
                return True
        return False

    def _release(self, offset):
        struct.pack_into("=I", self.queue, offset + 8, 0)
        self.index = (self.index + 1) % self.blocks

    @contextmanager
    def borrow_block(self):
        """Pin at most one retired block per port until the merge finishes."""
        offset = self.index * _BLOCK
        if not self.ready():
            # Keep the second ring in the merge even on a spurious wakeup.
            # An empty descriptor preserves timestamp sorting without reading
            # packet data from, or releasing, a kernel-owned block.
            yield self.interface, self.egress_only, bytes(24)
            return
        try:
            with memoryview(self.queue)[offset : offset + _BLOCK].toreadonly() as data:
                row = self.interface, self.egress_only, data
                yield (*row, True) if self.lan_headers else row
        finally:
            self._release(offset)

    def drain(self, visit, *, batch=None):
        """Visit frames immediately or append owned copies for a multi-ring merge."""
        queue = self.queue
        offset = self.index * _BLOCK
        status, count, first, length = _DESCRIPTOR.unpack_from(queue, offset + 8)
        if not status & _USER:
            return 0
        lost = 0
        try:
            cursor = offset + first
            end = offset + length
            if length > _BLOCK:
                return count
            last = end - 68
            unpack = _HEADER
            interface, egress_only = self.interface, self.egress_only
            outgoing = socket.PACKET_OUTGOING
            append = batch.append if batch is not None else None
            for i in range(count):
                if cursor > last:
                    return lost + count - i
                step, seconds, nanos, snap, size, flags, header, tag, kind = unpack(queue, cursor)
                start = cursor + header
                stop = start + snap
                if header < 68 or stop > end or snap != size or nanos >= 1_000_000_000:
                    lost += 1
                elif not egress_only or kind == outgoing:
                    # A memoryview would alias a reused block after the finally
                    # clause. Keep a single immutable mmap slice for the visitor.
                    frame = queue[start:stop]
                    vlan = tag & 0xFFF if flags & _VLAN else None
                    if append is None:
                        visit(interface, kind, frame, vlan, seconds, nanos)
                    else:
                        append((seconds, nanos, len(batch), interface, kind, frame, vlan))
                if step < 68:
                    return lost + count - i - 1
                cursor += step
            return lost
        finally:
            # TP_STATUS_KERNEL hands ownership back only after the visit ends.
            self._release(offset)
