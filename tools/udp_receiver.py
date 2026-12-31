"""UDP sink for the isolated bridge lab.

Arguments are IPv4 address, channel, synchronization flag and optional mode.
Auto probes Linux recvmmsg before announcing readiness. Single retains the
original recv_into loop. Pooled uses multiple queues for the same port and
flow mix. Append --report-mode to include the actual mode on the ready line.
All modes count individual datagrams until 600 ms idle.
"""

import argparse
import errno
import os
import select
import socket
import struct
import sys
from contextlib import ExitStack

from tools.lab_endpoint import TAGGED_LANS, require_endpoint

_BATCH = 32
_BUFFER = 2048
_RECEIVE_BYTES = 4 * 1024**2
_POOL = 8


def _batched(sock):
    """Prepare a bounded Linux LP64 recvmmsg vector and probe the actual socket."""
    if (
        sys.platform != "linux"
        or struct.calcsize("P") != 8
        or os.uname().machine not in ("x86_64", "aarch64", "arm64")
    ):
        raise OSError("Unsupported recvmmsg ABI")
    import ctypes as c

    class IOVec(c.Structure):
        _fields_ = [("base", c.POINTER(c.c_ubyte)), ("size", c.c_size_t)]

    class MsgHdr(c.Structure):
        _fields_ = [
            ("name", c.c_void_p),
            ("name_len", c.c_uint),
            ("iov", c.POINTER(IOVec)),
            ("iov_len", c.c_size_t),
            ("control", c.c_void_p),
            ("control_len", c.c_size_t),
            ("flags", c.c_int),
        ]

    class MMsgHdr(c.Structure):
        _fields_ = [("header", MsgHdr), ("length", c.c_uint)]

    if c.sizeof(IOVec) != 16 or c.sizeof(MsgHdr) != 56 or c.sizeof(MMsgHdr) != 64:
        raise OSError("Unexpected recvmmsg layout")
    receive = c.CDLL(None, use_errno=True).recvmmsg
    receive.argtypes = (c.c_int, c.POINTER(MMsgHdr), c.c_uint, c.c_int, c.c_void_p)
    receive.restype = c.c_int
    messages = (MMsgHdr * _BATCH)()
    for message in messages:
        # Typed pointers retain each distinct buffer for the life of the vector.
        message.header.iov = c.pointer(IOVec((c.c_ubyte * _BUFFER)(), _BUFFER))
        message.header.iov_len = 1

    fd = sock.fileno()
    # MSG_WAITFORONE blocks for the first datagram only. Leave the syscall's
    # timespec NULL so SO_RCVTIMEO controls idle expiry, even for short batches.
    wait_for_one = getattr(socket, "MSG_WAITFORONE", 0x10000)

    def read(flags=0):
        while True:
            count = receive(fd, messages, _BATCH, wait_for_one | flags, None)
            if count >= 0:
                return count
            error = c.get_errno()
            if error != errno.EINTR:
                raise OSError(error, os.strerror(error))

    try:
        read(socket.MSG_DONTWAIT | socket.MSG_PEEK)
    except BlockingIOError:
        pass  # Empty socket, as expected before the synchronized start.
    return read


def _prepare(sock, mode):
    if mode == "single":
        return None
    try:
        return _batched(sock)
    except (ImportError, AttributeError, MemoryError, OSError):
        print("Batched UDP unavailable, using recv_into", file=sys.stderr)
        return None


def _count(sock, read):
    packets = 0
    try:
        if read is None:
            buffer = bytearray(_BUFFER)
            while True:
                sock.recv_into(buffer)
                packets += 1
        while count := read():
            packets += count
    except BlockingIOError:
        pass
    return packets


def _pooled(readers):
    """Drain a bounded batch per ready socket so a busy flow cannot starve its peers."""
    packets = 0
    while ready := select.select(list(readers), [], [], 0.6)[0]:
        for sock in ready:
            try:
                packets += readers[sock](socket.MSG_DONTWAIT)
            except BlockingIOError:
                continue
    return packets


def _listen(stack, address, channel, queues):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    if queues > 1:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    # Split the original request. A low per-socket cap can otherwise lose
    # datagrams during a short scheduling delay even when the bridge kept up.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, _RECEIVE_BYTES // queues)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("@ll", 0, 600000))
    sock.bind((address, 18000 + channel))
    return sock


def main(args):
    require_endpoint(tags=TAGGED_LANS)
    socket.inet_pton(socket.AF_INET, args.address)
    with ExitStack() as stack:
        if args.mode == "pooled":
            # Explicit diagnostic. Fail before readiness if the OS cannot
            # distribute these flows or provide the batched receive operation.
            sockets = [_listen(stack, args.address, args.channel, _POOL) for _ in range(_POOL)]
            readers = {sock: _batched(sock) for sock in sockets}
            actual = "pooled"
        else:
            sock = _listen(stack, args.address, args.channel, 1)
            read = _prepare(sock, args.mode)
            actual = "recvmmsg" if read is not None else "single"
        print(f"ready {actual}" if args.report_mode else "ready", flush=True)
        if args.synchronize:
            sys.stdin.readline(64)
        print(_pooled(readers) if actual == "pooled" else _count(sock, read))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address")
    parser.add_argument("channel", type=int, choices=range(64))
    parser.add_argument("synchronize", type=int, choices=(0, 1))
    parser.add_argument("mode", nargs="?", choices=("auto", "single", "pooled"), default="auto")
    parser.add_argument("--report-mode", action="store_true")
    main(parser.parse_args())
