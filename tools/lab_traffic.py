"""Fixed-peer, bounded TCP transfers for isolated bridge lab endpoints."""

import argparse
import json
import os
import socket
import struct
import sys
from pathlib import Path

from libertybridge import classify

PEERS = ("192.0.2.10", "198.51.100.1")
PORT = 9042
MAX_BYTES = 64 * 1024 * 1024
# Fixed-width HTTP requests for the two virtual payload profiles. The host is
# test data only. All sockets still use one of the two literal lab addresses.
HOSTS = {"ordinary": b"transfer.example", "media": b"www.instagram.com"}
REQUEST = b"POST / HTTP/1.1\r\nHost: %-24s\r\nContent-Length: %08d\r\nX-Download: %08d\r\n\r\n"
REQUEST_SIZE = len(REQUEST % (b"", 0, 0))
ACK = struct.Struct("!16sII")
UPLOAD = b"U" * 65536
DOWNLOAD = b"D" * 65536


def _require_endpoint():
    """Refuse to open a TCP socket outside a disposable lab child."""
    mapping = Path("/proc/self/uid_map").read_text().split()
    if (
        len(mapping) != 3
        or mapping[0] != "0"
        or not 0 < int(mapping[1]) < 2**32 - 1
        or mapping[2] != "1"
        or os.getuid() != 0
    ):
        raise ValueError("Expected a single unprivileged user mapped to namespace root.")
    if os.path.samefile("/proc/1/ns/net", "/proc/self/ns/net"):
        raise ValueError("Expected a child network namespace.")
    if {name for _, name in socket.if_nameindex()} != {"lo", "edge"}:
        raise ValueError("Expected only loopback and the lab endpoint.")


def _size(text):
    value = int(text)
    if not 0 <= value <= MAX_BYTES:
        raise argparse.ArgumentTypeError("Use a byte count from 0 to 64 MiB.")
    return value


def _send(conn, block, size):
    while size:
        chunk = block[:size]
        conn.sendall(chunk)
        size -= len(chunk)
    conn.shutdown(socket.SHUT_WR)


def _receive(conn, block, size):
    while size:
        chunk = conn.recv(min(size, len(block)))
        if not chunk or chunk != block[: len(chunk)]:
            raise ValueError("Short or incorrect TCP payload.")
        size -= len(chunk)
    if conn.recv(1):
        raise ValueError("Excess TCP payload.")


def _exact(conn, size):
    data = bytearray()
    while len(data) < size:
        part = conn.recv(size - len(data))
        if not part:
            raise ValueError("Incomplete transfer header.")
        data.extend(part)
    return bytes(data)


def _request(conn, address):
    header = _exact(conn, REQUEST_SIZE)
    lines = header.split(b"\r\n")
    if len(lines) != 6:
        raise ValueError("Invalid request.")
    up = int(lines[2].removeprefix(b"Content-Length: "))
    down = int(lines[3].removeprefix(b"X-Download: "))
    if not (0 <= up <= MAX_BYTES and 0 <= down <= MAX_BYTES):
        raise ValueError("Invalid transfer size.")
    if not any(header == REQUEST % (host, up, down) for host in HOSTS.values()):
        raise ValueError("Unknown request.")
    return classify.service(header) if address == PEERS[1] else "unknown", up, down


def _serve(address):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, PORT))
        listener.listen(4)
        print("READY", flush=True)
        while True:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(1)
                try:
                    key, up, down = _request(conn, address)
                    _receive(conn, UPLOAD, up)
                    conn.sendall(ACK.pack(key.encode("ascii"), up, down))
                    _send(conn, DOWNLOAD, down)
                except (OSError, ValueError):
                    # An exhausted quota can interrupt an otherwise valid transfer.
                    continue


def _fetch(address, up, down, profile):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(1.5)
        conn.connect((address, PORT))
        conn.sendall(REQUEST % (HOSTS[profile], up, down))
        _send(conn, UPLOAD, up)
        label, sent, received = ACK.unpack(_exact(conn, ACK.size))
        key = label.rstrip(b"\0").decode("ascii")
        if key not in classify.LABELS or (sent, received) != (up, down):
            raise ValueError("Invalid transfer acknowledgement.")
        _receive(conn, DOWNLOAD, down)
        return key, sent, received


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("serve").add_argument("address", choices=PEERS)
    fetch = modes.add_parser("fetch")
    fetch.add_argument("address", choices=PEERS)
    fetch.add_argument("upload_bytes", type=_size)
    fetch.add_argument("download_bytes", type=_size)
    fetch.add_argument("--profile", choices=HOSTS, default="ordinary")
    args = parser.parse_args()
    try:
        _require_endpoint()
        if args.mode == "serve":
            _serve(args.address)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    try:
        result = _fetch(args.address, args.upload_bytes, args.download_bytes, args.profile)
        print(json.dumps(result))
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 1
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
