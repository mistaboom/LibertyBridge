"""One verified TCP transfer each way across a directly connected bench network.

Run server on 198.18.77.1, then client on 198.18.77.2, or use scoped link-local
IPv6 on two separate hosts or namespaces. Neither role changes network settings. Rates are decimal payload Mb/s measured by the client.
"""

import argparse
import ipaddress
import signal
import socket
import time

SERVER = "198.18.77.1"
CLIENT = "198.18.77.2"
PORT = 19042
BLOCKS = 512
BLOCK_SIZE = 65536
SIZE = BLOCKS * BLOCK_SIZE
ACK = b"LB-OK"


def blocks(direction):
    # Distinct direction and sequence markers catch swapped or repeated blocks.
    body = (bytes(range(256)) * 256)[5:]
    for i in range(BLOCKS):
        yield direction + i.to_bytes(4, "big") + body


def receive(reader, direction):
    for i, expected in enumerate(blocks(direction)):
        if reader.read(BLOCK_SIZE) != expected:
            raise ValueError(f"Missing or incorrect payload at offset {i * BLOCK_SIZE}")


def check_ack(reader):
    if reader.read(len(ACK)) != ACK:
        raise ValueError("Peer did not confirm the transfer")


def serve(conn):
    with conn.makefile("rb") as reader:
        receive(reader, b"U")
        conn.sendall(ACK)
        for block in blocks(b"D"):
            conn.sendall(block)
        conn.shutdown(socket.SHUT_WR)
        check_ack(reader)
        if reader.read(1):
            raise ValueError("Excess upload")


def measure(conn):
    with conn.makefile("rb") as reader:
        start = time.perf_counter()
        for block in blocks(b"U"):
            conn.sendall(block)
        check_ack(reader)
        middle = time.perf_counter()
        receive(reader, b"D")
        if reader.read(1):
            raise ValueError("Excess download")
        end = time.perf_counter()
        conn.sendall(ACK)
        conn.shutdown(socket.SHUT_WR)
    mbits = SIZE * 8 / 1_000_000
    return mbits / (middle - start), mbits / (end - middle)


def endpoints(role, link_local):
    if role not in ("server", "client"):
        raise ValueError("Unknown bench role")
    if link_local:
        name, here, there = link_local
        local, remote = map(ipaddress.IPv6Address, (here, there))
        if local == remote or not all(
            addr.is_link_local and addr.scope_id is None for addr in (local, remote)
        ):
            raise ValueError("Choose two distinct link-local IPv6 addresses without zone IDs")
        scope = socket.if_nametoindex(name)
        return (
            socket.AF_INET6,
            (str(local), PORT if role == "server" else 0, 0, scope),
            (str(remote), PORT, 0, scope),
        )
    if role == "server":
        return socket.AF_INET, (SERVER, PORT), (CLIENT, PORT)
    return socket.AF_INET, (CLIENT, 0), (SERVER, PORT)


def run(role, link_local=None):
    family, local, remote = endpoints(role, link_local)
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
        if role == "server":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(local)
            sock.listen(1)
            sock.settimeout(45)
            print("READY", flush=True)
            conn, peer = sock.accept()
            with conn:
                if peer[0] != remote[0] or peer[2:] != remote[2:]:
                    raise ValueError("Unexpected peer")
                conn.settimeout(8)
                serve(conn)
        elif role == "client":
            sock.bind(local)
            sock.settimeout(8)
            sock.connect(remote)
            up, down = measure(sock)
            print(f"Upload {up:.2f} Mb/s, download {down:.2f} Mb/s")
    print(f"PASS  Verified {SIZE:,} payload bytes in each direction")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("server", "client"))
    parser.add_argument("--link-local", nargs=3, metavar=("INTERFACE", "LOCAL", "PEER"))
    args = parser.parse_args()
    signal.alarm(120)  # Wall-clock bound even for a peer sending a slow trickle.
    try:
        run(args.role, args.link_local)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Bench test failed: {exc}\n")
