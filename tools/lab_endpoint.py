"""Isolation checks shared by the bridge lab's standalone traffic endpoints."""

import os
import socket
from pathlib import Path

# Use only documentation prefixes. An arbitrary VLAN number is not a
# reserved IPv4 subnet and may acquire a real network-owner label.
IPV4_LANS = {0: "192.0.2", 2: "198.51.100", 77: "203.0.113"}
TAGS = tuple(IPV4_LANS)
TAGGED_LANS = tuple(tag for tag in TAGS if tag)


def require_endpoint(*, tags=()):
    """Require namespace root, a private child network and the exact lab links."""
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
    expected = {"lo", "edge", *(f"tag{tag}" for tag in tags)}
    if {name for _, name in socket.if_nameindex()} != expected:
        raise ValueError("Expected only the lab endpoint interfaces.")
