"""Address selection and peer checks for both public-facing listeners."""

import ipaddress
import os

PEER_HINT_SECONDS = 4
LAN_NETWORKS = tuple(
    ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def is_lan(value: str) -> bool:
    if not isinstance(value, str):
        return False
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return any(address in network for network in LAN_NETWORKS)


def require_address(value: str) -> str:
    if not is_lan(value):
        raise ValueError("The LAN portal requires a private IPv4 address.")
    return value


def portal_address() -> str:
    return require_address(os.environ.get("LB_CREW_HOST", ""))


def interface_address(interfaces: list, name: str) -> str:
    """Fail closed if the selected adapter cannot be identified unambiguously."""
    addresses = [
        item["local"]
        for link in interfaces
        if link["ifname"] == name and "UP" in link["flags"]
        for item in link.get("addr_info", [])
        if item.get("family") == "inet" and item.get("scope") == "global"
    ]
    if len(addresses) != 1:
        raise ValueError("The selected interface needs exactly one active IPv4 address.")
    return require_address(addresses[0])
