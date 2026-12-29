"""Pure preview of traffic decisions. This module makes no system changes."""

import re
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

# Never infer forwarding permissions from these prefixes. They constrain LAN
# configuration and exclude non-Internet peers from passive statistics.
_PRIVATE = {
    4: (
        IPv4Network("10.0.0.0/8"),
        IPv4Network("172.16.0.0/12"),
        IPv4Network("192.168.0.0/16"),
        IPv4Network("169.254.0.0/16"),
    ),
    6: (IPv6Network("fc00::/7"), IPv6Network("fe80::/10")),
}
_EXCLUDED = {
    4: (
        IPv4Network("0.0.0.0/8"),
        IPv4Network("127.0.0.0/8"),
        IPv4Network("224.0.0.0/4"),
        IPv4Network("240.0.0.0/4"),
    ),
    6: (IPv6Network("::/96"), IPv6Network("::ffff:0:0/96"), IPv6Network("ff00::/8")),
}


def local_prefixes(version, networks):
    """Remote endpoints excluded from both the forwarding counters and estimates."""
    return (*_PRIVATE[version], *(n for n in networks if n.version == version))


def local_peer(peer, networks):
    """Metering only. Include configured public LANs and routed private peers."""
    return any(peer in prefix for prefix in networks) or any(
        peer in prefix for prefix in _PRIVATE[peer.version]
    )


def canonical_mac(text: str) -> str:
    """Normalize a six-octet unicast MAC, including locally administered ones."""
    if not isinstance(text, str):
        raise ValueError("Expected a MAC address")
    value = text.strip().upper()
    if not re.fullmatch(r"[0-9A-F]{2}([:-]?)[0-9A-F]{2}(?:\1[0-9A-F]{2}){4}", value):
        raise ValueError("Expected six hexadecimal MAC octets")
    octets = bytes.fromhex(value.replace("-", "").replace(":", ""))
    if not any(octets) or octets[0] & 1:
        raise ValueError("MAC must be nonzero and unicast")
    return octets.hex(":").upper()


def _network(text: str) -> IPv4Network | IPv6Network:
    if (
        not isinstance(text, str)
        or "%" in text
        or not re.fullmatch(r".+/(?:0|[1-9][0-9]{0,2})", text)
    ):
        raise ValueError("Expected an explicit IP network and prefix length")
    network = ip_network(text, strict=True)
    if any(network.overlaps(excluded) for excluded in _EXCLUDED[network.version]):
        raise ValueError("Network includes addresses unsuitable for a LAN")
    minimum = 24 if network.version == 4 else 64
    if network.prefixlen < minimum and not any(
        network.subnet_of(private) for private in _PRIVATE[network.version]
    ):
        raise ValueError(f"Public LAN prefixes must be /{minimum} or narrower")
    return network


def canonical_network(text: str) -> str:
    """Validate an explicit LAN CIDR and return its canonical spelling."""
    return str(_network(text))


def evaluate(
    remote: str,
    *,
    networks: list[str],
    infrastructure: bool = False,
    approved: bool = False,
    paused: bool = False,
    bytes_left: int | None = 0,
    healthy: bool = True,
) -> str:
    """Preview an upload destination or download source using the same rules.

    The caller establishes infrastructure trust independently of user approval.
    Accounting failures leave local access intact but stop external access
    for all devices, including infrastructure, as in the isolated bridge.
    """
    if not isinstance(remote, str) or "%" in remote or not isinstance(networks, (list, tuple)):
        return "fault"
    try:
        peer = ip_address(remote)
        local_networks = [_network(entry) for entry in networks]
    except ValueError:
        return "fault"
    if any(peer in excluded for excluded in _EXCLUDED[peer.version]):
        return "fault"
    if any(peer in network for network in local_networks):
        return "local"
    if peer.version == 6:
        return "blocked"
    if healthy is not True:
        return "fault"
    if infrastructure is True:
        return "infrastructure"
    if approved is not True:
        return "blocked"
    if paused is not False:
        return "paused"
    if bytes_left is not None:
        if type(bytes_left) is not int:
            return "fault"
        if bytes_left <= 0:
            return "exhausted"
    return "allowed"
