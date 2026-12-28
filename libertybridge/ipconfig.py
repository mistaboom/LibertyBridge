"""Management network drafts. Rendering a draft never changes the running host."""

import json
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, ip_address


def _host(value: str, label: str, *, ipv4: bool = False) -> IPv4Address | IPv6Address:
    """Accept literal, unscoped host addresses only, including private LAN ranges."""
    family = "IPv4" if ipv4 else "IPv4 or IPv6"
    message = f"Enter a unicast {family} address for {label}."
    if not isinstance(value, str) or "%" in value:
        raise ValueError(message)
    try:
        host = IPv4Address(value) if ipv4 else ip_address(value)
    except ValueError as exc:
        raise ValueError(message) from exc
    if (
        host.is_unspecified
        or host.is_loopback
        or host.is_multicast
        or host.is_link_local
        or host.is_reserved
        or (isinstance(host, IPv4Address) and host.packed[0] == 0)
        or (isinstance(host, IPv6Address) and host.ipv4_mapped is not None)
    ):
        raise ValueError(message)
    return host


def _check_endpoint(host: IPv4Address, network: IPv4Network, label: str) -> None:
    # Point-to-point /31 and single-host /32 networks have no broadcast endpoint.
    if network.prefixlen < 31 and host in (network.network_address, network.broadcast_address):
        raise ValueError(f"Choose a host address for {label} within the subnet.")


@dataclass(frozen=True)
class IPConfig:
    """A single management uplink, independent of the portal's traffic policy."""

    mode: str = "dhcp"
    address: str = ""
    prefix: int | None = None
    gateway: str = ""
    dns1: str = ""
    dns2: str = ""

    def __post_init__(self) -> None:
        if not all(isinstance(v, str) for v in (self.address, self.gateway, self.dns1, self.dns2)):
            raise ValueError("IP address fields must be text.")
        network = None
        if self.mode == "static":
            if type(self.prefix) is not int or not 1 <= self.prefix <= 32:
                raise ValueError("Enter a prefix length from 1 to 32 for the static address.")
            host = _host(self.address, "the appliance", ipv4=True)
            network = IPv4Network((host, self.prefix), strict=False)
            _check_endpoint(host, network, "the appliance")
            if self.gateway:
                router = _host(self.gateway, "the gateway", ipv4=True)
                if router == host or router not in network:
                    raise ValueError("Choose a different host on the same subnet for the gateway.")
                _check_endpoint(router, network, "the gateway")
        elif self.mode == "dhcp":
            if self.address or self.prefix is not None or self.gateway:
                raise ValueError("DHCP supplies the IP address, prefix and gateway.")
            if self.dns1 or self.dns2:
                raise ValueError("Clear both DNS fields for DHCP or use a static IPv4 address.")
        else:
            raise ValueError("Select DHCP or a static IPv4 address.")

        if self.dns2 and not self.dns1:
            raise ValueError("Enter the preferred DNS server first.")
        for field, label in (("dns1", "preferred DNS"), ("dns2", "secondary DNS")):
            value = getattr(self, field)
            if value:
                server = _host(value, label)
                if network and isinstance(server, IPv4Address) and server in network:
                    _check_endpoint(server, network, label)
                object.__setattr__(self, field, str(server))
        if self.dns1 and self.dns1 == self.dns2:
            raise ValueError("Choose two different DNS servers or leave the second blank.")

    @classmethod
    def from_form(cls, form: Mapping[str, str]) -> "IPConfig":
        """Keep DHCP independent of any stale static inputs submitted by the browser."""

        def field(name: str) -> str:
            value = form.get(name, "")
            if not isinstance(value, str):
                raise ValueError("IP address fields must be text.")
            return value.strip(" ")

        mode = field("mode")
        dns = {"dns1": field("dns1"), "dns2": field("dns2")}
        if mode != "static":
            return cls(mode=mode, **dns)
        prefix = field("prefix")
        if not re.fullmatch(r"[1-9][0-9]?", prefix):
            raise ValueError("Enter a prefix length from 1 to 32 for the static address.")
        return cls(
            mode=mode,
            address=field("address"),
            prefix=int(prefix),
            gateway=field("gateway"),
            **dns,
        )

    @classmethod
    def from_json(cls, raw: str) -> "IPConfig":
        """Revalidate persisted fields before any consumer renders a configuration."""
        try:
            values = json.loads(raw)
            return cls(**values)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError("The saved network draft is invalid.") from exc

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @property
    def nameservers(self) -> tuple[str, ...]:
        return tuple(server for server in (self.dns1, self.dns2) if server)

    def ifupdown(self, interface: str) -> str:
        """Render one Debian interfaces stanza. The caller selects the physical interface."""
        if not (
            isinstance(interface, str)
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", interface)
            and interface != "lo"
        ):
            raise ValueError("Choose a valid management interface.")
        lines = [f"auto {interface}", f"iface {interface} inet {self.mode}"]
        if self.mode == "static":
            lines.append(f"    address {self.address}/{self.prefix}")
            if self.gateway:
                lines.append(f"    gateway {self.gateway}")
        if self.nameservers:
            lines.append(f"    dns-nameservers {' '.join(self.nameservers)}")
        return "\n".join(lines) + "\n"

    def resolv_conf(self) -> str | None:
        """Return explicit resolver lines or None to keep system-managed DNS."""
        return "".join(f"nameserver {ip}\n" for ip in self.nameservers) or None
