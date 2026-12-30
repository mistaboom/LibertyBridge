"""Read physical Ethernet port identities without changing link state."""

import json
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path

from .network import canonical_mac

_SYS = Path("/sys/class/net")


@dataclass(frozen=True)
class Port:
    name: str
    mac: str
    link: str
    master: str = ""
    addressed: bool = False
    unavailable: str = ""


def valid_name(name):
    """Match the physical port names accepted by deploy/bridge/ports."""
    return (
        isinstance(name, str)
        and name not in ("lo", "br-lb")
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}", name) is not None
    )


def _port(item):
    name = item["ifname"]
    if not valid_name(name) or item["link_type"] != "ether":
        return None
    device = _SYS / name
    if (
        not (device / "device").is_dir()
        or (device / "wireless").exists()
        or (device / "phy80211").exists()
        or item.get("linkinfo", {}).get("info_kind")
    ):
        return None
    # A device can disappear and its name be reused between netlink and sysfs reads.
    mac = canonical_mac(item["address"]).lower()
    master = item.get("master", "")
    owner = device / "master"
    if (
        int((device / "ifindex").read_text()) != item["ifindex"]
        or (device / "address").read_text().strip() != mac
        or (owner.resolve(strict=True).name if owner.is_symlink() else "") != master
    ):
        raise ValueError("Ethernet ports changed during discovery.")

    reason = ""
    if (device / "addr_assign_type").read_text().strip() != "0" or (
        "permaddr" in item and canonical_mac(item["permaddr"]).lower() != mac
    ):
        reason = "MAC address is not permanent"
    elif any(p.name.startswith("upper_") and p.name != f"upper_{master}" for p in device.iterdir()):
        reason = "Another interface depends on this port"
    elif item.get("min_mtu", 0) > 1500 or 0 < item.get("max_mtu", 0) < 1500:
        reason = "Cannot carry a 1500-byte MTU"

    flags = item["flags"]
    link = "Down"
    if "UP" in flags:
        link = "Connected" if "LOWER_UP" in flags else "Disconnected"
    addressed = any(address["scope"] == "global" for address in item["addr_info"])
    return Port(name, mac, link, master, addressed, reason)


def inventory() -> tuple[Port, ...]:
    """List wired adapters, including down ports and existing bridge members."""
    try:
        raw = subprocess.check_output(
            ["/usr/bin/ip", "-j", "-d", "address", "show"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        report = json.loads(raw)
        if not isinstance(report, list):
            raise ValueError("Expected an interface list.")
        ports = [port for item in report if (port := _port(item))]
        if len({port.name for port in ports}) != len(ports):
            raise ValueError("Duplicate port name.")
    except (
        OSError,
        subprocess.SubprocessError,
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
    ) as exc:
        raise ValueError("Cannot verify Ethernet ports. Refresh and try again.") from exc
    counts = Counter(port.mac for port in ports)
    return tuple(
        replace(port, unavailable="Duplicate MAC address") if counts[port.mac] > 1 else port
        for port in sorted(ports, key=lambda port: port.name)
    )
