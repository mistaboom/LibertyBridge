"""Isolate the two physical sides while the appliance starts and stops."""

import subprocess
import sys
from pathlib import Path

_BRIDGE = Path("/sys/class/net/br-lb")


def boot_id(root=Path("/")):
    """Identify the lifetime of this kernel's network devices and counters."""
    value = (root / "proc/sys/kernel/random/boot_id").read_text().strip()
    if not value:
        raise ValueError("Cannot identify the current boot")
    return value


def _managed(bridge):
    return (bridge / "bridge").is_dir() and (
        bridge / "ifalias"
    ).read_text().strip() == "LibertyBridge"


def detached(ports):
    """Require the original managed bridge with at least one forwarding side removed."""
    if not ports.indices or not ports.bridge:
        return False
    bridge = _BRIDGE.parent / ports.bridge
    if not _managed(bridge) or int((bridge / "ifindex").read_text()) != ports.indices[-1]:
        return False
    members = {p.name for p in (bridge / "brif").iterdir()}
    return members < {ports.lan, ports.router}


def shutdown():
    """Break the forwarding path before either worker stops, even in Monitor only."""
    if not _BRIDGE.exists():
        return
    if not _managed(_BRIDGE):
        raise RuntimeError("Unmanaged bridge")
    members = _BRIDGE / "brif"

    # Prefer the downstream member. If removal fails, detach the other side.
    # Use actual membership even when a role file or a worker is unavailable.
    def upstream(member):
        try:
            return (
                _BRIDGE.parent / member.name / "ifalias"
            ).read_text().strip() != "LibertyBridge LAN"
        except OSError:
            return True

    for action in ("nomaster", "down"):
        for member in sorted(members.iterdir(), key=upstream):
            if len(list(members.iterdir())) < 2:
                return
            if not member.exists():
                continue
            try:
                subprocess.run(
                    ["/usr/bin/ip", "link", "set", "dev", member.name, action],
                    timeout=3,
                    check=True,
                )
                if action == "down":
                    flags = (_BRIDGE.parent / member.name / "flags").read_text()
                    if not int(flags, 0) & 1 and len(list(members.iterdir())) == 2:
                        return
            except (OSError, ValueError, subprocess.SubprocessError):
                continue
    if len(list(members.iterdir())) > 1:
        raise RuntimeError("Could not isolate the bridge at shutdown")


def guard(lan, router, *, fresh=False):
    from . import traffic_rules

    mode = traffic_rules.current()
    if fresh and mode != "monitor":
        raise RuntimeError("Unexpected bridge gate at startup")
    if mode == "monitor":
        try:
            traffic_rules.apply("startup", lan, router, (), (), (), install_only=True)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            # Only a running bridge may already have an active controller.
            if fresh:
                raise RuntimeError("Failed to install the startup gate") from None
        mode = traffic_rules.current()
    if mode != "startup" and (fresh or mode not in ("block", "quota")):
        raise RuntimeError("Could not verify a protective bridge gate")


if __name__ == "__main__":
    if sys.argv[1:] == ["--shutdown"]:
        shutdown()
    else:
        try:
            fresh = sys.argv[1:2] == ["--fresh"]
            lan, router = sys.argv[2:] if fresh else sys.argv[1:]
            guard(lan, router, fresh=fresh)
        except (OSError, ValueError, RuntimeError):
            sys.exit("Cannot confirm the bridge startup guard.")
