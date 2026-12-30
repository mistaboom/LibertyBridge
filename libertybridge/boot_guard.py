"""Hold commissioned forwarding closed until the controller reconciles its mode."""

import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from ipaddress import ip_network

from . import traffic_rules
from .network import canonical_network
from .portal import LAN_NETWORKS


def report_networks():
    """Only the unprivileged reader runs this branch. Never create or migrate a store."""
    if os.geteuid() == 0:
        raise RuntimeError("Refusing privileged database access")
    from . import state

    uri = state.location().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        rows = db.execute("SELECT address FROM policy WHERE category='network'")
        for (address,) in rows:
            print(canonical_network(address))


def networks(source):
    """Validate again across the privilege boundary. Never accept raw nftables syntax."""
    try:
        local = tuple(ip_network(canonical_network(line.rstrip("\n"))) for line in source)
        if local:
            return local
    except ValueError:
        pass
    print("Onboard prefixes unavailable. Using private LAN ranges for startup.", file=sys.stderr)
    return (*LAN_NETWORKS, ip_network("fc00::/7"))


def guard(lan, router, local):
    mode = traffic_rules.current()
    if mode == "monitor":
        try:
            traffic_rules.apply("block", lan, router, local, (), (), install_only=True)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            # A concurrent controller may have installed the actual gate first.
            pass
        mode = traffic_rules.current()
    if mode not in ("block", "quota"):
        raise RuntimeError("Could not verify a protective bridge gate")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--networks"]:
            report_networks()
        else:
            lan, router = sys.argv[1:]
            guard(lan, router, networks(sys.stdin))
    except (OSError, ValueError, RuntimeError, sqlite3.Error):
        sys.exit(1)
