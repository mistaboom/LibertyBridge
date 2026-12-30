"""Stage a static management address and HTTPS binding on br-lb from captured files.

Run as python3 -B -m tools.bridge_config from the source tree. This tool never
activates a network interface or changes live network or service settings.
"""

import argparse
import os
import stat
from pathlib import Path

from libertybridge import appliance
from libertybridge.ipconfig import IPConfig
from libertybridge.portal import require_address

BRIDGE = "br-lb"
FILES = ("interfaces", "resolv.conf", "lan.env")


def render(interfaces, resolver, portal, *, interface, address, gateway, dns):
    """Validate a capture and return three files suitable for offline review."""
    host = appliance._inspect([interfaces, resolver])
    host.config.ifupdown(interface)  # Validate the requested name on subsequent passes too.
    if host.interface not in (interface, BRIDGE) or host.config.mode != "static":
        raise ValueError("Expected the selected static management interface.")
    ip, _, prefix = address.partition("/")
    target = IPConfig.from_form(
        dict(
            mode="static",
            address=require_address(ip),
            prefix=prefix,
            gateway=gateway,
            dns1=dns,
            dns2=host.config.dns2 if dns == host.config.dns1 else "",
        )
    )
    if not target.gateway or not target.dns1:
        raise ValueError("A gateway and DNS server are required.")
    updated, resolver = appliance._render([interfaces, resolver], host, target)
    updated = appliance.rebind_interface(updated, BRIDGE)
    check = appliance._inspect([updated, resolver])
    if check.interface != BRIDGE or check.config != target:
        raise ValueError("The staged management configuration failed verification.")
    return updated, resolver, appliance.rebind_portal(portal, host.interface, BRIDGE)


def _capture(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected regular files in the capture directory.")
        return appliance._read(fd)
    finally:
        os.close(fd)


def stage(source, out, **settings):
    """Read a bounded capture and create a new private staging directory."""
    if out.resolve().is_relative_to("/etc"):
        raise ValueError("Choose a staging directory outside /etc.")
    contents = render(*(_capture(source / name) for name in FILES), **settings)
    out.mkdir(mode=0o700)
    for name, content in zip(FILES, contents, strict=True):
        fd = os.open(out / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as sink:
            sink.write(content)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--address", required=True, metavar="IP/PREFIX")
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--dns", required=True)
    args = parser.parse_args(argv)
    try:
        stage(**vars(args))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
