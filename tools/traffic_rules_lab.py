"""Packet tests for traffic_rules. Requires a fresh namespace from test-traffic-rules.sh."""

import os
import socket
import subprocess
import sys
import time
from ipaddress import ip_address, ip_network

from libertybridge import redirect, traffic_rules as gate
from libertybridge.observe import Observer
from libertybridge.packet_fanout import Fanout
from tools.bridge_lab import Lab, run
from tools.lab_endpoint import IPV4_LANS, TAGS


MAC = "02:00:00:00:10:01"


def addr(tag, version, number):
    if version == 4:
        return f"{IPV4_LANS[tag]}.{number}"
    return f"2001:db8:{tag}::{number}"


def configure(lab):
    lab.nodes["meter"] = ()
    lab.bridge("meter", "br-test")
    for name, number in (("lan", 1), ("router", 2)):
        lab.node(name)
        connect_endpoint(lab, name, name, f"02:00:00:00:10:0{number}")


def connect_endpoint(lab, name, interface, mac):
    """Wire a new bridge port while preserving the endpoint's network identity."""
    lab.connect("meter", interface, name, "edge")
    lab.attach("meter", interface, "br-test")
    lab.ip(name, "link", "set", "edge", "address", mac, "up")
    for tag in TAGS:
        port = "edge"
        if tag:
            port = f"tag{tag}"
            lab.ip(
                name,
                "link",
                "add",
                "link",
                "edge",
                "name",
                port,
                "type",
                "vlan",
                "id",
                str(tag),
            )
            lab.ip(name, "link", "set", port, "up")
        for ident in [1] if name == "lan" else [2, 3]:
            lab.ip(name, "addr", "add", addr(tag, 4, ident) + "/24", "dev", port)
            lab.ip(name, "addr", "add", addr(tag, 6, ident) + "/64", "dev", port, "nodad")


def probe(lab, tag, version, ident, expected, *, payload=56):
    remote = addr(tag, version, ident)
    result = run(
        *lab.nodes["lan"], "ping", "-q", "-n", "-c1", "-W0.15", f"-s{payload}", remote, check=False
    )
    if result.returncode != int(not expected):
        raise RuntimeError(
            f"tag {tag}, {remote}, expected {expected}, ping returned {result.returncode}"
        )


def check(lab, permitted, *, payload=56):
    for version in (4, 6):
        for tag in TAGS:
            probe(lab, tag, version, 2, True, payload=payload)
            probe(lab, tag, version, 3, (tag, version) in permitted, payload=payload)


def check_fanout(lab, networks, pairs):
    """Exercise the actual Linux selector on both ports and both IP families."""
    fanout = Fanout(3)
    sources = []
    try:
        for _ in range(3):
            source = Observer("lan", router="router", buffered=True, fanout=fanout)
            source.watch_macs = {MAC}
            sources.append(source)
        fanout.start()
        # Let each reader install its LAN filter, then exercise both directions
        # with frames longer than the attachment prefix.
        for source in sources:
            source.poll(tuple(networks), 0)
        payload = 1400
        check(lab, pairs, payload=payload)
        for position, source in enumerate(sources):
            expected = {}
            for tag, version in pairs:
                address = ip_address(addr(tag, version, 1))
                if (int(address) & 0xFFFFFFFF) % len(sources) != position:
                    continue
                size = payload + (28 if version == 4 else 48)
                label = "proto_icmp" if version == 4 else "proto_icmpv6"
                expected[tag, MAC, str(address), label] = (size, size)
            if source.poll(tuple(networks), 0.12) != expected or source.drops:
                raise RuntimeError("Unexpected per-reader inspection coverage")
            devices = {key[:3] for key in expected if key[3] == "proto_icmp"}
            if source.attachments != devices:
                raise RuntimeError("LAN ingress did not follow the same client")
    finally:
        for source in sources:
            source.close()
    print(
        "PASS  Fanout keeps bidirectional IPv4 and IPv6 and LAN attachment evidence together",
        flush=True,
    )


def captive(lab, networks):
    """Use real TCP through the gate and the HTTP service's kernel peer check."""
    portal, client, gateway = "10.99.0.1", "10.99.0.2", "10.99.0.3"
    os.environ["LB_CREW_HOST"] = portal
    remote = addr(0, 4, 3)
    for name, ip in (("meter", portal), ("lan", client), ("router", gateway)):
        lab.ip(name, "addr", "add", ip + "/24", "dev", "br-test" if name == "meter" else "edge")
    lab.ip("meter", "route", "add", "default", "via", gateway)
    mac = run("ip", "link", "show", "br-test").stdout.split("link/ether ")[1].split()[0]
    networks = [*networks, ip_network("10.99.0.0/24")]
    prompts = gate.Prompt("br-test", portal, mac)

    def install(prompt=prompts, *, grants=(), bypass=(), mode="quota"):
        gate.apply(mode, "lan", "router", networks, grants, bypass, prompt=prompt)
        if mode == "quota":
            gate.verify_grants("lan", "router", grants, bypass)
        if gate.current() != mode:
            raise RuntimeError("Failed to verify the portal gate")

    def attempt(expected, host=remote, port=80, source=client):
        # No listener on the virtual router. A refused connection proves that
        # the packet got through. A dropped one times out with no response.
        process = lab.spawn(
            *lab.nodes["lan"],
            sys.executable,
            "-IB",
            "-c",
            """
import socket, sys
with socket.socket() as s:
    s.bind((sys.argv[1], 0))
    s.settimeout(0.45)
    try:
        s.connect((sys.argv[2], int(sys.argv[3])))
    except ConnectionRefusedError:
        print('forwarded')
    except TimeoutError:
        print('blocked')
    else:
        print('listener')
""",
            source,
            host,
            str(port),
            stdout=subprocess.PIPE,
        )
        outcome = process.communicate(timeout=3)[0].strip()
        if outcome == "listener":
            with listener.accept()[0] as conn:
                outcome = "prompt" if redirect._diverted(conn) else "direct"
        if outcome != expected:
            raise RuntimeError(f"{host}:{port} expected {expected}, got {outcome}")

    with socket.socket() as listener:
        listener.settimeout(1)
        listener.bind((portal, 80))
        listener.listen()
        install(None)
        attempt("blocked")
        install()
        observer = Observer("lan", portal, router="router", local_macs=(mac,), buffered=True)
        try:
            attempt("prompt")
            attempt("direct", portal)
            attempt("blocked", port=443)
            attempt("forwarded", addr(0, 4, 2))
            if observer.poll(networks, 0.1) or observer.drops:
                raise RuntimeError("Local portal traffic counted as internet usage")
        finally:
            observer.close()
        install(grants=[(0, MAC, client)])
        attempt("forwarded")
        install(bypass=[MAC])
        attempt("forwarded")
        install()
        attempt("prompt")
        # Add networks after installation. No new IP ranges are listed and
        # the router cannot forward a reply from the native interface.
        for number, tag in enumerate((2, 77, 4094, 301), 1):
            port = f"tag{tag}"
            subnet = f"172.29.{number}"
            source = subnet + ".2"
            destination = f"203.0.113.{100 + number}"
            for node, ident in (("router", "1"), ("lan", "2")):
                if tag not in TAGS:
                    proto = "802.1ad" if tag == 301 else "802.1Q"
                    lab.ip(
                        node,
                        "link",
                        "add",
                        "link",
                        "edge",
                        "name",
                        port,
                        "type",
                        "vlan",
                        "protocol",
                        proto,
                        "id",
                        str(tag),
                    )
                    lab.ip(node, "link", "set", port, "up")
                lab.ip(node, "addr", "add", subnet + "." + ident + "/24", "dev", port)
            lab.ip(
                "lan",
                "route",
                "add",
                destination + "/32",
                "via",
                subnet + ".1",
                "dev",
                port,
                "src",
                source,
            )
            lab.ip("router", "addr", "add", destination + "/32", "dev", port)
            attempt("prompt", destination, source=source)
            install(grants=[(0, MAC, source)])
            attempt("prompt", destination, source=source)
            install(grants=[(tag, MAC, source)])
            attempt("forwarded", destination, source=source)
            install()
        attempt("blocked", destination, port=443, source=source)
        print(
            "PASS  Redirects on new private VLANs 2, 77, 4094 and 802.1ad 301 with scoped grants",
            flush=True,
        )
        time.sleep(gate.LEASE_SECONDS + 0.2)
        attempt("blocked", destination, source=source)
        attempt("blocked")
        install(mode="block")
        attempt("blocked")
        attempt("direct", portal)
        install()
        install(mode="monitor")
        if "clsact" in run("tc", "qdisc", "show", "dev", "br-test").stdout:
            raise RuntimeError("VLAN reply filters remain in Monitor only")
        attempt("forwarded")
        attempt("direct", portal)
    print(
        "PASS  Local HTTP discovery, grants, expiry, TLS isolation and zero billed bytes",
        flush=True,
    )


def test(lab):
    configure(lab)
    all_pairs = {(tag, version) for tag in TAGS for version in (4, 6)}
    networks = [ip_network(addr(t, v, 2)) for t, v in all_pairs]
    run("nft", "add", "table", "bridge", "other")
    gate.LEASE_SECONDS = 3

    def install(mode, pairs=(), bypass=()):
        grants = [(tag, MAC, addr(tag, ver, 1)) for tag, ver in pairs]
        gate.apply(mode, "lan", "router", networks, grants, bypass)
        if mode == "quota":
            gate.verify_grants("lan", "router", grants, bypass)
        if gate.current() != mode:
            raise RuntimeError("Mode mismatch")
        run("nft", "list", "table", "bridge", "other")

    def measured(permitted):
        observer = Observer("lan", router="router", buffered=True)
        try:
            check(lab, permitted)
            totals = observer.poll(tuple(networks), 0.1)
            expected = {}
            for tag, version in permitted:
                size = 84 if version == 4 else 104
                protocol = "proto_icmp" if version == 4 else "proto_icmpv6"
                expected[tag, MAC, str(ip_address(addr(tag, version, 1))), protocol] = (size, size)
            if totals != expected or observer.drops:
                raise RuntimeError(
                    f"Incorrect forwarded bytes: expected {expected}, received {totals}"
                )
        finally:
            observer.close()

    install("monitor")
    measured(all_pairs)
    check_fanout(lab, networks, all_pairs)
    print(
        "PASS  Native and tagged IPv4/IPv6 IP lengths match exactly in both directions", flush=True
    )
    print("PASS  Initial passthrough and isolation", flush=True)
    # Stop reading during a burst larger than the default socket receive queue.
    # Both ports have to preserve the complete backlog while the ledger commits.
    observer = Observer("lan", router="router", buffered=True)
    try:
        run(
            *lab.nodes["lan"],
            "ping",
            "-q",
            "-n",
            "-i0.001",
            "-s1400",
            "-c600",
            "-W1",
            addr(2, 4, 3),
        )
        amounts = observer.poll(tuple(networks), 0.25)
        if (
            amounts != {(2, MAC, addr(2, 4, 1), "proto_icmp"): (1428 * 600, 1428 * 600)}
            or observer.drops
        ):
            raise RuntimeError(f"Buffered burst mismatch {amounts} lost={observer.drops}")
        print("PASS  1,200 tagged packets buffered without a reader, no missing bytes", flush=True)
    finally:
        observer.close()
    install("block", all_pairs, [MAC])
    measured(set())
    print(
        "PASS  Block internet keeps local IPv4 and IPv6 on native and tagged networks", flush=True
    )
    # A device without a browser can be seen before its first grant. Send only
    # blocked probes so local traffic cannot supply the attachment evidence.
    install("quota")
    observer = Observer("lan", router="router", buffered=True)
    try:
        observer.watch_macs = {MAC}
        observer.poll(tuple(networks), 0)
        for tag in (0, 2):
            probe(lab, tag, 4, 3, False, payload=1400)
        totals = observer.poll(tuple(networks), 0.1)
        expected = {(tag, MAC, addr(tag, 4, 1)) for tag in (0, 2)}
        if totals or observer.drops or observer.attachments != expected:
            raise RuntimeError(
                f"Blocked probes: attachments={observer.attachments}, bytes={totals}"
            )
        gate.apply("quota", "lan", "router", networks, observer.attachments, ())
    finally:
        observer.close()
    measured({(0, 4), (2, 4)})
    print(
        "PASS  Blocked native and tagged IPv4 probes enable scoped grants without billing",
        flush=True,
    )
    subset = {(2, 4), (77, 6), (0, 4)}
    install("quota", subset)
    measured(subset)
    print("PASS  Quota checks IPv4 and IPv6 attachment grants", flush=True)
    # Every observed address appears in the grant set, but never together
    # with its corresponding VLAN and MAC. No partial matches may get through.
    wrong = (
        [(77 if t == 2 else 2, MAC, addr(t, v, 1)) for t, v in all_pairs]
        + [(t, "02:00:00:00:10:09", addr(t, v, 1)) for t, v in all_pairs]
        + [(t, MAC, addr(t, v, 7)) for t, v in all_pairs]
    )
    gate.apply("quota", "lan", "router", networks, wrong, ())
    check(lab, set())
    print("PASS  A wrong VLAN, MAC or IP cannot borrow a grant", flush=True)
    install("quota", (), [MAC])
    check(lab, all_pairs)
    time.sleep(gate.LEASE_SECONDS + 0.2)
    check(lab, set())
    try:
        gate.verify_grants("lan", "router", (), [MAC])
    except RuntimeError:
        pass
    else:
        raise RuntimeError("Expired grants were reported as current")
    print("PASS  Infrastructure grant, lease expiry and local service continuity", flush=True)
    install("monitor")
    check(lab, all_pairs)
    print("PASS  Monitor removes only the test gate", flush=True)
    captive(lab, networks)


if __name__ == "__main__":
    lab = Lab(sys.argv[1:])
    try:
        test(lab)
    finally:
        lab.close()
