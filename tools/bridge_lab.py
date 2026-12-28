"""Rootless namespace supervisor. The application runs separately with no capabilities."""

import json
import os
import select
import socket
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path

from libertybridge.grants import Device, Policy
from tools.bridge_rules import TABLE, compile_policy, counters
from tools.lab_traffic import HOSTS, MAX_BYTES, PEERS

CLIENTS = dict(phone=11, laptop=12, other=13, guest=14, server=15)
TARGETS = (*PEERS, "2001:db8:1::10", "2001:db8:2::1")
PYTHON = ("/usr/bin/python3", "-B", "-E", "-s", "-m")
NO_CAPS = ("setpriv", "--bounding-set=-all", "--no-new-privs", "--")


def require_isolation(args):
    uid, parent_net, parent_mount, parent_user = args
    current = tuple(os.readlink(f"/proc/self/ns/{name}") for name in ("net", "mnt", "user"))
    if (
        os.getpid() != 1
        or os.getuid() != 0
        or not 0 < int(uid) < 2**32 - 1
        or Path("/proc/self/uid_map").read_text().split() != ["0", uid, "1"]
        or any(a == b for a, b in zip(current, (parent_net, parent_mount, parent_user)))
        or socket.if_nameindex() != [(1, "lo")]
    ):
        raise RuntimeError("Refusing to operate outside a new rootless lab")
    return current[0]


def run(*argv, data=None, check=True):
    return subprocess.run(
        argv, text=True, input=data, stdout=subprocess.PIPE, check=check, timeout=10
    )


class Lab:
    def __init__(self, args):
        self.namespace = require_isolation(args)
        self.processes = []
        self.nodes = {}
        self.peers = {}
        self.held = False

    def spawn(self, *args, **kwargs):
        process = subprocess.Popen(args, text=True, **kwargs)
        self.processes.append(process)
        return process

    def close(self):
        for p in reversed(self.processes):
            if p.poll() is None:
                p.kill()
            p.wait()

    def node(self, name):
        p = self.spawn("unshare", "--net", "--", "sleep", "infinity")
        ns = f"/proc/{p.pid}/ns/net"
        for _ in range(150):
            if os.readlink(ns) != self.namespace:
                break
            time.sleep(0.01)
        else:
            raise RuntimeError("Failed to isolate virtual node")
        self.nodes[name] = ("nsenter", "--net=" + ns, "--")
        self.ip(name, "link", "set", "lo", "up")
        return ns

    def ip(self, node, *args):
        run(*self.nodes[node], "ip", *args)

    def bridge(self, node, device):
        self.ip(node, "link", "add", device, "type", "bridge")
        self.ip(node, "link", "set", device, "up")

    def connect(self, node, port, peer, end):
        self.ip(node, "link", "add", port, "type", "veth", "peer", "name", end)
        self.ip(node, "link", "set", end, "netns", self.nodes[peer][1].split("=", 1)[1])

    def attach(self, node, port, bridge):
        self.ip(node, "link", "set", port, "master", bridge, "up")

    def exercise_size(self, people=140):
        # Do this before any virtual ports exist. Load a full roster into the
        # actual kernel, independent of the later small packet-level fixture.
        peers = {}
        devices = []
        for i in range(people * 2):
            mac = f"02:00:00:00:{i // 256:02X}:{i % 256:02X}"
            peers[mac] = f"10.250.{i // 250}.{1 + i % 250}"
            devices.append(Device(mac, i + 1, i // 2 + 1, 32_000_000_000))
        policy = Policy(("192.0.2.0/24",), (), tuple(devices))
        self.load("1" * 32, policy, peers, replace=False)
        dump = json.loads(run("nft", "-j", "list", "table", "bridge", TABLE).stdout)
        snapshot, _ = counters(dump)
        if (
            len(snapshot.devices) != len(devices)
            or sum("quota" in item for item in dump["nftables"]) != people
        ):
            raise RuntimeError("Incomplete full-size bridge policy")
        print(
            f"PASS  Kernel loaded {people} shared quotas and {len(devices)} device counter pairs",
            flush=True,
        )

    def configure(self):
        # Install default-deny forwarding before creating the two virtual ports.
        self.nodes["meter"] = ()
        self.exercise_size()
        self.load("0" * 32, Policy((), (), ()), {}, replace=True)
        self.hold()
        for name in ("switch", "router", "remote", *CLIENTS):
            self.node(name)
        self.bridge("meter", "br-meter")
        self.bridge("switch", "br-crew")
        self.connect("meter", "lan", "switch", "uplink")
        self.connect("meter", "wan", "router", "inside")
        self.attach("meter", "lan", "br-meter")
        self.attach("meter", "wan", "br-meter")
        self.attach("switch", "uplink", "br-crew")
        self.connect("router", "outside", "remote", "edge")
        for node, port, addr in (
            ("router", "inside", "203.0.113.1/24"),
            ("router", "outside", "198.51.100.254/24"),
            ("remote", "edge", "198.51.100.1/24"),
        ):
            self.ip(node, "link", "set", port, "up")
            self.ip(node, "addr", "add", addr, "dev", port)
        self.ip("remote", "addr", "add", "192.0.2.10/32", "dev", "edge")
        self.ip("remote", "route", "add", "203.0.113.0/24", "via", "198.51.100.254")
        self.ip("router", "route", "add", "192.0.2.10/32", "via", "198.51.100.1")
        for addr in ("2001:db8:1::10/64", "2001:db8:2::1/128"):
            self.ip("router", "-6", "addr", "add", addr, "dev", "inside", "nodad")
        # This sysctl belongs only to the new virtual router's network namespace.
        run(*self.nodes["router"], "sysctl", "-qw", "net.ipv4.ip_forward=1")
        for name, number in CLIENTS.items():
            mac = f"02:00:00:00:00:{number}"
            address = f"203.0.113.{number}"
            self.connect("switch", name, name, "edge")
            self.attach("switch", name, "br-crew")
            self.ip(name, "link", "set", "edge", "address", mac, "up")
            self.ip(name, "addr", "add", address + "/24", "dev", "edge")
            self.ip(name, "-6", "addr", "add", f"2001:db8:1::{number}/64", "dev", "edge", "nodad")
            self.ip(name, "-6", "route", "add", "2001:db8:2::1/128", "via", "2001:db8:1::10")
            for peer in PEERS:
                self.ip(name, "route", "add", peer + "/32", "via", "203.0.113.1")
            self.peers[mac] = address
        for peer in PEERS:
            p = self.spawn(
                *self.nodes["remote"],
                *PYTHON,
                "tools.lab_traffic",
                "serve",
                peer,
                stdout=subprocess.PIPE,
            )
            if (
                not select.select([p.stdout], [], [], 5)[0]
                or p.stdout.readline().strip() != "READY"
            ):
                raise RuntimeError("Could not start virtual TCP endpoint")
        print("PASS  Private switch, two-port bridge, router and TCP endpoints ready", flush=True)

    def load(self, generation, policy, peers, *, replace):
        batches = compile_policy(generation, policy, peers, replace=replace)
        for batch in batches:
            self.rules(batch)
        dump = json.loads(run("nft", "-j", "list", "table", "bridge", TABLE).stdout)
        record, _ = counters(dump)
        if (
            record.generation != generation
            or record.infrastructure != (0, 0)
            or record.devices != {d.device: (0, 0) for d in policy.devices}
        ):
            raise RuntimeError("Incomplete counter generation")
        self.generation = generation
        self.held = True

    def rules(self, text):
        run("nft", "-f", "-", data=text)

    def hold(self):
        if not self.held:
            self.rules(f"flush set bridge {TABLE} lease\n")
            self.held = True

    def dispatch(self, op, *args):
        # No arbitrary commands, paths, expressions or interfaces from the client.
        if op == "install":
            generation, raw = args
            if not self.held:
                raise RuntimeError("Hold before switching rules")
            policy = Policy(
                tuple(raw["networks"]),
                tuple(raw["infrastructure"]),
                tuple(Device(**d) for d in raw["devices"]),
            )
            self.load(generation, policy, self.peers, replace=True)
            self.held = False
            return self.dispatch("renew", generation)
        if op == "hold":
            self.hold()
            return True
        if op in ("renew", "short-lease"):
            # Atomically replace only the two expiring permissions, never the counters.
            (token,) = args
            if token != self.generation:
                raise ValueError("Renewal for wrong generation")
            if self.held:
                return False
            seconds = "300ms" if op == "short-lease" else "15s"
            self.rules(
                f"flush set bridge {TABLE} lease\n"
                f'add element bridge {TABLE} lease {{ "lan" timeout {seconds}, "wan" timeout {seconds} }}\n'
            )
            return True
        if op == "read":
            raw = run("nft", "-j", "list", "table", "bridge", TABLE).stdout
            record, diagnostics = counters(json.loads(raw))
            return asdict(record), diagnostics
        if op == "mac":
            (node,) = args
            if node not in CLIENTS:
                raise ValueError("Not a virtual client")
            info = run(*self.nodes[node], "ip", "-j", "link", "show", "edge")
            return json.loads(info.stdout)[0]["address"].upper()
        if op == "rotate":
            # Simulate a privacy address change on the phone only.
            old = self.dispatch("mac", "phone")
            new = "02:00:00:00:01:11"
            self.ip("phone", "link", "set", "edge", "address", new)
            self.peers[new] = self.peers.pop(old)
            self.ip("router", "neigh", "flush", "dev", "inside")
            return new
        if op in ("ping", "tcp"):
            name, peer, *params = args
            if name not in CLIENTS or peer not in TARGETS:
                raise ValueError("Not a virtual peer")
            if op == "ping":
                count, size = params or (1, 1000)
                if not (
                    type(size) is int
                    and type(count) is int
                    and 0 <= size <= 1472
                    and 1 <= count <= 500
                ):
                    raise ValueError("Invalid ICMP burst")
                cmd = (
                    "ping",
                    "-n",
                    "-q",
                    "-c",
                    str(count),
                    "-i",
                    "0.003",
                    "-W",
                    "0.3",
                    "-s",
                    str(size),
                    peer,
                )
            else:
                up, down, profile = params
                if (
                    peer not in PEERS
                    or profile not in HOSTS
                    or any(type(n) is not int or not 0 <= n <= MAX_BYTES for n in (up, down))
                ):
                    raise ValueError("Invalid virtual transfer")
                cmd = (
                    *PYTHON,
                    "tools.lab_traffic",
                    "fetch",
                    peer,
                    str(up),
                    str(down),
                    "--profile",
                    profile,
                )
            probe = run(*self.nodes[name], *cmd, check=False)
            if probe.returncode not in (0, 1):
                raise RuntimeError(f"Probe failed with status {probe.returncode}")
            if op == "tcp" and not probe.returncode and peer == PEERS[1] and name != "server":
                return json.loads(probe.stdout)
            return probe.returncode == 0
        raise ValueError("Unknown bridge request")

    def exercise(self):
        p = self.spawn(
            *NO_CAPS,
            *PYTHON,
            "tools.exercise_bridge",
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        while line := p.stdout.readline(256 * 1024):
            result = self.dispatch(*json.loads(line))
            p.stdin.write(json.dumps(result) + "\n")
            p.stdin.flush()
        if p.wait(timeout=5):
            raise RuntimeError("Lab client failed")


def main():
    lab = Lab(sys.argv[1:])
    try:
        lab.configure()
        lab.exercise()
    finally:
        lab.close()
    print("PASS  Virtual bridge lab complete")


if __name__ == "__main__":
    main()
