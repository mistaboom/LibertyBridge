"""Bounded TCP workload inside the rootless, disconnected bridge lab.

Each virtual device uses its own sender and receiver process for each direction.
Throughput is application payload. The bridge counters include transport overhead,
ACKs and retransmits. Offload means kernel packet counts need not be wire frames.
"""

import json
import select
import socket
import subprocess
import sys
import time
from dataclasses import asdict
from secrets import token_hex

from libertybridge.grants import Device, Policy
from tools.bridge_lab import PYTHON, Lab, run
from tools.bridge_rules import TABLE, counters
from tools.lab_endpoint import require_endpoint
from tools.lab_traffic import PEERS

ACTIVE = ("phone", "laptop", "other", "server")
LOCAL, INTERNET = PEERS
DURATION = {"target": 2, "maximum": 2, "tiny": 2, "sustain": 30}
# One 10 Gbit/s target in EACH active direction, shared across the participants.
RATE = 10_000_000_000 // 8 // len(ACTIVE)
MAX_STREAM = 16_000_000_000
QUOTA = 1_000_000_000_000
BLOCK = bytes(256 * 1024)


def transfer(conn, sending, start, pace):
    size = 0
    buffer = bytearray(len(BLOCK))
    duration = DURATION[pace]
    if sending:
        rate = RATE if pace in ("target", "sustain") else 0
        limit = rate * duration if rate else MAX_STREAM
        while size < limit:
            now = time.monotonic()
            due = start + (size / rate if rate else 0)
            if now < due:
                time.sleep(due - now)
            if time.monotonic() >= start + duration:
                break
            chunk = BLOCK[: limit - size]
            conn.sendall(chunk)
            size += len(chunk)
        conn.shutdown(socket.SHUT_WR)
    else:
        while count := conn.recv_into(buffer):
            size += count
            if size > MAX_STREAM or time.monotonic() > start + duration + 4:
                raise RuntimeError("Exceeded receive budget")
    print(json.dumps([size, time.monotonic() - start]), flush=True)


def endpoint(role, peer, channel, pace):
    require_endpoint()
    index = int(channel)
    if (
        role not in ("source", "peer")
        or peer not in PEERS
        or not 0 <= index < len(ACTIVE) * 2
        or pace not in DURATION
    ):
        raise ValueError("Invalid virtual stream")
    address = (peer, 9120 + index)
    with socket.socket() as sock:
        sock.settimeout(6)
        if pace == "tiny":
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 256)
        if role == "peer":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(address)
            sock.listen(1)
            print("READY", flush=True)
            conn, _ = sock.accept()
        else:
            sock.connect(address)
            conn = sock
        with conn:
            conn.settimeout(4)
            print("CONNECTED", flush=True)
            start = float(sys.stdin.readline(64))
            if not 0 < start - time.monotonic() < 1:
                raise RuntimeError("Stream missed synchronized start")
            transfer(conn, (role == "source") == (index % 2 == 0), start, pace)


def roster(peers, people):
    """Place the two active pairs at opposite ends of the full policy."""
    devices = []
    bindings = {}
    for i in range(1, people * 2 + 1):
        if i in peers:
            mac, address = peers[i]
        else:
            mac = f"02:10:00:00:{i // 256:02X}:{i % 256:02X}"
            address = f"10.250.{i // 250}.{1 + i % 250}"
        devices.append(Device(mac, i, (i + 1) // 2, QUOTA))
        bindings[mac] = address
    policy = Policy(("192.0.2.0/24",), (), tuple(devices))
    return policy, bindings


def read_table():
    raw = run("nft", "-j", "list", "table", "bridge", TABLE).stdout
    document = json.loads(raw)
    record, diagnostics = counters(document)
    quotas = {
        int(q["name"][1:]): q["used"] for item in document["nftables"] if (q := item.get("quota"))
    }
    packets = sum(
        counter["packets"]
        for item in document["nftables"]
        if (counter := item.get("counter")) and counter["name"].startswith("d")
    )
    return record, diagnostics, quotas, packets


def reconcile(before, after, payload, local):
    """Reconcile the recipient's bytes with the actual kernel accounting path."""
    old, old_diag, _, _ = before
    new, diag, quotas, _ = after
    if old.generation != new.generation or old.devices.keys() != new.devices.keys():
        raise RuntimeError("Unexpected policy change")
    if not payload or any(device not in new.devices for device, _ in payload):
        raise RuntimeError("Unknown or missing stream")
    if new.infrastructure != (0, 0):
        raise RuntimeError("Unexpected infrastructure usage")
    drops = {k: diag[k] - old_diag[k] for k in ("quota_drop", "held", "blocked")}
    if any(drops.values()):
        raise RuntimeError(f"Unexpected packet rejection {drops}")
    if (diag["local"] > old_diag["local"]) != local:
        raise RuntimeError("Wrong network classification")
    pools = {}
    counted = [0, 0]
    for device, row in new.devices.items():
        for direction, total in enumerate(row):
            delta = total - old.devices[device][direction]
            if delta < payload.get((device, direction), 0) and not local:
                raise RuntimeError("Meter missed delivered TCP payload")
            if delta and (local or not any((device, d) in payload for d in (0, 1))):
                raise RuntimeError("Unexpected device charge")
            counted[direction] += delta
        person = (device + 1) // 2
        pools[person] = pools.get(person, 0) + sum(row)
    if pools != quotas:
        raise RuntimeError("Device counts do not match shared quota consumption")
    return counted


def wait_for(process, marker):
    if (
        not select.select([process.stdout], [], [], 6)[0]
        or process.stdout.readline().strip() != marker
    ):
        raise RuntimeError(f"Virtual TCP endpoint did not signal {marker}")


def workload(lab, devices, mode, pace, peer=INTERNET):
    if not lab.dispatch("renew", lab.generation):
        raise RuntimeError("Unexpected hold")
    before = read_table()
    pairs = {}
    for index, name in enumerate(ACTIVE):
        for direction, label in enumerate(("up", "down")):
            if mode not in ("duplex", label):
                continue
            workers = []
            for role, node in (("peer", "remote"), ("source", name)):
                process = lab.spawn(
                    *lab.nodes[node],
                    *PYTHON,
                    "tools.bridge_perf",
                    "endpoint",
                    role,
                    peer,
                    str(index * 2 + direction),
                    pace,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
                if role == "peer":
                    wait_for(process, "READY")
                workers.append(process)
            for process in workers:
                wait_for(process, "CONNECTED")
            pairs[devices[name], direction] = workers

    start = time.monotonic() + 0.2
    for pair in pairs.values():
        for process in pair:
            process.stdin.write(f"{start}\n")
            process.stdin.flush()
    elapsed = DURATION[pace]
    if pace == "sustain":
        print(f"START  {elapsed}s of duplex TCP targeting 10 Gbit/s per direction", flush=True)
        for tick in range(5, elapsed, 5):
            time.sleep(max(0, start + tick - time.monotonic()))
            current = read_table()
            if current[0].generation != lab.generation or not lab.dispatch("renew", lab.generation):
                raise RuntimeError("Failed to maintain test lease")
    payload = {}
    for key, workers in pairs.items():
        for process in workers:
            out, _ = process.communicate(timeout=8)
            if process.returncode:
                raise RuntimeError("Virtual TCP transfer failed")
            size, took = json.loads(out)
            if not size or size != payload.setdefault(key, size):
                raise RuntimeError("Sender and receiver disagree")
            elapsed = max(elapsed, took)
    local = peer == LOCAL
    after = read_table()
    counted = reconcile(before, after, payload, local)
    packets = (after[1]["local"] - before[1]["local"]) if local else after[3] - before[3]
    average = 0 if local else sum(counted) / packets
    totals = [sum(n for (_, d), n in payload.items() if d == i) for i in range(2)]
    speeds = [n * 8 / elapsed / 1e9 for n in totals]
    print(
        f"{'local' if local else 'metered':7} {pace:7} {mode:6}  "
        f"{speeds[0]:6.2f} up  {speeds[1]:6.2f} down Gbit/s  {elapsed:.3f}s  "
        f"payload={sum(totals)} counted={sum(counted)} packets/s={packets / elapsed:.0f}"
        + ("" if local else f" mean_bytes={average:.0f}"),
        flush=True,
    )
    return average


def install(lab, people):
    lab.hold()
    devices = dict(zip(ACTIVE, (1, 2, people * 2 - 1, people * 2), strict=True))
    active = {}
    for name, device in devices.items():
        mac = lab.dispatch("mac", name)
        active[device] = mac, lab.peers[mac]
    policy, lab.peers = roster(active, people)
    began = time.monotonic()
    if not lab.dispatch("install", token_hex(16), asdict(policy)):
        raise RuntimeError("Could not open test lease")
    print(
        f"{people} people, {people * 2} entries, four active devices. "
        f"Policy load {time.monotonic() - began:.3f}s",
        flush=True,
    )
    return devices


def packet_trials(lab, devices):
    # Constrain only the disposable endpoints. Keeping one segment per skb
    # exercises the per-packet cost that large virtual TCP batches can hide.
    for node in (*ACTIVE, "remote"):
        lab.ip(
            node,
            "link",
            "set",
            "dev",
            "edge",
            "gso_max_segs",
            "1",
            "gso_max_size",
            "1500",
            "gro_max_size",
            "1500",
        )
    print("Single-segment TCP, 1500-byte endpoints then 256-byte TCP MSS", flush=True)
    for pace, ceiling in (("maximum", 1500), ("tiny", 296)):
        mean = workload(lab, devices, "duplex", pace)
        if not 0 < mean <= ceiling:
            raise RuntimeError("Large TCP batches survived endpoint limits")


def benchmark(lab, trial):
    lab.configure()
    devices = install(lab, 140)
    if trial == "--sustain":
        workload(lab, devices, "duplex", "sustain")
    elif trial == "--packets":
        packet_trials(lab, devices)
    else:
        workload(lab, devices, "duplex", "maximum", LOCAL)
        for pace in ("target", "maximum"):
            for mode in ("up", "down", "duplex"):
                workload(lab, devices, mode, pace)
        devices = install(lab, 560)
        workload(lab, devices, "duplex", "maximum")
        packet_trials(lab, devices)
    if not lab.dispatch("short-lease", lab.generation):
        raise RuntimeError("Could not shorten lease")
    time.sleep(0.6)
    before = read_table()
    if lab.dispatch("ping", "phone", INTERNET) or not lab.dispatch("ping", "phone", LOCAL):
        raise RuntimeError("Lease expiry forwarding failure")
    after = read_table()
    if after[0] != before[0] or after[1]["held"] <= before[1]["held"]:
        raise RuntimeError("Expired lease charged traffic or failed to hold")
    print("PASS  All payloads, shared quota totals and lease expiry verified", flush=True)


def main():
    if sys.argv[1:2] == ["endpoint"]:
        return endpoint(*sys.argv[2:])
    trial = sys.argv[-1]
    if trial not in ("--throughput", "--sustain", "--packets"):
        raise SystemExit("Use bash tools/run-bridge-lab.sh with a supported performance mode")
    lab = Lab(sys.argv[1:-1])
    try:
        benchmark(lab, trial)
    finally:
        lab.close()


if __name__ == "__main__":
    main()
