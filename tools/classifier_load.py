"""Paced UDP on an isolated quota bridge, with independent kernel accounting.

Half the datagrams carry advancing RTP headers. The others must remain
unidentified UDP. Use bash tools/test-classifier-load.sh as a regular user.
Rates measure forwarded IP bytes per direction, excluding Ethernet overhead.
"""

import argparse
import json
import select
import subprocess
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from types import SimpleNamespace

from libertybridge import kernel_counters, traffic_rules
from libertybridge.capture_pool import MAX_READERS, PLACEMENTS, ParallelObserver
from libertybridge.packet_ring import DEFAULT_RING_MIB, RING_SIZES
from tools.bridge_lab import PYTHON, Lab, run
from tools.traffic_rules_lab import MAC, addr, configure

TAG = 2
CLIENT, REMOTE = addr(TAG, 4, 1), addr(TAG, 4, 3)
LOCAL = (ip_network("10.0.0.0/24"), ip_network(addr(0, 4, 2)), ip_network(addr(TAG, 4, 2)))
PORTS = SimpleNamespace(
    lan="lan", router="router", address=str(LOCAL[0][1]), macs=(), bridge_mac=""
)
KEY = TAG, MAC, CLIENT
SECONDS = 4
REPEATS = 3
# IP bytes, packets per second, direction.
TRIALS = ((1500, 8333, "down"), (288, 50_000, "down"), (288, 50_000, "up"))

# Only the supervisor creates these workers. Their endpoints belong to two
# isolated namespaces, and all packet generation stays outside the observer.
_SEND = """
import socket, struct, sys, time
source, destination = sys.argv[1:3]
size, count, channel, synchronize = map(int, sys.argv[3:7])
pps = float(sys.argv[7])
batch = max(1, min(32, int(pps / 200)))
streams = []
for i in range(16):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((source, 16000 + channel * 16 + i))
    s.connect((destination, 18000 + channel))
    streams.append(s)
payload = bytearray(size - 28)
unknown = bytes(payload)
if synchronize:
    print("ready", flush=True)
    start = float(sys.stdin.readline(64))
    delay = start - time.monotonic()
    if delay > 0:
        time.sleep(delay)
else:
    start = time.monotonic()
for i in range(count):
    stream = i % 16
    if stream % 2:
        streams[stream].send(unknown)
    else:
        seq = i // 16
        struct.pack_into("!BBHII", payload, 0, 128, 96, seq & 65535, (seq * 320) & 0xffffffff, 1 + stream)
        streams[stream].send(payload)
    if (i + 1) % batch == 0 or i == count - 1:
        wait = start + (i + 1) / pps - time.monotonic()
        if wait > 0:
            time.sleep(wait)
print(time.monotonic() - start)
"""


def _snapshot(start):
    (snapshot,) = kernel_counters.sample(PORTS, LOCAL, start, start + timedelta(days=1))
    if snapshot.overflow:
        raise RuntimeError("Unexpected accounting overflow")
    return snapshot


def _endpoint(lab, node, program, *args):
    return lab.spawn(
        *lab.nodes[node],
        *program,
        *map(str, args),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )


def _ready(process, expected=("ready",)):
    if select.select([process.stdout], [], [], 5)[0]:
        status = process.stdout.readline(64).strip()
        if status in expected:
            return status
    raise RuntimeError("Private endpoint could not start")


def receiver(lab, down, *, client=CLIENT, channel=0, sync=False, mode="auto"):
    sink = _endpoint(
        lab,
        "lan" if down else "router",
        (*PYTHON, "tools.udp_receiver"),
        client if down else REMOTE,
        channel,
        int(sync),
        mode,
        "--report-mode",
    )
    status = _ready(sink, ("ready single", "ready recvmmsg", "ready pooled"))
    return sink, status.split()[1]


def _receive_errors(lab, direction):
    """Read each isolated destination's UDP buffer errors once, across all clients."""
    result = {}
    for way, node in (("up", "router"), ("down", "lan")):
        if direction not in (way, "duplex"):
            continue
        raw = run(*lab.nodes[node], "cat", "/proc/net/snmp").stdout
        rows = [line.split() for line in raw.splitlines() if line.startswith("Udp:")]
        if len(rows) != 2 or "RcvbufErrors" not in rows[0]:
            continue
        result[way] = int(rows[1][rows[0].index("RcvbufErrors")])
    return result


def transmit(lab, down, size, pps, count, *, client=CLIENT, channel=0, sync=False):
    source, destination = (REMOTE, client) if down else (client, REMOTE)
    sender = _endpoint(
        lab,
        "router" if down else "lan",
        (sys.executable, "-IB", "-c", _SEND),
        source,
        destination,
        size,
        count,
        channel,
        int(sync),
        pps,
    )
    if sync:
        _ready(sender)
    return sender


@dataclass
class Stream:
    device: tuple
    down: bool
    count: int
    source: subprocess.Popen
    sink: subprocess.Popen
    receiver_mode: str = "single"


def _streams(lab, devices, size, count, seconds, direction, receiver_mode):
    each, extra = divmod(count, len(devices))
    for i, device in enumerate(devices):
        packets = each + (i < extra)
        for down, name in ((False, "up"), (True, "down")):
            if direction not in (name, "duplex"):
                continue
            args = dict(client=device[2], channel=2 * i + down, sync=True)
            sink, actual = receiver(lab, down, mode=receiver_mode, **args)
            source = transmit(lab, down, size, packets / seconds, packets, **args)
            yield Stream(device, down, packets, source, sink, actual)


def _check_stream(sent, received, size, kernel, labels):
    """Reconcile a single client and direction. Never let two errors cancel out."""
    captured = sum(labels.values())
    if not 0 <= received <= sent or kernel != sent * size:
        raise RuntimeError("Transport or kernel reconciliation failed")
    rtp = (sent + 1) // 2 * size
    if captured > kernel or set(labels) - {"proto_rtp", "unknown_udp"} or labels["proto_rtp"] > rtp:
        raise RuntimeError("Unexpected packet size, classification or double counting")
    # The first two datagrams of each of eight RTP streams can remain
    # unclassified if a minute or poll boundary splits their confirmation.
    if captured == kernel and labels["proto_rtp"] < rtp - 16 * size:
        raise RuntimeError("Did not recognize all eight advancing RTP streams")
    return received == sent, captured == kernel


def _report(streams, before, after, labels, observer, size, target, cpu_seconds, readers):
    if before.generation != after.generation:
        raise RuntimeError("Accounting generation changed during trial")
    elapsed = 0
    inspection = observer is not None and not (observer.unsupported or observer.drops)
    delivered = True
    keys = {(s.device, s.down) for s in streams}
    for device in before.readings.keys() | after.readings.keys():
        for down in (False, True):
            if (device, down) not in keys and (
                before.readings.get(device, (0, 0))[down]
                != after.readings.get(device, (0, 0))[down]
            ):
                raise RuntimeError("Unexpected forwarding counter changed")
    if not labels.keys() <= keys:
        raise RuntimeError("Wrong device or direction")
    totals = Counter()
    directions = defaultdict(Counter)
    services = Counter()
    for stream in streams:
        elapsed = max(elapsed, float(stream.source.communicate(timeout=3)[0]))
        received = int(stream.sink.communicate(timeout=3)[0])
        if stream.source.returncode or stream.sink.returncode:
            raise RuntimeError("Private endpoint failed")
        device, down = stream.device, stream.down
        kernel = (
            after.readings.get(device, (0, 0))[down] - before.readings.get(device, (0, 0))[down]
        )
        amounts = labels[device, down]
        # Always reconcile the real forwarding counters, even in the
        # diagnostic that isolates sender, receiver and forwarding costs.
        arrived, captured = _check_stream(stream.count, received, size, kernel, amounts)
        delivered &= arrived
        inspection &= captured
        counts = dict(
            sent=stream.count,
            received=received,
            kernel_bytes=kernel,
            captured_bytes=sum(amounts.values()),
        )
        totals.update(counts)
        directions["down" if down else "up"].update(counts)
        services.update(amounts)
    if observer is not None and totals["captured_bytes"] != observer.packets * size:
        raise RuntimeError("Unexpected packet size or count")
    at_rate = True
    for counts in directions.values():
        rate = counts["kernel_bytes"] * 8e-6 / elapsed
        at_rate &= rate >= target * 0.99
        counts["mbps"] = round(rate, 3)
    children_cpu = getattr(observer, "cpu_seconds", 0)
    return dict(
        **totals,
        ip_bytes=size,
        readers=readers if observer is not None else 0,
        clients=len(streams) // len(directions),
        target_mbps_per_direction=round(target, 6),
        directions=directions,
        actual_pps=round(totals["sent"] / elapsed),
        mbps=round(totals["kernel_bytes"] * 8e-6 / elapsed, 3),
        capture_pct=round(100 * totals["captured_bytes"] / totals["kernel_bytes"], 4),
        labels=dict(services),
        drops=observer.drops if observer is not None else None,
        unsupported=observer.unsupported if observer is not None else None,
        cpu_seconds=round(cpu_seconds + children_cpu, 3),
        reader_cpu_seconds=round(children_cpu, 3),
        reader_packets=observer.reader_packets if observer is not None else (),
        reader_cpus=getattr(observer, "reader_cpus", ()),
        receiver_modes=sorted({stream.receiver_mode for stream in streams}),
        forwarding_only=observer is None,
        delivery_complete=delivered,
        inspection_complete=inspection,
        at_rate=at_rate,
        complete=inspection and delivered and at_rate,
    )


def _trial(lab, start, devices, args, size, pps, direction):
    count = round(args.seconds * pps)
    labels = defaultdict(Counter)
    before = _snapshot(start)
    observer = None
    if not args.forwarding_only:
        observer = ParallelObserver(
            args.readers,
            "lan",
            PORTS.address,
            "router",
            placement=args.placement,
            ring_mib=args.ring_mib,
        )
        observer.watch_macs = {MAC}

    def poll(duration):
        if observer is None:
            time.sleep(duration)
            return
        for batch in observer.poll_billing(LOCAL, duration):
            for (vlan, mac, address, service), pair in batch.readings.items():
                for down, amount in enumerate(pair):
                    if amount:
                        labels[(vlan, mac, address), bool(down)][service] += amount

    def renew():
        traffic_rules.apply("quota", "lan", "router", LOCAL, devices, ())
        return time.monotonic() + 3

    try:
        streams = list(_streams(lab, devices, size, count, args.seconds, direction, args.receiver))
        renew_at = renew()
        # Every source waits for the same clock edge, including both duplex
        # directions. Measure the slowest source from that common instant.
        go = time.monotonic() + 0.1
        for stream in streams:
            for endpoint in (stream.sink, stream.source):
                endpoint.stdin.write(f"{go}\n")
                endpoint.stdin.flush()
        cpu_start = time.process_time()
        # Keep a watchdog even when a short high-rate burst takes much
        # longer to send than requested. Score the full elapsed time below.
        deadline = go + max(30, 2 * args.seconds + 5)
        while any(stream.source.poll() is None for stream in streams):
            if time.monotonic() > deadline:
                raise RuntimeError("Paced sender timed out")
            if time.monotonic() >= renew_at:
                renew_at = renew()
            poll(0.25)
        # Drain residual blocks, including a final read of kernel socket drops.
        if observer is not None:
            for _ in range(20):
                previous = observer.packets
                poll(0.1)
                if previous == observer.packets:
                    break
        cpu_seconds = time.process_time() - cpu_start
        return _report(
            streams,
            before,
            _snapshot(start),
            labels,
            observer,
            size,
            args.mbps or pps * size * 8e-6,
            cpu_seconds,
            args.readers,
        )
    finally:
        if observer is not None:
            observer.close()


def test(lab, args):
    configure(lab)
    # Consecutive addresses distribute whole clients across the queue group.
    devices = [KEY]
    if args.clients > 1:
        devices = [(TAG, MAC, addr(TAG, 4, 32 + i)) for i in range(args.clients)]
        for _, _, client in devices:
            lab.ip("lan", "addr", "add", client + "/24", "dev", f"tag{TAG}")
    start = datetime.now(UTC).replace(microsecond=0)
    trials = TRIALS
    if args.mbps:
        trials = ((args.size, args.mbps * 125000 / args.size, args.direction),)
    failed = False
    for i in range(args.repeats):
        for size, pps, direction in trials:
            before = _receive_errors(lab, direction)
            result = _trial(lab, start, devices, args, size, pps, direction)
            after = _receive_errors(lab, direction)
            for way, counts in result["directions"].items():
                counts["receiver_buffer_errors"] = (
                    after[way] - before[way] if way in before and way in after else None
                )
            record = dict(
                trial=i + 1,
                direction=direction,
                placement=args.placement,
                ring_mib=args.ring_mib,
                **result,
            )
            print(json.dumps(record), flush=True)
            failed |= not result["complete"]
    if failed and args.strict:
        raise SystemExit(
            "Strict load trial failed: delivery, inspection coverage or rate below target"
        )


def options(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--readers", type=int, choices=range(1, MAX_READERS + 1), default=1)
    parser.add_argument(
        "--placement",
        choices=PLACEMENTS,
        default="scheduler",
        help="spread multiple readers across allowed cores, or retain normal scheduling",
    )
    parser.add_argument("--ring-mib", type=int, choices=RING_SIZES, default=DEFAULT_RING_MIB)
    parser.add_argument(
        "--forwarding-only",
        action="store_true",
        help="measure the isolated endpoints and forwarding with no observer, never a strict pass",
    )
    parser.add_argument(
        "--receiver",
        choices=("auto", "single", "pooled"),
        default="auto",
        help="auto batches where supported, single reads one packet, pooled shares one port across eight queues",
    )
    parser.add_argument("--clients", type=int, choices=range(1, 33), default=1)
    parser.add_argument("--seconds", type=int, default=SECONDS)
    parser.add_argument("--repeats", type=int, default=REPEATS)
    parser.add_argument("--mbps", type=int, help="target IP Mbit/s per direction")
    parser.add_argument("--size", type=int, default=1500, help="IPv4 bytes per datagram")
    parser.add_argument("--direction", choices=("up", "down", "duplex"), default="down")
    parser.add_argument(
        "--strict", action="store_true", help="require full coverage and >=99%% of target"
    )
    args = parser.parse_args(argv)
    if args.forwarding_only and (args.strict or args.placement != "scheduler"):
        parser.error("Forwarding-only diagnostics cannot verify inspection or place readers.")
    if not (1 <= args.seconds <= 60 and 1 <= args.repeats <= 20):
        parser.error("Use 1–60 seconds and 1–20 repeats.")
    if args.mbps is not None and not (1 <= args.mbps <= 10000 and 64 <= args.size <= 1500):
        parser.error("Use 1–10000 Mbit/s and 64–1500 byte IP packets.")
    return args


if __name__ == "__main__":
    args = options(sys.argv[5:])
    lab = Lab(sys.argv[1:5])
    try:
        test(lab, args)
    finally:
        lab.close()
