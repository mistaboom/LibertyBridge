"""Paced synthetic UDP over the private two-port quota lab, with no database.

Half the datagrams carry advancing RTP headers. The other half must remain
unidentified UDP. Compare packet-copy coverage with independent kernel bytes.
Run via bash tools/test-classifier-load.sh as an ordinary local account.
"""

import json
import select
import subprocess
import sys
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from types import SimpleNamespace

from libertybridge import kernel_counters, traffic_rules
from libertybridge.observe import Observer
from tools.bridge_lab import Lab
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
size, pps, count = map(int, sys.argv[3:])
streams = []
for i in range(16):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((source, 16000 + i))
    s.connect((destination, 18000))
    streams.append(s)
payload = bytearray(size - 28)
unknown = bytes(payload)
start = time.monotonic()
for i in range(count):
    stream = i % len(streams)
    if stream % 2:
        streams[stream].send(unknown)
    else:
        seq = i // len(streams)
        struct.pack_into("!BBHII", payload, 0, 128, 96, seq, seq * 320, 1 + stream)
        streams[stream].send(payload)
    if i % 32 == 31:
        wait = start + (i + 1) / pps - time.monotonic()
        if wait > 0:
            time.sleep(wait)
print(time.monotonic() - start)
"""

_RECEIVE = """
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**20)
    s.bind((sys.argv[1], 18000))
    s.settimeout(0.6)
    print("ready", flush=True)
    packets = 0
    try:
        while True:
            s.recv(2048)
            packets += 1
    except TimeoutError:
        print(packets)
"""


def _bytes(start, down):
    (snapshot,) = kernel_counters.sample(PORTS, LOCAL, start, start + timedelta(days=1))
    if snapshot.overflow:
        raise RuntimeError("Unexpected accounting overflow")
    return snapshot.readings.get(KEY, (0, 0))[down]


def _endpoint(lab, node, program, *args):
    return lab.spawn(
        *lab.nodes[node],
        sys.executable,
        "-IB",
        "-c",
        program,
        *map(str, args),
        stdout=subprocess.PIPE,
    )


def receiver(lab, down):
    sink = _endpoint(lab, "lan" if down else "router", _RECEIVE, CLIENT if down else REMOTE)
    if not select.select([sink.stdout], [], [], 3)[0] or sink.stdout.readline().strip() != "ready":
        raise RuntimeError("Private receiver could not start")
    return sink


def transmit(lab, down, size, pps, count):
    source, destination = (REMOTE, CLIENT) if down else (CLIENT, REMOTE)
    return _endpoint(lab, "router" if down else "lan", _SEND, source, destination, size, pps, count)


def _trial(lab, start, size, pps, direction):
    down = direction == "down"
    count = SECONDS * pps
    labels = Counter()
    before = _bytes(start, down)
    observer = Observer("lan", PORTS.address, router="router", buffered=True)
    observer.watch_macs = {MAC}

    def poll(duration):
        for batch in observer.poll_billing(LOCAL, duration):
            for (*device, service), pair in batch.readings.items():
                if tuple(device) != KEY or pair[not down]:
                    raise RuntimeError("Wrong device or direction")
                labels[service] += pair[down]

    try:
        sink = receiver(lab, down)
        traffic_rules.apply("quota", "lan", "router", LOCAL, [KEY], ())
        cpu_start = time.process_time()
        sender = transmit(lab, down, size, pps, count)
        deadline = time.monotonic() + 10
        while sender.poll() is None:
            if time.monotonic() > deadline:
                raise RuntimeError("Paced sender timed out")
            poll(0.5)
        # Drain residual blocks. A larger ring should not inflate the measured
        # sustained processing rate by leaving work behind at the cutoff.
        for _ in range(20):
            previous = observer.packets
            poll(0.1)
            if previous == observer.packets:
                break
        cpu_seconds = time.process_time() - cpu_start
        elapsed = float(sender.communicate(timeout=3)[0])
        received = int(sink.communicate(timeout=3)[0])
        kernel = _bytes(start, down) - before
        captured = sum(labels.values())
        if sender.returncode or sink.returncode or kernel != count * size:
            raise RuntimeError("Transport or kernel reconciliation failed")
        if (
            observer.unsupported
            or captured > kernel
            or captured != observer.packets * size
            or set(labels) - {"proto_rtp", "unknown_udp"}
            or labels["proto_rtp"] > kernel // 2
        ):
            raise RuntimeError("Unexpected packet size, classification or double counting")
        # The first two datagrams of each of eight RTP streams can remain
        # unclassified if a minute or poll boundary splits their confirmation.
        if captured == kernel and labels["proto_rtp"] < kernel // 2 - 16 * size:
            raise RuntimeError("Did not recognize all eight advancing RTP streams")
        return {
            "ip_bytes": size,
            "direction": direction,
            "sent": count,
            "received": received,
            "actual_pps": round(count / elapsed),
            "mbps": round(kernel * 8e-6 / elapsed, 2),
            "kernel_bytes": kernel,
            "captured_bytes": captured,
            "capture_pct": round(100 * captured / kernel, 2),
            "labels": dict(labels),
            "drops": observer.drops,
            "cpu_seconds": round(cpu_seconds, 3),
        }
    finally:
        observer.close()


def test(lab):
    configure(lab)
    start = datetime.now(UTC).replace(microsecond=0)
    for i in range(REPEATS):
        for scenario in TRIALS:
            print(json.dumps(dict(trial=i + 1, **_trial(lab, start, *scenario))), flush=True)


if __name__ == "__main__":
    lab = Lab(sys.argv[1:])
    try:
        test(lab)
    finally:
        lab.close()
