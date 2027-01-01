"""Exercise the installed worker entry points in the rootless traffic lab."""

import argparse
import json
import os
import sys
import time
from datetime import UTC, datetime
from ipaddress import ip_network
from pathlib import Path

from libertybridge import boot_guard, kernel_counters, state, traffic, traffic_rules
from libertybridge.capture_pool import MAX_READERS
from tools.bridge_lab import PYTHON, Lab, run
from tools.traffic_rules_lab import addr, configure, connect_endpoint, probe

# The shared lab's default ICMPv4 echo and reply are each 20 + 8 + 56 bytes.
IP_BYTES = 84
CLIENT_MAC = "00:00:5e:00:53:01"
MANAGEMENT = ip_network("10.0.0.0/24")
PORTAL = str(MANAGEMENT[1])
BRIDGE = "br-test"


def _assign(role, name):
    mac = json.loads(run("ip", "-j", "link", "show", name).stdout)[0]["address"]
    (Path(os.environ["CREDENTIALS_DIRECTORY"]) / role).write_text(f"{name} {mac}\n")
    return mac


def setup(lab):
    # Lab has already verified a single unprivileged mapping and private namespaces.
    # The sysfs view must belong to the new network namespace. Hide installed
    # state, credentials and any locally downloaded service catalog.
    run("mount", "-t", "sysfs", "-o", "ro,nosuid,nodev,noexec", "sysfs", "/sys")
    run("mount", "-t", "tmpfs", "-o", "mode=0700,size=64m", "tmpfs", "/var/lib")
    credentials = Path("/var/lib/credentials")
    credentials.mkdir()
    os.environ.update(
        LIBERTYBRIDGE_DATA="/var/lib/lab",
        CREDENTIALS_DIRECTORY=str(credentials),
        LB_INTERFACE=BRIDGE,
        LB_CREW_HOST=PORTAL,
    )
    configure(lab)
    lab.ip("lan", "link", "set", "edge", "address", CLIENT_MAC)
    lab.ip("meter", "link", "set", BRIDGE, "alias", "LibertyBridge")
    lab.ip("meter", "addr", "add", PORTAL + "/24", "dev", BRIDGE)
    _assign("lan", "lan")
    lab.ip("meter", "link", "set", BRIDGE, "address", _assign("router", "router"))

    state.init()
    with state.database(write=True) as db:
        # Keep the lab in a single billing cycle even on the real reset date.
        plan = json.loads(db.execute("SELECT plan FROM settings").fetchone()[0])
        plan.update(zone="UTC", day=15 if datetime.now(UTC).day < 10 else 5)
        db.execute("UPDATE settings SET plan=?", (json.dumps(plan),))
        # The virtual router owns .2 (local) and .3 (external) in each subnet.
        db.executemany(
            "INSERT INTO policy(category,address,label) VALUES('network',?,?)",
            [
                (str(MANAGEMENT), "Management"),
                (addr(0, 4, 1) + "/32", "Client"),
                (addr(0, 4, 2) + "/32", "Local"),
                (addr(2, 4, 2) + "/32", "Tagged local"),
            ],
        )
        now = state.now()
        db.execute("INSERT INTO people(id,full_name,name_key) VALUES(1,'Test Crew','test crew')")
        db.execute(
            """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,
                      status,approved_at,approved_by,quota_mode,custom_bytes)
                      VALUES(1,1,1,'crew','Test Crew','test crew',?,'active',?,'lab','custom',?)""",
            (now, now, 6 * IP_BYTES),
        )
        db.execute("INSERT INTO acceptance VALUES(1,1,?,'typed','Test Crew',NULL)", (now,))
        db.execute(
            """INSERT INTO devices(id,account,browser_key,name,last_login)
                      VALUES(1,1,'browser','Phone',?)""",
            (now,),
        )
        db.execute("INSERT INTO traffic_links VALUES(1,0,?,?)", (CLIENT_MAC, addr(0, 4, 1)))


def snapshot():
    with state.database() as db:
        info = dict(db.execute("SELECT * FROM traffic_state").fetchone())
        usage = state.totals(db, state.config(db), 1)
        info["personal"] = usage["up"], usage["down"]
        info["vessel"] = tuple(
            db.execute(
                "SELECT coalesce(sum(uploaded),0),coalesce(sum(downloaded),0) FROM traffic_hours"
            ).fetchone()
        )
    return info


def _classifier(lab, wait):
    """Measure how much known media reaches the dashboard after reconciliation."""
    from tools import classifier_load

    seconds, pps, size = 18, 20_000, 288
    count = seconds * pps
    sink, receiver_mode = classifier_load.receiver(lab, True)
    sender = classifier_load.transmit(lab, True, size, pps, count)
    elapsed = float(sender.communicate(timeout=seconds + 5)[0])
    received = int(sink.communicate(timeout=3)[0])
    row = wait("classification", lambda r: r["vessel"][1] >= count * size)
    with state.database() as db:
        info = traffic.status(db, state.config(db), totals=True)
    amounts = {entry.key: entry.down for entry in info["services"]}
    rtp = amounts.get("proto_rtp", 0)
    if (
        sender.returncode
        or sink.returncode
        or row["vessel"] != (0, count * size)
        or row["personal"] != (0, 0)
        or sum(amounts.values()) != count * size
        or set(amounts) - {"proto_rtp", "unknown_udp", "unknown"}
        or not 0 < rtp <= count * size // 2
    ):
        raise RuntimeError("Unexpected worker accounting or service estimates")
    print(
        json.dumps(
            {
                "sent": count,
                "received": received,
                "actual_pps": round(count / elapsed),
                "observed_bytes": info["observed"],
                "capture_drops": row["drops"],
                "receiver_mode": receiver_mode,
                "labels": amounts,
                "rtp_coverage_pct": round(200 * rtp / (count * size), 2),
            }
        )
    )


def test(lab, *, classifier=False):
    setup(lab)
    workers = {}

    def start(name, capability):
        workers[name] = lab.spawn(
            "setpriv",
            f"--bounding-set=-all,+{capability}",
            "--no-new-privs",
            "--",
            *PYTHON,
            "libertybridge.traffic_runtime",
            name,
        )

    def stop(name):
        process = workers.pop(name)
        process.terminate()
        if process.wait(timeout=10):
            raise RuntimeError(f"{name} failed to shut down cleanly")

    def wait(label, ready):
        deadline = time.monotonic() + 18
        while True:
            for name, process in workers.items():
                if process.poll() is not None:
                    raise RuntimeError(f"{name} exited with status {process.returncode}")
            row = snapshot()
            if row["fault"] or row["counter_fault"] or row["counter_gaps"]:
                raise RuntimeError(f"Worker or accounting fault during {label}: {row}")
            if ready(row):
                return row
            if time.monotonic() > deadline:
                raise RuntimeError(f"Timed out waiting for {label}: {row}")
            time.sleep(0.08)

    def verify(personal, total):
        expected = (personal * IP_BYTES,) * 2, (total * IP_BYTES,) * 2
        row = wait("kernel accounting", lambda r: min(r["vessel"]) >= expected[1][0])
        observed = row["personal"], row["vessel"]
        if observed != expected:
            raise RuntimeError(f"Expected personal and vessel {expected}, got {observed}")
        return row

    # Start with the same all-frame hold as the pre-up hook. A running
    # controller must not release Monitor only without a fresh meter sample.
    boot_guard.guard("lan", "router")
    start("controller", "net_admin")
    if not classifier:
        for tag in (0, 2):
            probe(lab, tag, 4, 2, False)
            probe(lab, tag, 4, 3, False)
        if traffic_rules.current() != "startup":
            raise RuntimeError("Forwarding opened before the meter reported")
    start("monitor", "net_raw")
    wait("both workers", lambda r: r["controller"] and r["capture"] and r["mode"] == "monitor")
    run("nft", "list", "table", "bridge", kernel_counters.TABLE)
    if traffic_rules.current() != "monitor":
        raise RuntimeError("Startup hold remained after meter and counter checks")
    print("PASS  No forwarding until both workers and counters are ready", flush=True)
    if classifier:
        _classifier(lab, wait)
        stop("controller")
        stop("monitor")
        return
    stop("monitor")
    before = snapshot()
    # Wait for the previous observation to go stale before sending any traffic.
    wait("observer expiry", lambda r: r["controller"] > before["capture"] + traffic.STALE)
    for tag in (0, 2):
        probe(lab, tag, 4, 2, True)
        probe(lab, tag, 4, 3, True)
    verify(1, 2)
    print(
        "PASS  Observer offline, native and tagged internet counted, local traffic excluded",
        flush=True,
    )

    stop("controller")
    probe(lab, 2, 4, 3, True)
    start("controller", "net_admin")
    verify(1, 3)
    print("PASS  Controller restart recovers unpolled bytes without replay", flush=True)

    # Leave an unpolled charge, detach as the shutdown guard does, and
    # replace the virtual adapter including its name, MAC and kernel index.
    probe(lab, 0, 4, 3, True)
    lab.ip("meter", "link", "set", "lan", "nomaster")
    stop("controller")
    counted = verify(2, 4)
    with state.database() as db:
        if not db.execute("SELECT 1 FROM kernel_shutdown").fetchone():
            raise RuntimeError("Detached bridge did not commit its final reading")
    lab.ip("meter", "link", "del", "lan")
    boot_guard.guard("replacement", "router", fresh=True)
    connect_endpoint(lab, "lan", "replacement", CLIENT_MAC)
    _assign("lan", "replacement")
    start("controller", "net_admin")
    probe(lab, 0, 4, 3, False)
    start("monitor", "net_raw")
    wait(
        "restarted observer",
        lambda r: (
            r["capture"] > before["capture"]
            and r["controller"] > counted["controller"]
            and r["mode"] == "monitor"
        ),
    )
    probe(lab, 2, 4, 3, True)
    verify(2, 5)
    print(
        "PASS  Final reading, replacement port and observer restart preserve exact totals",
        flush=True,
    )

    with state.database(write=True) as db:
        db.execute("UPDATE traffic_state SET requested='quota'")
    wait(
        "personal grant",
        lambda r: (
            r["mode"] == "quota" and r["grant_state"] == "active" and r["granted_devices"] == 1
        ),
    )
    probe(lab, 2, 4, 3, False)
    probe(lab, 0, 4, 3, True)
    verify(3, 6)
    wait("quota exhaustion", lambda r: r["mode"] == "quota" and r["grant_state"] == "empty")
    probe(lab, 0, 4, 3, False)
    probe(lab, 0, 4, 2, True)
    probe(lab, 2, 4, 2, True)
    after = snapshot()
    wait("another poll", lambda r: r["controller"] > after["controller"])
    verify(3, 6)
    print(
        "PASS  One grant, tagged denial, shared cap cutoff, local access and no denied bytes",
        flush=True,
    )
    stop("controller")
    stop("monitor")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--classifier", action="store_true")
    parser.add_argument("--readers", type=int, default=1, choices=range(1, MAX_READERS + 1))
    args = parser.parse_args(sys.argv[5:])
    lab = Lab(sys.argv[1:5])
    try:
        os.environ["LB_INSPECTION_WORKERS"] = str(args.readers)
        test(lab, classifier=args.classifier)
    finally:
        lab.close()
