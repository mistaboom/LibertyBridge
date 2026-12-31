"""Measure live meter database work on a disposable synthetic patrol.

Replay cumulative kernel snapshots with every third observer poll absent. This
does not open packet sockets, install rules, change clocks or measure link speed.
"""

import argparse
import json
import os
import tempfile
from datetime import datetime, timedelta
from ipaddress import ip_network
from time import perf_counter, process_time
from unittest.mock import patch

from libertybridge import kernel_meter, service_estimates, state, traffic
from libertybridge.kernel_counters import Snapshot
from libertybridge.observe import Interval
from tools.ledger_stress import HISTORY_DELTA, RESET, Clock, fixture, require, timings

TICK = timedelta(seconds=3)
STEP = (10_000, 40_000)


def _prepare(args):
    fixture(args.users, args.devices, args.history_hours, 10**15)
    network = ip_network("10.0.0.0/8")
    links = {
        device: (0, device.to_bytes(6, "big").hex(":"), str(network[device]))
        for device in range(1, args.users * args.devices + 1)
    }
    with state.database(write=True) as db:
        db.execute("UPDATE accounts SET quota_mode='standard',custom_bytes=NULL")
        db.execute("INSERT INTO policy VALUES(1,'network',?,'Lab')", (str(network),))
        db.executemany(
            "INSERT INTO traffic_links VALUES(?,?,?,?)",
            ((device, *key) for device, key in links.items()),
        )
        cfg = state.config(db)
        policy = traffic.policy(db)
        start = datetime.fromisoformat(cfg["start"])
        kernel_meter.commit(db, cfg, (Snapshot("lab", start, {}),), *policy)
    return links, start, policy


def _verify(args, links):
    expected = tuple(
        n * args.checkpoints + old * args.history_hours for n, old in zip(STEP, HISTORY_DELTA)
    )
    with state.database() as db:
        actual = {
            device: (up, down)
            for device, up, down in db.execute(
                "SELECT device,sum(uploaded),sum(downloaded) FROM usage GROUP BY device"
            )
        }
        require(actual == dict.fromkeys(links, expected), "Device ledger mismatch")
        totals = traffic.status(db, state.config(db), totals=True)
        amount = len(links) * sum(STEP)
        require(totals["observed"] == amount * args.checkpoints, "Wrong vessel usage")
        require(totals["unidentified"] == amount * (args.checkpoints // 3), "Wrong coverage")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(), "Broken reference")


def run(args):
    if os.geteuid() == 0:
        raise SystemExit("Run as a regular user.")
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, LIBERTYBRIDGE_DATA=tmp),
        patch.object(state, "datetime", Clock),
    ):
        Clock.instant = RESET - TICK * (args.checkpoints + 1)
        state.init()
        links, start, policy = _prepare(args)
        labels = {(*key, "youtube"): STEP for key in links.values()}
        elapsed, stage, permissions = [], [], []
        cpu = process_time()
        for i in range(1, args.checkpoints + 1):
            Clock.instant += TICK
            if i % 3:
                began = perf_counter()
                with state.database(write=True) as db:
                    service_estimates.stage(
                        db, state.config(db), (Interval(Clock.instant, labels),)
                    )
                stage.append(perf_counter() - began)
            counters = dict.fromkeys(links.values(), tuple(n * i for n in STEP))
            sample = (Snapshot("lab", start, counters),)
            began = perf_counter()
            with state.database(write=True) as db:
                require(kernel_meter.commit(db, state.config(db), sample, *policy), "Counter gap")
            elapsed.append(perf_counter() - began)
            began = perf_counter()
            with state.database() as db:
                allowed = set(traffic.allowed(db, state.config(db), *policy))
            permissions.append(perf_counter() - began)
            require(allowed == set(links.values()), "Grant mismatch")
        cpu = process_time() - cpu
        _verify(args, links)
        print(
            json.dumps(
                dict(
                    **vars(args),
                    stage_ms=timings(stage),
                    commit_ms=timings(elapsed),
                    permissions_ms=timings(permissions),
                    cpu_ms_per_poll=round(1000 * cpu / args.checkpoints, 3),
                    verified="device directions, vessel bytes, absent observer, grants",
                )
            )
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--users", type=int, default=140)
    parser.add_argument("--devices", type=int, default=2)
    parser.add_argument("--history-hours", type=int, default=168)
    parser.add_argument("--checkpoints", type=int, default=30)
    args = parser.parse_args()
    if not (
        1 <= args.users <= 1000
        and 1 <= args.devices <= 10
        and args.users * args.devices <= 4096
        and 0 <= args.history_hours <= 672
        and 3 <= args.checkpoints <= 1200
        and args.users * args.devices * (args.history_hours + args.checkpoints) <= 2_000_000
    ):
        parser.error(
            "Use 1–1000 users, 1–10 devices each, 0–672 hours, 3–1200 polls, "
            "<=4096 devices and <=2M device samples."
        )
    run(args)
