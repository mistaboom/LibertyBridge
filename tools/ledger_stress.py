"""Stress the actual checkpoint and ledger paths with disposable cumulative counters.

Run as a regular user. No interfaces, listeners, traffic, live database or clock changes.
Simulated seconds describe the admitted byte deltas, never measured link speed.
"""

import argparse
import json
import math
import os
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from time import perf_counter
from unittest.mock import patch

from libertybridge import collector, engine, state
from libertybridge.network import evaluate

# The default plan resets Feb 29 at 16:00 Pacific. Exercise a leap-year month end.
RESET = datetime(2024, 3, 1, tzinfo=UTC)
TICK = timedelta(seconds=5)
HISTORY_DELTA = (100_000, 400_000)


def require(check, message):
    if not check:
        raise RuntimeError(message)


class Clock(datetime):
    """Only the portal and engine see this historical timeline."""

    @classmethod
    def now(cls, tz=None):
        return cls.instant.astimezone(tz)


class Counters:
    """Supply admitted bytes only. Hold and renew track engine decisions."""

    def hold(self):
        self.held = True

    def install(self, generation, policy):
        self.reading = engine.Reading(
            generation, {d.device: (0, 0) for d in policy.devices}, (0, 0)
        )
        self.held = False

    def read(self):
        return self.reading

    def renew(self, generation):
        require(not self.held and self.reading.generation == generation, "Unexpected lease renewal")

    def advance(self, increments, infrastructure):
        def add(pair, step):
            return pair[0] + step[0], pair[1] + step[1]

        require(not self.held, "Cannot advance while held")
        prev = self.reading
        self.reading = engine.Reading(
            prev.generation,
            {k: add(pair, increments[k]) for k, pair in prev.devices.items()},
            add(prev.infrastructure, infrastructure),
        )


def split(amount, n):
    base, extra = divmod(amount, n)
    return [base + (i < extra) for i in range(n)]


def traffic(total, users, devices):
    """Half the link to one shared allowance, 1% infrastructure, rest unlimited."""
    hot = total // 2
    infra = total // 100
    amounts = split(hot, devices) + split(total - hot - infra, (users - 1) * devices)
    # Alternate upload-heavy and download-heavy devices. Preserve every byte.
    steps = {}
    for device, n in enumerate(amounts, 1):
        pair = (n // 5, n - n // 5)
        steps[device] = pair if device % 2 else pair[::-1]
    return steps, (infra // 4, infra - infra // 4)


def fixture(users, devices, hours, quota):
    """Prepare accepted synthetic registrations directly, outside the measured interval."""
    created = (Clock.instant - timedelta(hours=hours + 1)).isoformat()
    owners = {i + 1: i // devices + 1 for i in range(users * devices)}
    with state.database(write=True) as db:
        for person in range(1, users + 1):
            name = f"Synthetic Member {person}"
            db.execute(
                "INSERT INTO people(id,name_key,full_name) VALUES(?,?,?)", (person, name, name)
            )
            db.execute(
                """INSERT INTO accounts(id,patrol,person,username,full_name,name_key,created,
                                        status,approved_at,quota_mode,custom_bytes)
                    VALUES(?,1,?,?,?,?,?,'active',?,?,?)""",
                (
                    person,
                    person,
                    f"fixture{person}",
                    name,
                    name,
                    created,
                    created,
                    "custom" if person == 1 else "unlimited",
                    quota if person == 1 else None,
                ),
            )
            db.execute(
                """INSERT INTO acceptance(account,version,accepted_at,method,signature)
                          VALUES(?,1,?,'typed',?)""",
                (person, created, name),
            )
        db.executemany(
            "INSERT INTO devices(id,account,browser_key,name,last_login) VALUES(?,?,?,'Test',?)",
            ((device, person, str(device), created) for device, person in owners.items()),
        )
        for offset in range(hours, 0, -1):
            stamp = (Clock.instant - timedelta(hours=offset)).isoformat()
            db.executemany(
                "INSERT INTO usage(person,device,stamp,uploaded,downloaded) VALUES(?,?,?,?,?)",
                ((p, d, stamp, *HISTORY_DELTA) for d, p in owners.items()),
            )
    return {f"0200{device:08X}": device for device in owners}


def observe(stop, users, previous):
    """Readers must see the usage and cumulative counter advance together."""
    samples = []
    while not stop.is_set():
        person = len(samples) % users + 1
        started = perf_counter()
        with state.database() as db:
            totals = state.totals(db, state.config(db), person)
            counters = db.execute(
                "SELECT sum(uploaded), sum(downloaded) FROM collector_devices WHERE person=?",
                (person,),
            ).fetchone()
            for i, key in enumerate(("up", "down")):
                require(totals[key] == counters[i] + previous * HISTORY_DELTA[i], "Torn snapshot")
        samples.append(perf_counter() - started)
        stop.wait(0.005)
    return samples


def timings(samples):
    values = sorted(samples)
    return (
        {
            f"p{p}": round(1000 * values[math.ceil(len(values) * p / 100) - 1], 3)
            for p in (50, 95, 99, 100)
        }
        if values
        else {}
    )


def verify(backend, bindings, steps, infrastructure, args, quota):
    """Verify each direction, duplicate races, out-of-order reads, exhaustion and reset."""
    with state.database() as db:
        actual = {
            device: (up, down)
            for device, up, down in db.execute(
                "SELECT device,sum(uploaded),sum(downloaded) FROM usage GROUP BY device"
            )
        }
        expected = {
            device: tuple(
                n * args.checkpoints + h * args.history_hours for n, h in zip(step, HISTORY_DELTA)
            )
            for device, step in steps.items()
        }
        require(actual == expected, "Device ledger mismatch")
        infra = collector.infrastructure_totals(db, state.config(db))
        require(
            (infra["up"], infra["down"]) == tuple(n * args.checkpoints for n in infrastructure),
            "Infrastructure mismatch",
        )
        count = db.execute("SELECT count(*) FROM usage").fetchone()[0]
        require(db.execute("PRAGMA quick_check").fetchone()[0] == "ok", "Database damaged")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(), "Broken reference")

    snapshot = backend.read()
    try:
        with state.database(write=True) as db:
            collector.ingest(
                db,
                snapshot.generation,
                snapshot.devices,
                Clock.instant - TICK,
                infrastructure=snapshot.infrastructure,
            )
    except ValueError as exc:
        require("Out-of-order" in str(exc), "Unexpected rejection of stale reading")
    else:
        raise RuntimeError("An old checkpoint was accepted")
    # Separate instances model simultaneous restarts with the same cumulative counters.
    with ThreadPoolExecutor(max_workers=4) as pool:
        retries = list(pool.map(lambda _: engine.Engine(backend).checkpoint(), range(4)))
    controller = engine.Engine(backend, aggregate=args.aggregate)
    require(retries == [0] * 4, "Concurrent replay changed the ledger")
    require(controller.stop() == 0 and backend.held, "Drain error")
    policy = controller.start(bindings)
    hot = [d for d in policy.devices if d.person == 1]
    require(len(hot) == args.devices, "Lost a registration")
    for d in hot:
        require(
            d.remaining == 0
            and evaluate("198.51.100.1", networks=[], approved=True, bytes_left=d.remaining)
            == "exhausted",
            "Quota failed",
        )
    require(all(d.remaining is None for d in policy.devices if d.person != 1), "Unlimited changed")
    Clock.instant = RESET
    try:
        controller.checkpoint()
    except ValueError as exc:
        require("billing cycle" in str(exc) and backend.held, "Boundary did not fail closed")
    else:
        raise RuntimeError("An undrained checkpoint crossed the cycle")
    require(controller.stop() == 0, "Could not close unchanged counters")
    fresh = controller.start(bindings)
    require(all(d.remaining == quota for d in fresh.devices if d.person == 1), "Wrong reset")
    Clock.instant += TICK
    backend.advance(steps, infrastructure)
    require(
        controller.stop() == sum(map(sum, steps.values())) + sum(infrastructure), "Post-reset delta"
    )
    with state.database() as db:
        cfg = state.config(db)
        require(sum(state.totals(db, cfg).values()) == sum(map(sum, steps.values())), "Carryover")
        require(
            sum(collector.infrastructure_totals(db, cfg).values()) == sum(infrastructure),
            "Infrastructure carryover",
        )
    return count - len(steps) * args.history_hours


def run(args):
    if os.geteuid() == 0:
        raise SystemExit("Run as a regular user.")
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, LIBERTYBRIDGE_DATA=tmp),
        patch.object(state, "datetime", Clock),
        patch.object(engine, "datetime", Clock),
    ):
        Clock.instant = RESET - TICK * (args.checkpoints + 1)
        state.init()
        amount = args.gbps * 1_000_000_000 * TICK.seconds // 8
        steps, infra = traffic(amount, args.users, args.devices)
        historical = args.devices * args.history_hours
        quota = historical * sum(HISTORY_DELTA) + amount // 2 * args.checkpoints
        bindings = fixture(args.users, args.devices, args.history_hours, quota)
        backend = Counters()
        controller = engine.Engine(backend, aggregate=args.aggregate)
        policy = controller.start(bindings)
        require(len(policy.devices) == len(steps), "Incomplete policy")
        before = state.location().stat().st_size
        stop = Event()
        samples = []
        with ThreadPoolExecutor(max_workers=max(1, args.readers)) as pool:
            readers = [
                pool.submit(observe, stop, args.users, historical) for _ in range(args.readers)
            ]
            try:
                for _ in range(args.checkpoints):
                    Clock.instant += TICK
                    backend.advance(steps, infra)
                    start = perf_counter()
                    recorded = controller.checkpoint()
                    samples.append(perf_counter() - start)
                    require(recorded == amount, "Wrong admitted byte count")
            finally:
                stop.set()
            observations = [t for reader in readers for t in reader.result()]
        growth = state.location().stat().st_size - before
        rows = verify(backend, bindings, steps, infra, args, quota)
        # This workload ends one tick before a whole-hour reset. Every device is
        # active in every tick. A restart or a service label could add rows.
        buckets = (
            math.ceil(args.checkpoints * TICK.seconds / 3600)
            if args.aggregate
            else args.checkpoints
        )
        require(rows == len(steps) * buckets, "Unexpected usage history growth")
        print(
            json.dumps(
                dict(
                    **vars(args),
                    interval_s=TICK.seconds,
                    simulated_bytes=amount * args.checkpoints,
                    initial_rows=args.history_hours * len(steps),
                    added_rows=rows,
                    growth_bytes=growth,
                    checkpoint_ms=timings(samples),
                    interval_misses=sum(t >= TICK.seconds for t in samples),
                    reads=len(observations),
                    read_ms=timings(observations),
                    verified="directions, infrastructure, concurrent replay, shared cutoff, reset",
                )
            )
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--users", type=int, default=140)
    parser.add_argument("--devices", type=int, default=2, help="registrations per person")
    parser.add_argument("--history-hours", type=int, default=0)
    parser.add_argument("--checkpoints", type=int, default=120)
    parser.add_argument("--readers", type=int, default=2)
    parser.add_argument("--gbps", type=int, default=10, help="simulated aggregate decimal Gb/s")
    parser.add_argument(
        "--aggregate", action="store_true", help="coalesce unclassified device deltas"
    )
    args = parser.parse_args()
    if not (
        2 <= args.users <= 1000
        and 2 <= args.devices <= 10
        and 0 <= args.readers <= 8
        and 0 <= args.history_hours <= 672
        and 2 <= args.checkpoints <= 3600
        and 1 <= args.gbps <= 1000
        and args.users * args.devices * (args.history_hours + args.checkpoints) <= 2_000_000
    ):
        parser.error(
            "Use 2–1000 users, 2–10 devices, 0–8 readers, 0–672 hours, "
            "2–3600 checkpoints, 1–1000 Gb/s and <=2M device samples."
        )
    run(args)


if __name__ == "__main__":
    main()
