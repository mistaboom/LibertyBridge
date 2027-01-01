"""Bounded, authenticated browser traffic against a private loopback HTTPS portal.

The checker exercises HTTP responses and the database, not browser layout or rendering.
Its in-memory forwarding snapshots simulate IP bytes, never physical link performance.
No external target, credentials or existing databases are accepted.
"""

import argparse
import asyncio
import json
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Network
from time import perf_counter
from urllib.parse import urlencode

from libertybridge import admins, identity, kernel_counters, kernel_meter, state, traffic
from tools import portal_stress
from tools.ledger_stress import require, split, timings

POLL = 5
TICK = 3
BYTES = TICK * 1_250_000_000
SYNTHETIC_LAN = IPv4Network("10.0.0.0/16")
PAGES = {
    "overview": ("/admin", b"traffic-totals"),
    "people": ("/admin/people", b'data-username="test0000"'),
    "inbox": ("/admin/inbox", b'id="inbox"'),
    "alerts/history": ("/admin/alerts/history", b'id="alert-history"'),
    "status": ("/admin/status", b"software-updates"),
}


def emit(**data):
    print(json.dumps(data), flush=True)


def amounts(db, cfg):
    return {
        uid: (up, down)
        for uid, up, down in db.execute(
            """SELECT person,sum(uploaded),sum(downloaded) FROM usage
               WHERE stamp>=? AND stamp<? GROUP BY person""",
            (cfg["start"], cfg["end"]),
        )
    }


class Meter:
    """Commit actual controller transactions supplied with simulated kernel counters."""

    def __init__(self, db, users, hot):
        cfg = state.config(db)
        self.policy = traffic.policy(db)
        self.start = datetime.fromisoformat(cfg["start"])
        self.devices = {}
        self.steps = {}
        self.times = []
        self.costs = []
        if hot:
            # The 5% share crosses the default 2 GB threshold on the eleventh tick.
            share = BYTES // 20
            increments = [share, *split(BYTES - share, users - 1)]
        else:
            increments = split(BYTES, users)
        for person, amount in enumerate(increments, 1):
            # Give every account a distinct directional split to detect stale or
            # cross-account readings even with identical allowances and totals.
            up = amount // 4 + person
            self.steps[person] = up, amount - up
            key = (
                0,
                f"00:00:5e:00:{person >> 8:02x}:{person & 255:02x}",
                str(SYNTHETIC_LAN[person]),
            )
            db.execute("INSERT INTO traffic_links VALUES(?,?,?,?)", (person * 2 - 1, *key))
            self.devices[key] = person
        self.write(db, 0)
        self.initial = amounts(db, cfg)

    def write(self, db, tick):
        readings = {
            key: (self.steps[uid][0] * tick, self.steps[uid][1] * tick)
            for key, uid in self.devices.items()
        }
        snapshot = kernel_counters.Snapshot("live", self.start, readings)
        require(kernel_meter.commit(db, state.config(db), (snapshot,), *self.policy), "Meter gap")
        db.execute(
            """UPDATE traffic_state SET controller=unixepoch(), capture=unixepoch(),
               capture_seq=capture_seq+1 WHERE id=1"""
        )

    def advance(self):
        with state.database(write=True) as db:
            self.write(db, len(self.times) + 1)
        self.times.append(perf_counter())

    async def run(self, stop, start, end):
        due = start
        while not stop.is_set() and due < end:
            await asyncio.to_thread(self.advance)
            self.costs.append(perf_counter() - due)
            due += TICK
            try:
                await asyncio.wait_for(stop.wait(), max(0, due - perf_counter()))
            except TimeoutError:
                pass

    def expected(self, uid, tick):
        previous = self.initial.get(uid, (0, 0))
        return tuple(a + tick * b for a, b in zip(previous, self.steps[uid], strict=True))

    def check_balances(self, balances, before):
        # All rows must reflect one snapshot. A commit may finish between the
        # request and response, even before the writer records its timestamp.
        if not any(
            all(balances.get(uid, 0) == sum(self.expected(uid, tick)) for uid in self.steps)
            for tick in range(before, len(self.times) + 2)
        ):
            raise ValueError("Incorrect or stale account balances")

    def verify(self, seconds):
        ticks = len(self.times)
        with state.database() as db:
            cfg = state.config(db)
            total = traffic.status(db, cfg, totals=True)
            require(total["observed"] == total["assigned"] == BYTES * ticks, "Wrong vessel total")
            require(
                amounts(db, cfg) == {uid: self.expected(uid, ticks) for uid in self.steps},
                "Incorrect personal ledger",
            )
        emit(phase="meter", exact=True, ticks=ticks, added=BYTES * ticks, ms=timings(self.costs))
        return ticks == len(range(0, seconds, TICK)) and max(self.costs) < TICK


def prepare(args):
    crew, first, _ = portal_stress.seed(args.users, args.hours)
    with state.database(write=True) as db:
        # Use an almost-complete billing month even when invoked on the 1st.
        plan = json.loads(db.execute("SELECT plan FROM settings").fetchone()[0])
        plan.update(day=(datetime.now(UTC) + timedelta(days=2)).day, hour=0, zone="UTC")
        db.execute("UPDATE settings SET plan=?", (json.dumps(plan),))
        db.execute(
            "INSERT INTO policy VALUES(1,'network',?,'Synthetic LAN')", (str(SYNTHETIC_LAN),)
        )
        db.execute(
            """INSERT INTO daily_budgets SELECT id,'06:00','UTC',created
               FROM accounts WHERE id % 2=1"""
        )
        # Give the Inbox and history a realistic mix of pending allowance alerts.
        db.execute("UPDATE accounts SET quota_mode='custom',custom_bytes=1 WHERE id<=3")
        viewers = []

        def add(section, token, uid=0):
            csrf = db.execute(
                "SELECT csrf FROM sessions WHERE session_hash=?", (state.digest(token),)
            ).fetchone()[0]
            viewers.append(Viewer(section, token, csrf, uid))

        for uid, (_, token) in enumerate(crew[::2], 1):
            add("dashboard", token, uid)
        cfg = state.config(db)
        credential = db.execute("SELECT password_hash FROM administrators").fetchone()[0]
        for n in range(args.admins):
            name = "operator" if not n else f"operator{n}"
            if n:
                profile = identity.registration(
                    dict(first_name="Example", last_name=name, username=name)
                )
                admins._insert(db, profile, credential)
            admins.crew_account(db, cfg, name)
            add(
                tuple(PAGES)[n % len(PAGES)],
                first if not n else portal_stress.session(db, operator=name),
            )
        return viewers, Meter(db, args.users, args.hot)


class Viewer:
    """A single signed-in device, including validators and the last rendered reading."""

    def __init__(self, section, token, csrf, uid):
        self.section, self.token, self.csrf, self.uid = section, token, csrf, uid
        self.path, self.marker = PAGES.get(section, ("/dashboard", f"test{uid - 1:04d}".encode()))
        self.revisions = {}
        self.directory = {}
        self.balances = {}
        self.first_badge = self.badge = None
        self.rapid = False
        self.tick = 0

    def directory_state(self, body):
        for name in ("directory", "balance"):
            match = re.search(rf'data-{name}-revision="([^"]+)"'.encode(), body)
            if not match:
                raise ValueError("Missing directory revision")
            self.directory[f"X-{name.title()}-Revision"] = match[1].decode()
        self.balances = {
            int(uid): int(amount)
            for uid, amount in re.findall(
                rb'<tbody data-row data-id="(\d+)"[^>]* data-used="(\d+)"', body
            )
        }

    def page(self, body):
        if self.marker not in body or self.csrf.encode() not in body:
            raise ValueError("Wrong page or session")
        if self.section == "people":
            self.directory_state(body)

    def old_reads(self, i):
        if self.uid:
            return
        if i % 2 == 0:
            yield "traffic", "/admin/traffic-status?section=" + self.section, {}, b"traffic-control"
            if self.section == "overview":
                yield "review", "/admin/review-banner?section=overview", {}, b"review-banner"
            if self.section == "people":
                headers = self.directory.copy()
                if i % 12:
                    headers.pop("X-Balance-Revision", None)
                yield "people", self.path, headers, self.marker
        if self.section == "inbox" and i % 3 == 0:
            yield "inbox", self.path, {}, self.marker

    def live(self, i, expanded):
        parts = [] if self.uid else ["badge", "traffic"]
        detail = i % 2 == 0  # every ten seconds
        headers = {"X-Live-Session": self.csrf}
        params = {"section": self.section}
        if self.uid:
            parts.append("usage")
            if expanded:
                parts.append("daily")
                if detail:
                    parts.append("stats")
        elif self.section == "overview":
            parts.extend(("overview", "totals"))
            if expanded:
                params["open"] = "figures,services"
            if detail:
                parts.append("pace")
                if expanded:
                    parts.append("ranking")
        elif self.section == "people":
            parts.append("accounts")
            headers.update(self.directory)
            if not detail:
                headers.pop("X-Balance-Revision", None)
        elif self.section == "inbox":
            parts.append("inbox")
            if expanded:
                params["open"] = "rapid-use,near-limit,allowance-reached"
        elif self.section == "alerts/history" and detail:
            parts.append("history")
        elif self.section == "status" and detail:
            parts.extend(("logs", "upstream", "updates") if expanded else ("status_summary",))
            if expanded and i % 6 == 0:
                parts.append("health")
        self.requested = set(parts)
        params["parts"] = ",".join(parts)
        headers["X-Live-Revisions"] = json.dumps(self.revisions, separators=(",", ":"))
        return "/live?" + urlencode(params), headers

    def apply(self, body, meter, result, before):
        data = json.loads(body) if body else {}
        if not isinstance(data, dict) or data.keys() - self.requested:
            raise ValueError("Unexpected response")
        if self.requested - data.keys() - self.revisions.keys() - {"accounts"}:
            raise ValueError("Missing initial update")
        for part, update in data.items():
            if part == "accounts":
                if "html" in update:
                    self.directory_state(update["html"].encode())
                else:
                    if not update["zero"] or not isinstance(update["balances"], dict):
                        raise ValueError("Invalid balances")
                    self.balances = {
                        int(uid): int(amount) for uid, (amount, _) in update["balances"].items()
                    }
                    self.directory["X-Balance-Revision"] = update["revision"]
            else:
                if part == "badge":
                    if update["count"] < 0:
                        raise ValueError("Invalid badge")
                    self.badge = update["count"]
                    if self.first_badge is None:
                        self.first_badge = self.badge
                elif not update["html"]:
                    raise ValueError("Empty update")
                elif part == "inbox":
                    self.rapid |= 'id="rapid-use"' in update["html"]
                elif part == "history":
                    self.rapid |= 'data-anchor="rapid-1-' in update["html"]
                self.revisions[part] = update["v"]
        if not self.uid:
            return
        if "usage" in data:
            up, down = data["usage"]["up"], data["usage"]["down"]
            tick = (up - meter.initial.get(self.uid, (0, 0))[0]) // meter.steps[self.uid][0]
            if (
                tick < self.tick
                or tick > len(meter.times) + 1
                or meter.expected(self.uid, tick) != (up, down)
            ):
                raise ValueError("Incorrect usage")
            self.tick = tick
        if self.tick < before:
            result["behind"].append(before - self.tick)
        if self.tick and self.tick <= len(meter.times):
            result["age"].append(perf_counter() - meter.times[self.tick - 1])

    async def measure(
        self, client, result, meter, label, path, headers=None, marker=None, *, live=False
    ):
        then = perf_counter()
        size = 0
        try:
            before = len(meter.times)
            async with asyncio.timeout(8 if live else 20):
                status, _, body = await client.request(path, self.token, extra=headers)
            size = len(body)
            if status not in (200, 204):
                code = str(status)
            elif status == 204 and not headers:
                code = "unexpected_204"
            else:
                if live:
                    self.apply(body, meter, result, before)
                elif marker:
                    if status == 200 and marker not in body:
                        raise ValueError("Wrong response")
                    if status == 200 and label == "people":
                        self.directory_state(body)
                else:
                    self.page(body)
                if self.section == "people" and (
                    (not live and path == self.path and status == 200)
                    or "X-Balance-Revision" in (headers or {})
                ):
                    meter.check_balances(self.balances, before)
                code = str(status)
        except (OSError, EOFError, ValueError, KeyError, TypeError) as exc:
            client.close()
            code = type(exc).__name__
        result["samples"][label].append((perf_counter() - then, code, size))


def report(result):
    passed = True
    for label, samples in sorted(result["samples"].items()):
        counts = Counter(code for _, code, _ in samples)
        passed &= not counts.keys() - {"200", "204"}
        emit(
            phase=label,
            requests=len(samples),
            status=dict(counts),
            ms=timings([dt for dt, _, _ in samples]),
            bytes=sum(s for _, _, s in samples),
        )
    if result["age"]:
        emit(
            phase="freshness",
            reading_age_ms=timings(result["age"]),
            behind_at_request=dict(Counter(result["behind"])),
        )
    return passed and not result["behind"]


def rapid_report(viewers):
    admins = [v for v in viewers if not v.uid]
    badges = sum(v.badge is not None and v.badge > v.first_badge for v in admins)
    groups = {
        key: all(v.rapid for v in admins if v.section == section)
        for key, section in (("inbox", "inbox"), ("history", "alerts/history"))
    }
    emit(phase="rapid", badges_updated=badges, **groups)
    return badges == len(admins) and all(groups.values())


async def exercise(port, ctx, fixture, args):
    viewers, meter = fixture
    result = {"samples": defaultdict(list), "age": [], "behind": []}
    clients = [portal_stress.Client(port, ctx) for _ in viewers]
    slots = asyncio.Semaphore(12)
    stop = asyncio.Event()

    async def open_page(viewer, client):
        async with slots:
            async with asyncio.timeout(45):
                status, _, body = await client.request(viewer.path, viewer.token)
                require(status == 200, "Failed warmup")
                viewer.page(body)
                if viewer.section == "people":
                    meter.check_balances(viewer.balances, 0)
                if args.burst:
                    client.close()

    async def watch(n, viewer, client):
        # Spread each type of request separately so administrators do not bunch up.
        count = args.users if viewer.uid else args.admins
        index = n if viewer.uid else n - args.users
        phase = (index + 0.5) / count
        poll = 0 if args.burst else POLL * phase
        click = (phase * 30 + 2.5) % 30
        i = 0
        while min(click, poll) < args.seconds:
            await asyncio.sleep(max(0, start + min(click, poll) - perf_counter()))
            if click < poll:
                await viewer.measure(
                    client,
                    result,
                    meter,
                    "crew_click" if viewer.uid else "admin_click",
                    viewer.path,
                )
                click += 30
            else:
                if args.baseline:
                    for name, path, headers, marker in viewer.old_reads(i):
                        await viewer.measure(client, result, meter, name, path, headers, marker)
                else:
                    path, headers = viewer.live(i, args.open)
                    await viewer.measure(
                        client, result, meter, viewer.section, path, headers, live=True
                    )
                poll += POLL
                i += 1

    try:
        await asyncio.gather(*(open_page(v, c) for v, c in zip(viewers, clients, strict=True)))
        emit(
            phase="workload",
            users=args.users,
            admins=args.admins,
            seconds=args.seconds,
            baseline=args.baseline,
            expanded=args.open,
            burst=args.burst,
            hot=args.hot,
        )
        start = perf_counter()
        writer = asyncio.create_task(meter.run(stop, start, start + args.seconds))
        try:
            async with asyncio.timeout(args.seconds + 45):
                await asyncio.gather(
                    asyncio.sleep(args.seconds),
                    *(
                        watch(n, v, c)
                        for n, (v, c) in enumerate(zip(viewers, clients, strict=True))
                    ),
                )
        finally:
            stop.set()
            await writer
        emit(phase="finished", elapsed=round(perf_counter() - start, 3))
        ok = meter.verify(args.seconds) & report(result)
        if args.hot:
            ok &= rapid_report(viewers)
        return ok
    finally:
        for client in clients:
            client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--users", type=int, default=512)
    parser.add_argument("--admins", type=int, default=25)
    parser.add_argument("--hours", type=int, default=24)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--open", action="store_true", help="Also refresh expanded card details")
    parser.add_argument(
        "--burst", action="store_true", help="Reconnect and synchronize all polling clients"
    )
    parser.add_argument("--baseline", action="store_true", help="Use the earlier refresh requests")
    parser.add_argument(
        "--hot", action="store_true", help="Send 5%% to one account and check rapid alerts"
    )
    args = parser.parse_args()
    if not (
        1 <= args.users <= 700
        and 1 <= args.admins <= 50
        and 0 <= args.hours <= 744
        and 5 <= args.seconds <= 600
    ):
        parser.error("Outside the bounded lab profile")
    if args.hot and (args.baseline or args.users < 32 or args.admins < 4 or args.seconds < 45):
        parser.error("--hot needs live polling, at least 32 crew, 4 admins and 45 seconds")
    portal_stress.run(args, parser, lambda: prepare(args), exercise)


if __name__ == "__main__":
    main()
