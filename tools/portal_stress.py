"""Bounded HTTPS load test of a new loopback portal with disposable data.

No external target, credentials, existing database or listener settings are accepted.
"""

import argparse
import asyncio
import json
import math
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from libertybridge import accounts, admins, engine, identity, state
from tools.ledger_stress import Counters, require, split, timings

HOST = "127.0.0.1"


def session(db, uid=None, device=None, operator=None):
    token = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO sessions VALUES(?,?,?,?,?,?)",
        (
            state.digest(token),
            secrets.token_urlsafe(32),
            uid,
            device,
            operator,
            int(time.time()) + 3600,
        ),
    )
    return token


def seed(users, hours):
    """Preload sessions and hourly readings. Timed sign-ins use real password checks."""
    state.init()
    stamp = datetime.now(UTC).replace(microsecond=0)
    stamps = [(stamp - timedelta(hours=h)).isoformat() for h in range(hours, 0, -1)]
    created = (stamp - timedelta(hours=hours + 1)).isoformat()
    password = secrets.token_urlsafe()
    auth = dict(password=password, confirm=password)
    hashed = identity.password_hash(auth)
    crew = []
    with state.database(write=True) as db:
        cfg = state.config(db)
        admins.bootstrap(
            db, dict(first_name="Example", last_name="Operator", username="operator", **auth)
        )

        admin = session(db, operator="operator")
        for i in range(users):
            name = f"test{i:04d}"
            row = accounts.insert_pending(
                db, cfg, dict(first_name="Synthetic", last_name=name, username=name), hashed
            )
            uid = row["id"]
            db.execute(
                "INSERT INTO people(id,name_key,full_name,first_name,last_name) VALUES(?,?,?,?,?)",
                (uid, row["name_key"], row["full_name"], "Synthetic", name),
            )
            db.execute(
                "UPDATE accounts SET created=?,status='active',person=?,approved_at=?,approved_by='operator' WHERE id=?",
                (created, uid, created, uid),
            )
            db.execute(
                "INSERT INTO acceptance VALUES(?,1,?,'typed',?,NULL)",
                (uid, created, row["full_name"]),
            )
            for label in ("Phone", "Laptop"):
                device = accounts.bind_browser(db, uid, secrets.token_hex(32), label)
                crew.append((name, session(db, uid, device)))
                db.executemany(
                    "INSERT INTO usage VALUES(?,?,?,1000000,4000000)",
                    ((uid, device, t) for t in stamps),
                )
        db.execute(
            "INSERT INTO service_usage SELECT person,device,stamp,'youtube',500000,2000000 FROM usage"
        )
    return crew, admin, password


class Client:
    """One persistent TLS stream per device. The selected responses all have known lengths."""

    def __init__(self, port, ctx):
        self.port, self.ctx = port, ctx
        self.writer = None

    async def connect(self):
        self.reader, self.writer = await asyncio.open_connection(HOST, self.port, ssl=self.ctx)

    def close(self):
        if self.writer:
            self.writer.close()
            self.writer = None

    async def request(self, path, cookie="", fields=None, *, extra=None):
        if not self.writer:
            await self.connect()
        data = urlencode(fields).encode() if fields else b""
        headers = [f"{'POST' if fields else 'GET'} {path} HTTP/1.1", f"Host: {HOST}:{self.port}"]
        if cookie:
            headers.append("Cookie: lb=" + cookie)
        if extra:
            headers.extend(f"{name}: {value}" for name, value in extra.items())
        if fields:
            headers.extend(
                [
                    "Content-Type: application/x-www-form-urlencoded",
                    f"Content-Length: {len(data)}",
                    f"Origin: https://{HOST}:{self.port}",
                    "Accept: application/json",
                ]
            )
        self.writer.write(("\r\n".join(headers) + "\r\n\r\n").encode() + data)
        await self.writer.drain()
        head = await self.reader.readuntil(b"\r\n\r\n")
        code = int(head.split()[1])
        if code == 204:
            return code, head, b""
        length = re.search(rb"(?im)^content-length: (\d+)", head)
        if not length:
            raise ValueError("Expected a fixed-length response")
        body = await self.reader.readexactly(int(length[1]))
        return code, head, body

    async def prepare(self, action, slots):
        async with slots:
            await self.connect()
            if action:
                code, head, body = await self.request("/")
                if code != 200:
                    raise RuntimeError(f"Session initialization returned {code}")
                self.cookie = re.search(rb"lb=([^;]+)", head)[1].decode()
                self.csrf = re.search(rb'name="csrf" value="([^"]+)"', body)[1].decode()

    async def sample(self, path, cookie, want, fields=None):
        start = time.perf_counter()
        size = 0
        try:
            async with asyncio.timeout(55):
                if fields:
                    fields["csrf"] = self.csrf
                    cookie = self.cookie
                code, head, body = await self.request(path, cookie, fields)
                size = len(body)
                if code == 200 and want not in body:
                    code = "wrong_body"
                if fields and code == 200:
                    token = re.search(rb"lb=([^;]+)", head)[1].decode()
                    status, _, screen = await self.request("/dashboard", token)
                    if status != 200 or fields["username"].encode() not in screen:
                        code = "wrong_session"
        except (OSError, EOFError, ValueError) as e:
            self.close()
            code = type(e).__name__
        return time.perf_counter() - start, str(code), size


def report(label, count, results, elapsed):
    ok = sorted(dt for dt, code, _ in results if code == "200")

    def percentile(p):
        return round(ok[math.ceil(len(ok) * p) - 1] * 1000, 1) if ok else None

    print(
        json.dumps(
            dict(
                phase=label,
                clients=count,
                requests=len(results),
                status=dict(Counter(code for _, code, _ in results)),
                seconds=round(elapsed, 3),
                success_per_sec=round(len(ok) / elapsed, 1),
                p50_ms=percentile(0.5),
                p95_ms=percentile(0.95),
                p99_ms=percentile(0.99),
                max_ms=percentile(1),
                mean_bytes=sum(size for _, _, size in results) // len(results),
            )
        ),
        flush=True,
    )
    return len(ok) == len(results)


async def checkpoints(count, stop):
    """Write one second of synthetic 10 Gbit/s traffic on every tick of a mixed run."""
    backend = Counters()
    controller = engine.Engine(backend, aggregate=True)
    bindings = {f"0200{device:08X}": device for device in range(1, count + 1)}
    policy = await asyncio.to_thread(controller.start, bindings)
    require(len(policy.devices) == count, "Missing virtual device")
    amount = 1_250_000_000
    steps = {
        device: (part // 4, part - part // 4) for device, part in enumerate(split(amount, count), 1)
    }
    samples = []
    due = time.perf_counter()
    while not stop.is_set():
        backend.advance(steps, (0, 0))
        t = time.perf_counter()
        added = await asyncio.to_thread(controller.checkpoint)
        require(added == amount, "Incorrect mixed-workload checkpoint")
        samples.append(time.perf_counter() - t)
        due += 1
        try:
            await asyncio.wait_for(stop.wait(), max(0, due - time.perf_counter()))
        except TimeoutError:
            pass
    require(await asyncio.to_thread(controller.stop) == 0, "Unexpected final bytes")
    print(
        json.dumps(
            dict(
                phase="meter",
                samples=len(samples),
                added=len(samples) * amount,
                ms=timings(samples),
                over_one_second=sum(dt > 1 for dt in samples),
            )
        ),
        flush=True,
    )
    return bool(samples) and max(samples) < 1


async def exercise(port, ctx, fixture, args):
    crew, admin, password = fixture

    async def phase(label, count, rounds, choose, action=None, seconds=0):
        clients = [Client(port, ctx) for _ in range(count)]
        slots = asyncio.Semaphore(12)
        try:
            if label != "cold_landing":
                await asyncio.wait_for(
                    asyncio.gather(*(c.prepare(action, slots) for c in clients)), 90
                )
            results = []

            def run(c, i):
                path, cookie, want = choose(i)
                fields = None
                if action:
                    fields = dict(username=crew[2 * i][0], password=password)
                    if action == "join":
                        name = f"new{i:04d}"
                        fields.update(
                            username=name,
                            first_name="Test",
                            last_name=name,
                            confirm=password,
                            version="1",
                            agree="yes",
                            method="typed",
                            typed="Test " + name,
                        )
                return c.sample(path, cookie, want, fields)

            t = time.perf_counter()
            done = 0
            while time.perf_counter() - t < seconds if seconds else done < rounds:
                results.extend(await asyncio.gather(*(run(c, i) for i, c in enumerate(clients))))
                done += 1
            return report(label, count, results, time.perf_counter() - t)
        finally:
            for c in clients:
                c.close()

    def dashboard(i):
        username, cookie = crew[i % len(crew)]
        return "/dashboard", cookie, username.encode()

    def overview(i):
        return "/admin", admin, b'data-source="recorded"'

    def people(i):
        return "/admin/people", admin, b'data-username="test0000"'

    def mixed(i):
        if i == 0:
            return overview(i)
        if i == 1:
            return people(i)
        if i % 10 == 0:
            return "/tips", crew[i % len(crew)][1], b"Data tips"
        return dashboard(i)

    probe = Client(port, ctx)
    code, _, _ = await asyncio.wait_for(probe.request("/health"), 12)
    if code != 200:
        raise RuntimeError("Test server did not start")
    probe.close()
    largest = max(args.levels)
    ok = True

    async def auth_bursts():
        passed = True
        for name, count in (("login", args.logins), ("join", args.joins)):
            if count:
                passed &= await phase(
                    name, count, 1, lambda i: ("/" + name, "", b"/dashboard"), action=name
                )
        return passed

    if not args.auth_only:
        ok &= await phase("cold_landing", largest, 1, lambda i: ("/", "", b'name="csrf"'))
        for label, request in (("overview", overview), ("directory", people)):
            ok &= await phase(label, 1, 4, request)
        for count in args.levels:
            ok &= await phase(
                "dashboard", count, max(args.rounds, 8 if count == 1 else 1), dashboard
            )
        if args.meter:
            stop = asyncio.Event()
            writer = asyncio.create_task(checkpoints(len(crew), stop))
        try:
            traffic = phase("mixed", largest, args.rounds, mixed, seconds=args.seconds)
            if args.overlap:
                ok &= all(await asyncio.gather(traffic, auth_bursts()))
            else:
                ok &= await traffic
        finally:
            if args.meter:
                stop.set()
                ok &= await writer
    if not args.overlap:
        ok &= await auth_bursts()
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--users", type=int, default=140)
    parser.add_argument("--hours", type=int, default=600)
    parser.add_argument("--levels", default="1,20,140,280")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument(
        "--seconds",
        type=int,
        default=0,
        help="Run the mixed phase for this long instead of a fixed number of rounds",
    )
    parser.add_argument("--logins", type=int, default=0)
    parser.add_argument("--joins", type=int, default=0)
    parser.add_argument("--auth-only", action="store_true")
    parser.add_argument(
        "--overlap",
        action="store_true",
        help="Start the sign-in and registration phases during the timed mixed workload",
    )
    parser.add_argument(
        "--meter",
        action="store_true",
        help="Run 10 Gbit/s synthetic accounting alongside the timed mixed phase",
    )
    args = parser.parse_args()
    args.levels = [int(v) for v in args.levels.split(",")]
    if not (
        1 <= args.users <= 1500
        and 0 <= args.hours <= 744
        and args.hours * args.users <= 600000
        and 1 <= min(args.levels) <= max(args.levels) <= 600
        and len(args.levels) <= 12
        and 1 <= args.rounds <= 20
        and 0 <= args.seconds <= 600
        and 0 <= args.logins <= min(args.users, 500)
        and 0 <= args.joins <= min(args.users, 280)
        and (not args.auth_only or args.logins or args.joins)
        and (
            not args.overlap
            or (
                not args.auth_only
                and args.seconds >= 5
                and max(args.logins, args.joins) > 0
                and max(args.levels) + max(args.logins, args.joins) <= 900
            )
        )
        and (
            not args.meter
            or (not args.auth_only and args.seconds >= 3 and args.seconds <= 15 * args.users)
        )
    ):
        parser.error("Outside the bounded lab profile")
    run(args, parser, lambda: seed(args.users, args.hours), exercise)


def run(args, parser, prepare, workload):
    """Run an isolated portal workload with a private certificate, listener and database."""
    if os.geteuid() == 0 or "LB_CREW_HOST" in os.environ or "LB_ENABLE_NETWORK" in os.environ:
        parser.error("Run under an unprivileged development account outside the portal service")
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, LIBERTYBRIDGE_DATA=tmp),
        socket.socket() as sock,
    ):
        fixture = prepare()
        print(
            json.dumps(
                dict(
                    users=args.users,
                    devices=args.users * 2,
                    hourly_rows=args.users * 2 * args.hours,
                    db_bytes=state.location().stat().st_size,
                )
            ),
            flush=True,
        )
        crt = Path(tmp) / "cert.pem"
        key = Path(tmp) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=" + HOST,
                "-addext",
                "subjectAltName=IP:" + HOST,
                "-out",
                str(crt),
                "-keyout",
                str(key),
            ],
            stderr=subprocess.DEVNULL,
            check=True,
        )
        ctx = ssl.create_default_context(cafile=str(crt))
        # Uvicorn's --fd wrapper labels inherited sockets AF_UNIX, bypassing
        # asyncio's usual TCP_NODELAY. Set it on the parent TCP listener too.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.bind((HOST, 0))
        sock.listen(1024)
        cmd = [
            sys.executable,
            "-B",
            "-m",
            "uvicorn",
            "libertybridge.web:app",
            "--fd",
            str(sock.fileno()),
            "--ssl-certfile",
            str(crt),
            "--ssl-keyfile",
            str(key),
            "--no-access-log",
            "--no-proxy-headers",
            "--log-level",
            "warning",
            "--timeout-keep-alive",
            "120",
        ]
        started = time.perf_counter()
        before = os.times()
        child = subprocess.Popen(cmd, pass_fds=[sock.fileno()])
        try:
            ok = asyncio.run(workload(sock.getsockname()[1], ctx, fixture, args))
            mem = [
                line.strip()
                for line in Path(f"/proc/{child.pid}/status").read_text().splitlines()
                if line.startswith("VmHWM:")
            ]
            print("Peak portal RSS", *mem, flush=True)
        finally:
            child.terminate()
            child.wait(timeout=20)
        after = os.times()
        cpu = sum(after[2:4]) - sum(before[2:4])
        print(
            json.dumps(
                dict(
                    phase="portal",
                    cpu_seconds=round(cpu, 3),
                    wall_seconds=round(time.perf_counter() - started, 3),
                )
            ),
            flush=True,
        )
        with state.database() as db:
            if (
                db.execute("PRAGMA quick_check").fetchone()[0] != "ok"
                or db.execute("PRAGMA foreign_key_check").fetchone()
            ):
                raise RuntimeError("Invalid database")
        if not ok:
            raise SystemExit("Incomplete responses. Check statuses above.")


if __name__ == "__main__":
    main()
