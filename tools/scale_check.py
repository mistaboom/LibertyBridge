"""Disposable crew-size storage and page-render check. No network or live data."""

import os
import re
import secrets
import tempfile
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from fastapi.testclient import TestClient

from libertybridge import accounts, admins, attribution, cli, meter, pace, state, web
from libertybridge.archive import export_zip

COUNT = 140


def exercise_week(db, devices, start):
    """One week of hourly deltas, replayed through a temporary ledger."""
    hours = 7 * 24
    uploaded, downloaded = 1_000_000, 4_000_000
    began = time.monotonic()
    for hour in range(1, hours + 1):
        stamp = start + timedelta(hours=hour)
        batch = [
            meter.Sample(person, device, stamp, uploaded, downloaded) for person, device in devices
        ]
        if meter.import_usage(db, batch) != len(batch):
            raise RuntimeError("Missing hourly usage")
        for point in batch:
            attribution.attach(
                db, point.person, point.device, stamp, {"youtube": (uploaded // 2, downloaded // 2)}
            )
    if meter.import_usage(db, batch):
        raise RuntimeError("Replayed checkpoint changed usage")
    count = hours * len(devices)
    expected = count * (uploaded + downloaded)
    cfg = state.config(db)
    report = pace.report(db, cfg, sample=False, now=stamp)
    person = devices[0][0]
    estimates = attribution.breakdown(db, cfg, person)
    if report.used != expected or sum(entry.total for entry in estimates[None]) * COUNT != expected:
        raise RuntimeError("Cycle, service and account totals disagree")
    print(
        f"Reconciled {count:,} hourly rows and service estimates in {time.monotonic() - began:.2f} seconds"
    )
    return expected


def run():
    if os.geteuid() == 0:
        raise SystemExit("Run as an unprivileged user.")
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, LIBERTYBRIDGE_DATA=tmp),
        patch.object(state, "datetime", wraps=datetime) as clock,
    ):
        clock.now.return_value = datetime(2024, 6, 3, 12, tzinfo=UTC)
        start = time.monotonic()
        state.init()
        devices = []
        with state.database(write=True) as db:
            cfg = state.config(db)
            for i in range(COUNT):
                name = f"Example Crew {i:03d}"
                password = secrets.token_urlsafe()
                a = accounts.register(
                    db,
                    cfg,
                    dict(
                        username=f"crew{i:03d}",
                        first_name="Example",
                        last_name=f"Crew {i:03d}",
                        password=password,
                        confirm=password,
                        agree="yes",
                        version="1",
                        method="typed",
                        typed=name,
                    ),
                )
                accounts.review(
                    db, cfg, "fixture", dict(id=a["id"], action="approve", verified="yes")
                )
                person = db.execute(
                    "SELECT person FROM accounts WHERE id=?", (a["id"],)
                ).fetchone()[0]
                for kind in ("Phone", "Laptop"):
                    devices.append(
                        (person, accounts.bind_browser(db, a["id"], secrets.token_hex(), kind))
                    )
            stamp = clock.now.return_value
            clock.now.return_value += timedelta(days=7)
            expected_bytes = exercise_week(db, devices, stamp)
        print(
            f"Created {COUNT} approved accounts, {len(devices)} registrations and {state.volume(expected_bytes)} of sample usage in {time.monotonic() - start:.2f} seconds"
        )
        with TestClient(web.app, base_url="http://127.0.0.1:8787") as client:
            client.get("/").raise_for_status()
            admin_password = secrets.token_urlsafe()
            with state.database(write=True) as db:
                admins.bootstrap(
                    db,
                    dict(
                        first_name="Test",
                        last_name="Operator",
                        username="fixture",
                        password=admin_password,
                        confirm=admin_password,
                    ),
                )
                csrf = web.session(db, client.cookies["lb"])["csrf"]
            dashboard = client.post(
                "/login",
                data=dict(csrf=csrf, username="fixture", password=admin_password),
                follow_redirects=True,
            )
            dashboard.raise_for_status()
            if dashboard.url.path != "/dashboard" or "Unlimited" not in dashboard.text:
                raise RuntimeError("Administrator usage unavailable")
            t = time.monotonic()
            overview = client.get("/admin")
            overview.raise_for_status()
            if (
                'data-source="recorded"' not in overview.text
                or state.volume(expected_bytes) not in overview.text
            ):
                raise RuntimeError("Wrong billing chart source or total")
            print(f"Recorded overview rendered in {1000 * (time.monotonic() - t):.0f} ms")
            t = time.monotonic()
            page = client.get("/admin/people")
            page.raise_for_status()
            usernames = re.findall(r'\bdata-username="([^"]+)"', page.text)
            expected = {"fixture"} | {f"crew{i:03d}" for i in range(COUNT)}
            if len(usernames) != len(expected) or set(usernames) != expected:
                raise RuntimeError("Expected one row for each crew member and the administrator")
            print(
                f"Directory with {COUNT + 1} accounts rendered in "
                f"{1000 * (time.monotonic() - t):.0f} ms, {len(page.content):,} bytes"
            )
        with state.database() as db, tempfile.TemporaryFile() as out:
            # The administrator can inspect usage before signing the current agreement.
            if export_zip(db, out) != COUNT:
                raise RuntimeError("Missing agreements")
            print(f"Agreement ZIP {out.tell():,} bytes")
        print(
            f"SQLite {state.location().stat().st_size:,} bytes, snapshot {cli.backup().stat().st_size:,} bytes"
        )
    print("PASS  Removed temporary test database")


if __name__ == "__main__":
    run()
