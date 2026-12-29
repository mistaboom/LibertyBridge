"""Local maintenance commands. Run as the service user through the installed wrapper."""

import argparse
import getpass
import os
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from . import __version__, attribution, health, state, traffic


def backup():
    """Keep seven daily SQLite snapshots, replacing the UTC day's copy atomically."""
    src = state.location()
    if not src.is_file():
        raise FileNotFoundError(src)
    store = src.parent / "snapshots"
    store.mkdir(mode=0o700, exist_ok=True)
    target = store / datetime.now(UTC).strftime("libertybridge-%Y-%m-%d.sqlite3")
    fd, name = tempfile.mkstemp(dir=store, prefix=".backup-")
    os.close(fd)
    temp = Path(name)
    try:
        with closing(sqlite3.connect(src)) as live, closing(sqlite3.connect(temp)) as copy:
            live.backup(copy)
            copy.execute("DELETE FROM sessions")
            copy.execute("DELETE FROM password_setup")
            if copy.execute("SELECT 1 FROM sqlite_master WHERE name='traffic_requests'").fetchone():
                copy.execute("DELETE FROM traffic_requests")
                # Restoring a snapshot taken while enforcing (or in
                # transition) must never silently remove an existing gate.
                requested, mode, fault = copy.execute(
                    "SELECT requested, mode, fault FROM traffic_state WHERE id=1"
                ).fetchone()
                restored = "monitor" if requested == mode == "monitor" and not fault else "block"
                copy.execute("UPDATE traffic_state SET controller=0, capture=0, requested=?, mode=?",
                             (restored, restored))
            if copy.execute("SELECT 1 FROM sqlite_master WHERE name='portal_settings'").fetchone():
                copy.execute("UPDATE portal_settings SET mode='off',mac=''")
                copy.execute("DELETE FROM portal_peers")
            if copy.execute("SELECT 1 FROM sqlite_master WHERE name='policy_events'").fetchone():
                from . import policy_events, unassigned

                policy_events.clear(copy)
                copy.execute("DELETE FROM personal_sites")
                unassigned.clear(copy)
            copy.commit()
            copy.execute("VACUUM")
            if (
                copy.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                or copy.execute("PRAGMA foreign_key_check").fetchone()
            ):
                raise RuntimeError("Backup verification failed")
        temp.replace(target)
        for old in sorted(store.glob("libertybridge-????-??-??.sqlite3"), reverse=True)[7:]:
            old.unlink()
    finally:
        temp.unlink(missing_ok=True)
    return target


def status():
    with state.database() as db:
        cfg = state.config(db)
        count = db.execute(
            "SELECT count(*) FROM accounts WHERE patrol=?", (cfg["patrol"],)
        ).fetchone()[0]
        info = traffic.status(db, cfg)
        mode = info["mode"] if info["enabled"] else "preview"
        print(f"LibertyBridge {__version__} | {mode} | monitoring {info['available']}")
        print(f"Current patrol · {count} account(s) · agreement v{cfg['terms']['version']}")
        print(
            f"Standard {state.gigabytes(cfg['plan'].allowance_bytes)} GB · next reset {cfg['end']}"
        )
        print("Database check", db.execute("PRAGMA quick_check").fetchone()[0])
        info = health.snapshot(db)
        zone = ZoneInfo(cfg["plan"].zone)
        print(
            f"Provider time {cfg['as_of'].astimezone(zone):%Y-%m-%d %H:%M %Z} · clock sync {info.clock}"
        )
        print(f"Free disk space {info.size(info.free)} of {info.size(info.total)}")
        print(
            f"Database {info.size(info.database)} including {info.size(info.archives)} of patrol ZIPs"
        )
        print(f"Local snapshots {info.size(info.backups)}")
        if info.latest:
            print(f"Latest snapshot {info.latest.astimezone(zone):%Y-%m-%d %H:%M %Z}")
        if warning := info.backup_warning(cfg["as_of"]):
            print(warning)
        if info.low_space:
            print("Low disk space. Review storage before the next backup.")


def coverage():
    duration = 120
    before = traffic.capture_snapshot()
    print(f"Measuring internet traffic for {duration} seconds...", file=sys.stderr, flush=True)
    time.sleep(duration)
    sample = traffic.capture_delta(before, traffic.capture_snapshot())
    total = sample["observed"]
    print(f"Internet sample | {sample['seconds']} seconds | {total} bytes")
    groups = {"classified": "App or site", "network": "Network",
              "protocol": "Protocol only", "unidentified": "Unclassified"}
    for key, label in groups.items():
        amount = sample["coverage"][key]
        share = f"{amount / total:.2%}" if total else "n/a"
        if 0 < amount * 10000 < total:
            share = "<0.01%"
        elif 0 < (total - amount) * 10000 < total:
            share = ">99.99%"
        print(f"{label:<14} {amount:>14} bytes  {share:>8}")
    print(f"Capture drops {sample['drops']} | Unsupported frames {sample['unsupported']}")
    for row in sample["services"][:10]:
        print(f"{row.label} | {row.up} up + {row.down} down = {row.total} bytes")
    details = attribution.protocol_totals(sample["services"])
    if details:
        print("Recorded protocol evidence (included in network and protocol totals)")
        for row in details:
            print(f"{row.label} | {row.total} bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=[
            "status",
            "coverage",
            "backup",
            "bootstrap-admin",
            "export-agreements",
            "add-test-crew",
            "remove-test-crew",
        ],
    )
    args = parser.parse_args()
    if not state.location().is_file():
        parser.error("Start the LibertyBridge service first.")
    if args.command == "status":
        status()
    elif args.command == "coverage":
        try:
            coverage()
        except ValueError as exc:
            parser.error(str(exc))
    elif args.command == "backup":
        print(backup())
    elif args.command == "bootstrap-admin":
        from . import admins, identity

        if not sys.stdin.isatty():
            parser.error("Run initial setup at an interactive terminal.")
        with state.database() as db:
            if admins.directory(db):
                parser.error("Already initialized. Use the Administrators page.")
        form = {
            key: input(label + " > ")
            for key, label in (
                ("first_name", "First name"),
                ("middle_name", "Middle name (optional)"),
                ("last_name", "Last name"),
                ("username", "Administrator username"),
            )
        }
        form["password"] = getpass.getpass("New administrator password > ")
        form["confirm"] = getpass.getpass("Confirm administrator password > ")
        try:
            with state.database(write=True) as db:
                username = admins.bootstrap(db, form)
            print(f"Created administrator {username}")
        except identity.Problem as exc:
            parser.error(exc.message)
    elif args.command in ("add-test-crew", "remove-test-crew"):
        from . import samples

        with state.database(write=True) as db:
            cfg = state.config(db)
            if args.command == "add-test-crew":
                count = len(samples.create(db, cfg, "Local console"))
            else:
                count = samples.clear(db, cfg, "Local console")
        print(f"{count} test accounts affected.")
    elif args.command == "export-agreements":
        from .archive import export_zip

        if sys.stdout.isatty():
            parser.error("Redirect output to a private ZIP file.")
        with state.database() as db:
            count = export_zip(db, sys.stdout.buffer)
        print(f"Exported {count} agreement(s).", file=sys.stderr)


if __name__ == "__main__":
    main()
