"""Local maintenance commands. Run as the service user through the installed wrapper."""

import argparse
import getpass
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from zoneinfo import ZoneInfo

from . import (
    __version__,
    appliance,
    attribution,
    health,
    outage_credits,
    portal,
    state,
    traffic,
    upstream,
)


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
                copy.execute(
                    "UPDATE traffic_state SET controller=0, capture=0, requested=?, mode=?",
                    (restored, restored),
                )
                # Old releases also use this command before applying migrations.
                columns = {row[1] for row in copy.execute("PRAGMA table_info(traffic_state)")}
                resets = {
                    "capture_seq": 0,
                    "last_unsupported": 0,
                    "granted_devices": 0,
                    "granted_infrastructure": 0,
                    "grant_state": "unknown",
                }
                for column, value in resets.items():
                    if column in columns:
                        copy.execute(f"UPDATE traffic_state SET {column}=?", (value,))
            if copy.execute("SELECT 1 FROM sqlite_master WHERE name='device_owners'").fetchone():
                copy.execute("DELETE FROM device_owners WHERE released>=seq")
            for table in (
                "approval_devices",
                "device_signouts",
                "device_conflicts",
                "recent_usage",
                "outage_polls",
                "usage_reviews",
                "rapid_inbox",
                "usage_events",
                "kernel_shutdown",
                "password_requests",
            ):
                if copy.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone():
                    copy.execute(f"DELETE FROM {table}")
            if copy.execute("SELECT 1 FROM sqlite_master WHERE name='kernel_meter'").fetchone():
                from . import kernel_meter

                kernel_meter.clear(copy)
                copy.execute("UPDATE traffic_state SET counter_fault=0, counter_gaps=0")
            if copy.execute("SELECT 1 FROM sqlite_master WHERE name='portal_settings'").fetchone():
                # The default row clears legacy device selections too.
                copy.execute("INSERT OR REPLACE INTO portal_settings(id) VALUES(1)")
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


def _bridge_address():
    """Read the live address, including DHCP, without trusting old worker state or a draft."""
    try:
        bridges = [
            path.parent.name
            for path in Path("/sys/class/net").glob("*/bridge")
            if (path.parent / "ifalias").read_text().strip() == "LibertyBridge"
        ]
        if len(bridges) != 1:
            raise ValueError("Expected one managed LibertyBridge bridge. Check the port profile.")
        interfaces = json.loads(
            subprocess.check_output(
                ["/usr/bin/ip", "-j", "-4", "addr", "show", "scope", "global"],
                timeout=3,
                stderr=subprocess.DEVNULL,
            )
        )
        return portal.interface_address(interfaces, bridges[0])
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError(
            "Cannot verify the live management address. Check the bridge at the console."
        ) from exc


def repair_management():
    """Restore just the portal's host exemption, with an explicit local confirmation."""
    from . import settings

    if not sys.stdin.isatty():
        raise ValueError("Run management recovery at an interactive terminal.")

    def review(db):
        if traffic.worker_update_active():
            raise ValueError("A traffic worker update is in progress. Try again after it finishes.")
        address = _bridge_address()
        if any(ip_address(address) in net for net in traffic.policy(db)[0]):
            return None
        requested = db.execute("SELECT requested FROM traffic_state WHERE id=1").fetchone()[0]
        return f"{address}/32", requested

    with state.database() as db:
        pending = review(db)
    if not pending:
        print("The active management address is already covered. No change made.")
        return
    prefix, requested = pending
    print(f"Add {prefix} to Unmetered networks for management access only.")
    print(f"Workers may resume the requested mode immediately ({traffic.MODES[requested]}).")
    print("Monitor only allows internet access for everyone. IP, DHCP, DNS and TLS stay unchanged.")
    try:
        confirmation = input(
            "Type the displayed host prefix to confirm or press Enter to cancel > "
        )
    except EOFError:
        confirmation = ""
    if confirmation.strip() != prefix:
        print("Cancelled. No change made.")
        return
    # Never hold a transaction while waiting for the operator.
    with state.database(write=True) as db:
        if review(db) != pending:
            raise ValueError("The address, network policy or requested mode changed. Review again.")
        settings.save(
            db,
            state.config(db),
            "Local console",
            dict(action="network", label="Management recovery", address=prefix),
        )
    print("Saved the host prefix. Verify both workers, internet mode and routed local networks.")


def repair_interfaces():
    """Review installed or pending Ethernet roles from the local console."""
    from . import interfaces

    if not sys.stdin.isatty():
        raise ValueError("Run interface recovery at an interactive terminal.")
    labels = interfaces.ROLE_LABELS

    def show(ports):
        for role, label in labels.items():
            if role in ports:
                port = ports[role]
                print(f"  {label} · {port['name']} · {port['mac'] or 'Not detected'}")

    def prompt(message):
        try:
            return input(message + " > ").strip()
        except EOFError:
            return ""

    profile = appliance.exchange({"interfaces": "inspect"})
    print("Press Enter at any prompt to exit without changes.")
    if profile["pending"]:
        print("Scheduled for the next restart")
        show(profile["pending"])
        if prompt("Type CANCEL to cancel this change") != "CANCEL":
            return
        roles = None
    else:
        if profile["failed"]:
            print("The previous change failed at startup. Verify the cabling before retrying.")
        current = profile["current"]
        print("Installed assignments")
        show(current)
        choices = {port["name"]: port for port in profile["ports"]}
        print("Detected wired ports")
        for name, port in choices.items():
            print(f"  {name} · {port['mac']} · {port['reason'] or port['link']}")
        if sum(not port["reason"] for port in choices.values()) < len(current):
            raise ValueError("Too few available ports. Check the installed adapters.")
        roles = {}
        for role in current:
            name = prompt(f"{labels[role]} port name")
            if not name:
                return
            roles[role] = name
        proposed = interfaces.select_ports(choices, current, roles)
        print("Proposed assignments for the next restart")
        show(proposed)
        if "lan" in current:
            print("Verify both cable labels. Never connect both ports to the same network.")
            if not profile["armed"]:
                print("Crew LAN will stay disconnected until armed at the console.")
        if profile["dhcp"]:
            print("Check the DHCP reservation. A different MAC can change the management IP.")
        if prompt("Type SAVE to schedule these assignments") != "SAVE":
            return

    # The helper checks the review again. Never wait for input under a database lock.
    with state.database(write=True) as db:
        appliance.change_interfaces(db, "Local console", profile["revision"], roles=roles)
    if roles is None:
        print("Canceled the scheduled interface change.")
    else:
        print("Saved for next restart. Power off before moving cables.")


def status():
    with state.database() as db:
        cfg = state.config(db)
        count = db.execute(
            "SELECT count(*) FROM accounts WHERE patrol=? AND status IN ('pending','active','suspended')",
            (cfg["patrol"],),
        ).fetchone()[0]
        info = traffic.status(db, cfg)
        mode = info["mode"] if info["enabled"] else "preview"
        print(f"LibertyBridge {__version__} | {mode} | monitoring {info['available']}")
        if info["enabled"]:
            report = upstream.read()
            print(f"Upstream · {report.label} · {report.reason}")
            # Status can run before an older database has been migrated.
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='outage_settings'").fetchone():
                print(f"Outage credits · {outage_credits.MODES[outage_credits.mode(db)]}")
            print(
                f"Requested mode {traffic.MODES[info['requested']]} · "
                f"traffic controls {'healthy' if info['healthy'] else 'unconfirmed'}"
            )
            for worker in ("meter", "controller"):
                age = info[f"{worker}_age"]
                print(
                    worker.capitalize(),
                    "heartbeat",
                    f"{age}s ago" if age is not None else "unknown",
                )
            if info["error"]:
                print(info["error"])
            print(info["grant_message"])
            if info["granted_devices"] is not None:
                print(
                    f"Permissions · {info['granted_devices']} personal · "
                    f"{info['granted_infrastructure']} infrastructure"
                )
            if info["counter_gaps"]:
                print(
                    f"Possible forwarding counter gaps {info['counter_gaps']}. Compare provider usage."
                )
            print(f"Capture drops {info['drops']}")
            print(info["unsupported_summary"])
            if info["classification_warning"]:
                print(info["classification_warning"])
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
    groups = {
        "classified": "App or site",
        "network": "Network",
        "protocol": "Protocol only",
        "unidentified": "Unclassified",
    }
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
            "repair-management",
            "repair-interfaces",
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
    elif args.command in ("repair-management", "repair-interfaces"):
        try:
            if args.command == "repair-interfaces":
                repair_interfaces()
            else:
                repair_management()
        except (ValueError, sqlite3.Error) as exc:
            parser.error(str(exc))
    elif args.command == "bootstrap-admin":
        from . import admins, identity

        if not sys.stdin.isatty():
            parser.error("Run initial setup at an interactive terminal.")
        with state.database() as db:
            if admins.directory(db):
                parser.error("Already initialized. Use the Accounts page.")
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
