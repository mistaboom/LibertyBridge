"""Two independent systemd workers. Only the controller can manage its nft table."""

import ipaddress
import logging
import os
import signal
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Event

from . import live_meter, manual_devices, portal_peers, portal_settings, state, traffic, traffic_rules
from .network import canonical_mac
from .observe import Observer
from .portal import portal_address

LOG = logging.getLogger("libertybridge.traffic")


@dataclass(frozen=True)
class Ports:
    lan: str
    router: str
    macs: tuple
    address: str
    bridge: str = ""
    bridge_mac: str = ""

    @classmethod
    def load(cls):
        directory = Path(os.environ["CREDENTIALS_DIRECTORY"])
        bridge = Path("/sys/class/net") / os.environ["LB_INTERFACE"]
        if (bridge / "ifalias").read_text().strip() != "LibertyBridge":
            raise ValueError("Unknown managed bridge")
        names, macs = [], []
        for role in ("lan", "router"):
            name, mac = (directory / role).read_text().split()
            mac = canonical_mac(mac).lower()
            if (bridge / "brif" / name).resolve().parent.name != name:
                raise ValueError("Incorrect interface")
            if (Path("/sys/class/net") / name / "address").read_text().strip() != mac:
                raise ValueError("Interface identity changed")
            names.append(name)
            macs.append(mac)
        if len(set(names)) != 2 or sorted(names) != sorted(p.name for p in (bridge / "brif").iterdir()):
            raise ValueError("Unexpected port list")
        bridge_mac = canonical_mac((bridge / "address").read_text()).lower()
        return cls(*names, tuple(macs), portal_address(), bridge.name, bridge_mac)

    def validate(self, networks):
        if not any(ipaddress.ip_address(self.address) in net for net in networks):
            raise ValueError("Management prefix missing in local networks")


def observe(ports, stop):
    from . import catalog, policy_events

    with state.database() as db:
        cfg = state.config(db)
        networks, bypass = traffic.policy(db)
        ports.validate(networks)
        owners = traffic.bindings(db, cfg, networks, bypass)
        watched = manual_devices.watch(db)
    index = catalog.Index()
    next_check = time.monotonic() + 60
    source = Observer(ports.lan, ports.address, router=ports.router,
                      local_macs=(*ports.macs, ports.bridge_mac), buffered=True,
                      policy_match=index.match)
    last_log = last_drops = last_bad = uploaded = downloaded = 0
    LOG.info("Metering started. Policy matches stay in the restricted local event log.")
    try:
        while not stop.is_set():
            if time.monotonic() >= next_check:
                index.refresh()
                next_check = time.monotonic() + 60
            # Request the last flush at the boundary, not after a full new interval.
            delay = max(0.01, min(2, (datetime.fromisoformat(cfg["end"]) - cfg["as_of"]).total_seconds()))
            source.watch_macs = watched.keys()
            readings = source.poll(networks, delay)
            with state.database(write=True) as db:
                fresh = state.config(db)
                if fresh["patrol"] != cfg["patrol"]:
                    owners = {}
                    source.clear_hints()
                live_meter.record(db, fresh, readings, networks, bypass, owners)
                # Event storage must never roll back the vessel's byte ledger.
                db.execute("SAVEPOINT traffic_alerts")
                try:
                    events = ((*key, count) for key, count in source.events.items())
                    policy_events.record(db, fresh, events, owners, policy_match=index.match)
                    live_meter.sites(db, fresh, source.sites, owners)
                except (ValueError, OverflowError, sqlite3.Error):
                    db.execute("ROLLBACK TO traffic_alerts")
                    source.diagnostics["missed_events"] += len(source.events)
                    LOG.warning("Policy event batch unavailable")
                finally:
                    db.execute("RELEASE traffic_alerts")
                live_meter.diagnostics(db, fresh, source.diagnostics)
                networks, bypass = traffic.policy(db)
                ports.validate(networks)
                traffic.match_peers(db, source.peers(), networks, bypass)
                # Discovery evidence is optional. Never roll back metered
                # bytes or authenticated links if its temporary cache fails.
                db.execute("SAVEPOINT discovery")
                try:
                    portal_peers.record(db, source.peers(max_age=portal_peers.MAX_AGE))
                except (ValueError, sqlite3.Error):
                    db.execute("ROLLBACK TO discovery")
                    LOG.warning("Portal discovery cache unavailable")
                finally:
                    db.execute("RELEASE discovery")
                watched = manual_devices.match(db, watched, source.attachments, networks, bypass)
                owners = traffic.bindings(db, fresh, networks, bypass)
                db.execute("""UPDATE traffic_state SET capture=?,drops=drops+?,
                              unsupported=unsupported+? WHERE id=1""",
                           (int(time.time()), source.drops-last_drops, source.unsupported-last_bad))
                cfg = fresh
            last_drops, last_bad = source.drops, source.unsupported
            for up, down in readings.values():
                uploaded += up
                downloaded += down
            if time.monotonic() - last_log > 300:
                LOG.info("Since start: up=%d down=%d capture_drops=%d unsupported=%d",
                         uploaded, downloaded, last_drops, last_bad)
                last_log = time.monotonic()
                if Ports.load() != ports:
                    raise RuntimeError("Bridge ports changed")
    finally:
        source.close()


def reconcile(ports, *, started=0):
    """Never touch the ruleset for an already nonblocking installation."""
    mode = traffic_rules.current()
    with state.database() as db:
        cfg = state.config(db)
        status = traffic.status(db, cfg)
        desired = status["requested"]
        prompt = None
        networks, bypass, allowed = (), (), ()
        if desired != "monitor" or mode != "monitor":
            # A missing database can be recreated by the web service with a
            # default monitor row. Never let an empty store lift a boot block.
            networks, bypass = traffic.policy(db)
            ports.validate(networks)
        if desired != "monitor":
            if mode == "monitor":
                # No open forwarding window while deriving grants or setting
                # up a new VLAN reply path. An error leaves this block in place.
                traffic_rules.apply("block", ports.lan, ports.router, networks, (), (), install_only=True)
            capture = db.execute("SELECT capture FROM traffic_state WHERE id=1").fetchone()[0]
            if desired == "quota" and status["available"] and capture > started:
                allowed = tuple(traffic.allowed(db, cfg, networks, bypass))
                settings = portal_settings.read(db)
                # Install in the same transaction as the quota gate. A previous
                # controller fault must not prevent retrying this transaction.
                if settings.mode != "off":
                    prompt = traffic_rules.Prompt(ports.bridge, ports.address, ports.bridge_mac, settings.mac)
            else:
                bypass = ()
    fault = mode == "unknown"
    if not fault and (mode != desired or desired != "monitor"):
        args = desired, ports.lan, ports.router, networks, allowed, bypass
        try:
            traffic_rules.apply(*args, prompt=prompt)
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            fault = True
            if desired == "quota":
                # Keep local services reachable but issue no grants when a
                # requested policy cannot be installed in full.
                try:
                    traffic_rules.apply("block", ports.lan, ports.router, networks, (), ())
                except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                    LOG.error("Cannot confirm the safety block. Existing grants will expire.")
        mode = traffic_rules.current()
        fault |= mode != desired
    with state.database(write=True) as db:
        before = db.execute("SELECT mode,fault FROM traffic_state WHERE id=1").fetchone()
        if tuple(before) != (mode, int(fault)):
            event = "Internet controls require attention" if fault else f"Internet mode applied · {traffic.MODES[mode]}"
            state.audit(db, "bridge", event)
            LOG.info("%s", event)
        db.execute("UPDATE traffic_state SET controller=?,mode=?,fault=? WHERE id=1",
                   (int(time.time()), mode, int(fault)))


def control(ports, stop):
    started = int(time.time())
    try:
        while not stop.is_set():
            reconcile(ports, started=started)
            stop.wait(3)
    finally:
        # Normal stops revoke leases immediately. A hard kill or hung
        # service still cannot renew the kernel timeout.
        if traffic_rules.current() == "quota":
            with state.database() as db:
                networks, _ = traffic.policy(db)
            ports.validate(networks)
            traffic_rules.apply("block", ports.lan, ports.router, networks, (), ())


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    worker = {"monitor": observe, "controller": control}[sys.argv[1]]
    worker(Ports.load(), stop)


if __name__ == "__main__":
    main()
