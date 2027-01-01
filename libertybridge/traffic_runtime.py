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
from datetime import UTC, datetime
from pathlib import Path
from threading import Event

from . import (
    approval_devices,
    kernel_meter,
    live_meter,
    manual_devices,
    portal_peers,
    portal_settings,
    state,
    traffic,
    traffic_rules,
)
from .network import canonical_mac
from .capture_pool import ParallelObserver
from .packet_ring import DEFAULT_RING_MIB
from .portal import portal_address

LOG = logging.getLogger("libertybridge.traffic")
_COUNTER_PERIOD = 3
_ESTIMATE_LEAD = 0.15  # Leave time for the observer's SQLite commit.
_COUNTER_ERRORS = (OSError, RuntimeError, ValueError, sqlite3.Error, subprocess.SubprocessError)


def _poll_delay(now, end, checkpoint):
    """Aim for two batches per counter reading, without waiting for the controller.

    Independent two- and three-second loops alternate between too little and
    too much evidence. Use the last successful commit as a timing hint only.
    After a clock adjustment or a stalled controller, keep polling normally.
    """
    delay = _COUNTER_PERIOD / 2
    if checkpoint is not None:
        elapsed = (now - checkpoint).total_seconds()
        until_flush = _COUNTER_PERIOD - elapsed - _ESTIMATE_LEAD
        if 0.25 <= until_flush <= 2:
            delay = until_flush
    return max(0.01, min(delay, (end - now).total_seconds()))


def _checkpoint(db):
    row = db.execute("SELECT stamp FROM kernel_meter WHERE id=1").fetchone()
    return datetime.fromisoformat(row[0]) if row else None


@dataclass(frozen=True)
class Ports:
    lan: str
    router: str
    macs: tuple
    address: str
    bridge: str = ""
    bridge_mac: str = ""
    indices: tuple[int, ...] = ()

    @classmethod
    def load(cls):
        directory = Path(os.environ["CREDENTIALS_DIRECTORY"])
        bridge = Path("/sys/class/net") / os.environ["LB_INTERFACE"]
        if (bridge / "ifalias").read_text().strip() != "LibertyBridge":
            raise ValueError("Unknown managed bridge")
        names, macs, indices = [], [], []
        for role in ("lan", "router"):
            name, mac = (directory / role).read_text().split()
            mac = canonical_mac(mac).lower()
            if (bridge / "brif" / name).resolve().parent.name != name:
                raise ValueError("Incorrect interface")
            interface = Path("/sys/class/net") / name
            if (interface / "address").read_text().strip() != mac:
                raise ValueError("Interface identity changed")
            names.append(name)
            macs.append(mac)
            indices.append(int((interface / "ifindex").read_text()))
        if len(set(names)) != 2 or sorted(names) != sorted(
            p.name for p in (bridge / "brif").iterdir()
        ):
            raise ValueError("Unexpected port list")
        bridge_mac = canonical_mac((bridge / "address").read_text()).lower()
        indices.append(int((bridge / "ifindex").read_text()))
        return cls(*names, tuple(macs), portal_address(), bridge.name, bridge_mac, tuple(indices))

    def validate(self, networks):
        if not any(ipaddress.ip_address(self.address) in net for net in networks):
            raise ValueError("Management prefix missing in local networks")


def observe(ports, stop):
    while not stop.is_set():
        _observe_ports(ports, stop)
        if not stop.is_set():
            ports = Ports.load()
            LOG.warning("Bridge interfaces changed. Reopening both capture queues.")


def _log_frame_details(source):
    details = source.take_frame_details()
    if details:
        LOG.info("Unsupported frame details since last report: %s", details)


def _changed_watches(before, after):
    return {mac for mac, registration in after.items() if before.get(mac) != registration}


def _observe_ports(ports, stop):
    from . import domain_names, inbox, policies, policy_index, providers

    with state.database() as db:
        cfg = state.config(db)
        checkpoint = _checkpoint(db)
        networks, bypass = traffic.policy(db)
        ports.validate(networks)
        owners = traffic.bindings(db, cfg, networks, bypass)
        watched = manual_devices.watch(db)
        approved = approval_devices.watch(db)
        watch_macs = inbox.watch_macs(db, watched, bypass).union(approved)
        configured = policies.read(db)
        revision = policies.revision(db)
    # Avoid first-packet file and decompression stalls. Forked readers inherit
    # the same read-only data as the supervisor.
    providers.prepare()
    domain_names._public()
    index = policy_index.Index(configured)
    next_check = time.monotonic() + 60
    prior_owners = {}
    changed_watches = set()
    readers = int(os.environ.get("LB_INSPECTION_WORKERS", "1"))
    ring_mib = int(os.environ.get("LB_INSPECTION_RING_MIB", DEFAULT_RING_MIB))
    source = ParallelObserver(
        readers,
        ports.lan,
        ports.address,
        ports.router,
        (*ports.macs, ports.bridge_mac),
        index=index,
        ring_mib=ring_mib,
        placement=os.environ.get("LB_INSPECTION_PLACEMENT", "scheduler"),
    )
    LOG.info("Using %d packet inspection reader(s), %d MiB per port per reader", readers, ring_mib)
    last_log = last_drops = last_bad = uploaded = downloaded = 0
    LOG.info("Metering started. Policy matches stay in the restricted local event log.")
    try:
        while not stop.is_set():
            delay = _poll_delay(datetime.now(UTC), datetime.fromisoformat(cfg["end"]), checkpoint)
            source.watch_macs = watch_macs
            intervals = source.poll_billing(networks, delay, changed=changed_watches)
            captured_at = int(time.time())
            # Packet sockets follow interface indices, not names or MACs. A
            # re-enumerated adapter can otherwise look like an idle network.
            try:
                changed = Ports.load() != ports
            except (OSError, ValueError):
                changed = True
            with state.database(write=True) as db:
                fresh = state.config(db)
                checkpoint = _checkpoint(db)
                same_patrol = fresh["patrol"] == cfg["patrol"]
                if not same_patrol:
                    owners = {}
                    source.clear_hints()
                live_meter.record_evidence(
                    db,
                    fresh,
                    intervals,
                    networks,
                    bypass,
                    owners,
                    policy_match=index.match,
                    same_patrol=same_patrol,
                    prior_owners=prior_owners,
                )
                new_unsupported = source.unsupported - last_bad
                db.execute(
                    """UPDATE traffic_state SET capture=?,capture_seq=capture_seq+?,
                              drops=drops+?,unsupported=unsupported+?,
                              last_unsupported=coalesce(?,last_unsupported),management_address=? WHERE id=1""",
                    (
                        0 if changed else captured_at,
                        int(not changed),
                        source.drops - last_drops,
                        new_unsupported,
                        captured_at if new_unsupported > 0 else None,
                        ports.address,
                    ),
                )
                if changed:
                    # Retain estimates, but a partial sample must not renew
                    # permissions or establish new device bindings.
                    db.execute("DELETE FROM portal_peers")
                    return
                networks, bypass = traffic.policy(db)
                ports.validate(networks)
                pending = traffic.match_peers(db, source.peers(), networks, bypass)
                # Discovery evidence is optional. Never roll back service
                # labels or authenticated links if its temporary cache fails.
                db.execute("SAVEPOINT discovery")
                try:
                    portal_peers.record(db, source.peers(max_age=portal_peers.MAX_AGE))
                except (ValueError, sqlite3.Error):
                    db.execute("ROLLBACK TO discovery")
                    LOG.warning("Portal discovery cache unavailable")
                finally:
                    db.execute("RELEASE discovery")
                inbox.observe(db, source.attachments, watch_macs, networks)
                old_manual, old_approved = watched, approved
                watched = manual_devices.match(
                    db, watched, source.attachments, networks, bypass, pending=pending
                )
                approved = approval_devices.match(
                    db, approved, source.attachments, networks, bypass, pending=pending, cfg=fresh
                )
                changed_watches = _changed_watches(old_manual, watched) | _changed_watches(
                    old_approved, approved
                )
                watch_macs = inbox.watch_macs(db, watched, bypass).union(approved)
                prior_owners = owners
                owners = traffic.bindings(db, fresh, networks, bypass)
                cfg = fresh
                current = policies.revision(db)
                reload_lists = current != revision or time.monotonic() >= next_check
                if reload_lists:
                    configured = policies.read(db)
            if reload_lists:
                # Keep file checks and index loading outside the meter commit.
                index.refresh(configured)
                source.refresh(configured)
                revision = current
                next_check = time.monotonic() + 60
            last_drops, last_bad = source.drops, source.unsupported
            for interval in intervals:
                for up, down in interval.readings.values():
                    uploaded += up
                    downloaded += down
            if time.monotonic() - last_log > 300:
                reasons = ""
                if last_bad:
                    reasons = "".join(
                        f" {key}={n}" for key, n in sorted(source.unsupported_reasons.items())
                    )
                LOG.info(
                    "Classified packet copies since start: up=%d down=%d inspected=%s "
                    "capture_drops=%d unsupported=%d%s",
                    uploaded,
                    downloaded,
                    source.packets,
                    last_drops,
                    last_bad,
                    reasons,
                )
                _log_frame_details(source)
                last_log = time.monotonic()
    finally:
        source.close()
        # A worker restart or interface change can precede the next five-minute report.
        _log_frame_details(source)


def reconcile(ports, *, started=None, counters_ok=True):
    """Only change the access gate when entering or leaving a restrictive mode."""
    mode = traffic_rules.current()
    with state.database() as db:
        cfg = state.config(db)
        status = traffic.status(db, cfg)
        desired = status["requested"]
        grant_state = desired
        prompt = None
        networks, bypass, allowed = (), (), ()
        if desired != "monitor" or mode != "monitor":
            # A missing database can be recreated by the web service with a
            # default monitor row. Never let an empty store lift a boot block.
            networks, bypass = traffic.policy(db)
            ports.validate(networks)
        if mode == "startup":
            # A heartbeat saved before reboot is insufficient. Keep the full
            # forwarding hold until this boot has a working meter and counters.
            sequence = db.execute("SELECT capture_seq FROM traffic_state WHERE id=1").fetchone()[0]
            if started is None or sequence <= started or not (status["available"] and counters_ok):
                return
        if desired != "monitor":
            if mode == "monitor":
                # No open forwarding window while deriving grants or setting
                # up a new VLAN reply path. An error leaves this block in place.
                traffic_rules.apply(
                    "block", ports.lan, ports.router, networks, (), (), install_only=True
                )
            sequence = db.execute("SELECT capture_seq FROM traffic_state WHERE id=1").fetchone()[0]
            if (
                desired == "quota"
                and counters_ok
                and status["available"]
                and (started is None or sequence > started)
            ):
                allowed = tuple(traffic.allowed(db, cfg, networks, bypass))
                grant_state = "active" if allowed or bypass else "empty"
                settings = portal_settings.read(db)
                # Install in the same transaction as the quota gate. A previous
                # controller fault must not prevent retrying this transaction.
                if settings.mode == "on":
                    prompt = traffic_rules.Prompt(ports.bridge, ports.address, ports.bridge_mac)
            else:
                bypass = ()
                if desired == "quota":
                    grant_state = "meter_wait" if status["available"] else "meter_stale"
                    if not counters_ok:
                        grant_state = "counter_fault"
    # Anchor the report before applying the lease. Waiting for a busy database
    # after installation must never make expired permissions look current.
    checked = int(time.time())
    fault = mode == "unknown"
    if not fault and (mode != desired or desired != "monitor"):
        args = desired, ports.lan, ports.router, networks, allowed, bypass
        try:
            traffic_rules.apply(*args, prompt=prompt)
            if desired == "quota":
                traffic_rules.verify_grants(ports.lan, ports.router, allowed, bypass)
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            fault = True
            if desired == "quota" and (mode != "startup" or traffic_rules.current() != "startup"):
                # Keep local services reachable but issue no grants when a
                # requested policy cannot be installed in full.
                try:
                    traffic_rules.apply("block", ports.lan, ports.router, networks, (), ())
                except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                    LOG.error("Cannot confirm the safety block. Existing grants will expire.")
        mode = traffic_rules.current()
        fault |= mode != desired
        if mode == "startup":
            mode = "block"  # Keep the internal startup hold out of the saved mode enum.
    if fault:
        grant_state = "fault"
    if fault or mode != "quota":
        allowed, bypass = (), ()
    with state.database(write=True) as db:
        before = db.execute(
            "SELECT mode,fault,counter_fault FROM traffic_state WHERE id=1"
        ).fetchone()
        if tuple(before) != (mode, int(fault), int(not counters_ok)):
            event = (
                "Internet controls require attention"
                if fault
                else f"Internet mode applied · {traffic.MODES[mode]}"
            )
            if not counters_ok:
                event = "Forwarding counters unavailable. Verify usage and internet controls."
            state.audit(db, "bridge", event)
            LOG.info("%s", event)
        db.execute(
            """UPDATE traffic_state SET controller=?,mode=?,fault=?,management_address=?,
                      granted_devices=?,granted_infrastructure=?,grant_state=?,counter_fault=? WHERE id=1""",
            (
                checked,
                mode,
                int(fault),
                ports.address,
                len(allowed),
                len(bypass),
                grant_state,
                int(not counters_ok),
            ),
        )


def _revoke_leases(ports):
    """End active grants before waiting for any final accounting work."""
    if traffic_rules.current() != "quota":
        return
    with state.database() as db:
        networks, _ = traffic.policy(db)
    ports.validate(networks)
    traffic_rules.apply("block", ports.lan, ports.router, networks, (), ())
    with state.database(write=True) as db:
        db.execute("""UPDATE traffic_state SET controller=0,mode='block',grant_state='block',
                      granted_devices=0,granted_infrastructure=0 WHERE id=1""")


def control(ports, stop):
    # A clock correction can move the next heartbeat behind the controller's
    # startup time. Require a new committed sample, independent of wall time.
    started = None
    try:
        while not stop.is_set():
            current = Ports.load()
            if started is None or current != ports:
                ports = current
                with state.database() as db:
                    started = db.execute(
                        "SELECT capture_seq FROM traffic_state WHERE id=1"
                    ).fetchone()[0]
            # Commit usage before calculating balances. Counter failures
            # withhold grants but still allow the controller to apply a block
            # or honor a deliberate return to nonblocking monitoring.
            try:
                counters_ok = kernel_meter.poll(ports)
            except _COUNTER_ERRORS as error:
                LOG.error("Forwarding counter sample failed (%s)", type(error).__name__)
                counters_ok = False
            reconcile(ports, started=started, counters_ok=counters_ok)
            stop.wait(_COUNTER_PERIOD)
    finally:
        try:
            _revoke_leases(ports)
        finally:
            # The shutdown guard can detach a port before SIGTERM or the next
            # Ports.load(). Only the controller has access to both counters and ledger.
            try:
                kernel_meter.drain(ports)
            except _COUNTER_ERRORS as error:
                LOG.error("Final forwarding counter read failed (%s)", type(error).__name__)


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    worker = {"monitor": observe, "controller": control}[sys.argv[1]]
    worker(Ports.load(), stop)


if __name__ == "__main__":
    main()
