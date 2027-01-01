"""Shared policy snapshots, live progress and authenticated mode requests.

The portal cannot open packet sockets or install forwarding rules. A session
identifies a registration. An observation on the LAN supplies its attachment.
"""

import time
from collections import defaultdict
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network

from . import attribution, daily_budget, device_ownership, grants, state, traffic_rules
from .classify import LABELS
from .network import canonical_mac
from .portal import is_lan

MODES = {"monitor": "Monitor only", "quota": "Enforce quotas", "block": "Block all internet"}
STALE = 8
PEER_SECONDS = 30
CLASSIFICATION_WARNING_SECONDS = 5 * 60


_CHECK_DEVICES = "Check device links, approval, signatures, address policy, pauses and allowances."
_GRANT_MESSAGES = {
    "monitor": "Monitor only records usage. LibertyBridge allows internet access without sign-in and does not enforce quotas.",
    "block": "Block all internet stops external traffic for personal and infrastructure devices.",
    "active": "The controller verified the installed permissions and both port leases.",
    "empty": f"No eligible devices or infrastructure bypasses. {_CHECK_DEVICES}",
    "meter_stale": "A recent meter sample is required to issue or renew permissions.",
    "meter_wait": "Waiting for the first new meter sample after startup or an adapter change.",
    "counter_fault": "Forwarding counters unavailable. Quota permissions cannot be renewed.",
    "controller_stale": "Controller heartbeat missing or stale. Current permissions cannot be verified.",
    "fault": "The controller could not confirm the requested rules. Check the bridge and controller.",
    "unknown": "Waiting for the controller to verify installed permissions.",
}


def _age(now, stamp):
    return now - stamp if 0 < stamp <= now else None


def status(db, cfg, *, totals=False):
    # Maintenance checks can run against the previous schema during an upgrade.
    row = dict(db.execute("SELECT * FROM traffic_state WHERE id=1").fetchone())
    now = int(time.time())
    age = _age(now, row["capture"])
    controller_age = _age(now, row["controller"])
    available = age is not None and age < STALE
    expiry = traffic_rules.LEASE_SECONDS if row["mode"] == "quota" else STALE
    controlled = controller_age is not None and controller_age < expiry
    enabled = bool(
        row["capture"]
        or row["controller"]
        or row.get("capture_seq")
        or row.get("management_address")
        or row["mode"] != "monitor"
        or row["requested"] != "monitor"
        or row["fault"]
    )
    grant_state = row.get("grant_state", "unknown")
    message = ""
    if row["fault"] or row["mode"] == "unknown":
        grant_state = "fault"
        message = "Unable to verify the internet controls. Check the controller service."
    elif enabled and not controlled:
        grant_state = "controller_stale"
        message = (
            "Controller offline. Check the controller service and verify forwarding at the console."
            if available
            else "No current worker heartbeats. Check both bridge services at the console."
        )
    elif row.get("counter_fault"):
        grant_state = "counter_fault"
        message = (
            "Cannot confirm forwarded byte counts. Check the controller and compare provider usage."
        )
    elif not enabled:
        grant_state = "unknown"
    elif row["mode"] in ("monitor", "block"):
        grant_state = row["mode"]
    elif not available:
        grant_state = "meter_stale"
    elif grant_state not in ("meter_stale", "meter_wait", "active", "empty"):
        grant_state = "unknown"
    if not message and enabled:
        if not available:
            message = "No recent meter sample. Check the monitor service, bridge ports and appliance clock."
        elif row["requested"] != row["mode"]:
            message = (
                f"Waiting for {MODES[row['requested']]}. Check the controller if the change stalls."
            )
    # Old meters kept only a cumulative count. Neither a fresh heartbeat
    # nor an upgrade proves that any of those frames were just observed.
    last_unsupported = row.get("last_unsupported", 0)
    unsupported_age = _age(now, last_unsupported)
    summary = f"Unsupported frames · {row['unsupported']:,} total"
    warning = ""
    if row["unsupported"]:
        reported = (
            datetime.fromtimestamp(last_unsupported, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
            if unsupported_age is not None
            else "unknown"
        )
        summary += f" · Last reported {reported}"
        if unsupported_age is not None and unsupported_age < CLASSIFICATION_WARNING_SECONDS:
            warning = (
                "The monitor could not read some recent packet copies. Service estimates or device "
                "matches may be incomplete. Linux counts forwarded bytes separately."
            )
    ready = (
        available
        and controlled
        and grant_state not in ("fault", "meter_stale", "meter_wait", "counter_fault")
    )
    # Withhold unverified or expired grant counts, even if the last mode is known.
    verified = grant_state in ("active", "empty", "meter_wait", "block") or (
        grant_state == "meter_stale" and row.get("grant_state") == "meter_stale"
    )
    grant_message = _GRANT_MESSAGES[grant_state]
    if grant_state == "active" and not row["granted_devices"]:
        grant_message = f"Only infrastructure permissions are active. {_CHECK_DEVICES}"
    info = dict(
        enabled=enabled,
        available=available,
        mode=row["mode"],
        requested=row["requested"],
        ready=ready,
        healthy=ready
        and grant_state != "unknown"
        and row["mode"] == row["requested"]
        and not message,
        meter_age=age,
        controller_age=controller_age,
        meter_healthy=available,
        controller_healthy=controlled and grant_state not in ("fault", "counter_fault"),
        counter_gaps=row.get("counter_gaps", 0),
        grant_state=grant_state,
        grant_message=grant_message,
        granted_devices=row.get("granted_devices", 0) if verified else None,
        granted_infrastructure=row.get("granted_infrastructure", 0) if verified else None,
        updated=f"{age}s ago" if age is not None else "Waiting",
        drops=row["drops"],
        unsupported=row["unsupported"],
        last_unsupported=last_unsupported,
        unsupported_summary=summary,
        classification_warning=warning,
        error=message,
        observed=0,
        unassigned=0,
        assigned=0,
        infrastructure=0,
        classified=0,
        network=0,
        protocol=0,
        unidentified=0,
        hardware_only=hardware_required(db),
    )
    if totals:
        info["capture"] = row["capture"]
        services = {}
        for group, service, up, down in db.execute(
            """SELECT category,service,sum(uploaded),sum(downloaded) FROM traffic_hours
               WHERE stamp>=? AND stamp<? GROUP BY category,service""",
            (cfg["start"], cfg["end"]),
        ):
            if service not in LABELS:
                service = "unknown"
            amounts = services.setdefault(service, [0, 0])
            amounts[0] += up
            amounts[1] += down
            info[group] += up + down
            info["observed"] += up + down
        info["services"] = attribution.entries(services)
        info.update(attribution.coverage(info["services"]))
        info["detection"] = dict(
            db.execute(
                """SELECT coalesce(sum(queries),0) queries,coalesce(sum(replies),0) replies,
                     coalesce(sum(matches),0) matches,coalesce(sum(dns_bytes),0) dns_bytes,
                     coalesce(sum(missed_events),0) missed_events FROM detection_hours
               WHERE stamp>=? AND stamp<?""",
                (cfg["start"], cfg["end"]),
            ).fetchone()
        )
    return info


def capture_snapshot():
    """Read the aggregate ledger and its capture watermark in one transaction."""
    with state.database() as db:
        cfg = state.config(db)
        info = status(db, cfg, totals=True)
    if not info["available"]:
        raise ValueError("No recent capture. Check the traffic meter and retry.")
    if not info["controller_healthy"]:
        raise ValueError("No confirmed forwarding counters. Check the controller and retry.")
    info["period"] = cfg["patrol"], cfg["start"], cfg["end"]
    return info


def capture_delta(before, after):
    """Compare services across all categories so a reassignment adds no bytes."""
    if before["counter_gaps"] != after["counter_gaps"]:
        raise ValueError(
            "Forwarding counters changed or filled. Review usage and start a new sample."
        )
    if before["period"] != after["period"]:
        raise ValueError("Patrol or billing cycle changed. Start a new sample.")
    seconds = after["capture"] - before["capture"]
    if seconds <= 0:
        raise ValueError("Capture time did not advance. Check the traffic meter and retry.")
    drops = after["drops"] - before["drops"]
    unsupported = after["unsupported"] - before["unsupported"]
    amounts = {row.key: [row.up, row.down] for row in after["services"]}
    for row in before["services"]:
        pair = amounts.setdefault(row.key, [0, 0])
        pair[0] -= row.up
        pair[1] -= row.down
    if drops < 0 or unsupported < 0 or any(min(pair) < 0 for pair in amounts.values()):
        raise ValueError("Traffic counters reset. Start a new sample.")
    rows = attribution.entries(amounts)
    groups = attribution.coverage(rows)
    return dict(
        seconds=seconds,
        drops=drops,
        unsupported=unsupported,
        services=rows,
        observed=sum(groups.values()),
        coverage=groups,
    )


def worker_update_active():
    """The root installer owns this lock, which the web process can only read."""
    try:
        with open("/opt/libertybridge/.worker-update-lock", "rb") as lock:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def request_mode(db, actor, current, mode, previous):
    from .identity import check

    check(mode in MODES, "Choose an internet mode.")
    check(
        not worker_update_active(),
        "A traffic worker update is in progress. Try again after it finishes.",
        409,
    )
    check(
        previous == current["requested"], "Another operator changed the mode. Refresh first.", 409
    )
    if mode != "monitor":
        check(current["ready"], "The bridge is not ready for internet controls.", 409)
        check(
            db.execute("SELECT 1 FROM policy WHERE category='network'").fetchone(),
            "Configure onboard networks before enabling restrictions.",
            409,
        )
    if mode != previous:
        db.execute("UPDATE traffic_state SET requested=? WHERE id=1", (mode,))
        state.audit(db, actor, f"Requested internet mode · {MODES[mode]}")


def policy(db):
    networks, infrastructure = grants.exceptions(db)
    return tuple(ip_network(net) for net in networks), frozenset(m.lower() for m in infrastructure)


def client_address(address, networks):
    """Accept private clients on new VLANs without exempting new destinations."""
    return is_lan(address) or any(ip_address(address) in net for net in networks)


def observed_devices(previous, current, attachments, networks, bypass, pending):
    """Resolve watched MACs to one unambiguous LAN address on the expected VLAN.

    The same registration must be waiting at both ends of an observation.
    Return None on conflict so a manual link can also withdraw its old IP.
    """
    if not previous or not current:
        return
    addresses = defaultdict(set)
    owners = defaultdict(set)
    for vlan, mac, address in attachments:
        if ip_address(address).version != 4 or not client_address(address, networks):
            continue
        owners[vlan, address].add(mac)
        if (
            mac in current
            and current[mac] == previous.get(mac)
            and mac not in bypass
            and (vlan, mac) not in pending
        ):
            addresses[mac].add((vlan, address))

    for mac, seen in addresses.items():
        vlan, address = next(iter(seen))
        if len(seen) == 1 and vlan != current[mac][0]:
            continue
        unique = len(seen) == 1 and len(owners[vlan, address]) == 1
        yield mac, address if unique else None


def queue_peer(db, device, client, *, authenticated=True):
    """Called after real authentication. Never take a MAC or IP from a form or proxy."""
    if not device or not client:
        return
    address, port = client
    if not isinstance(port, int) or not 1 <= port <= 65535:
        return
    try:
        ip = ip_address(address)
    except ValueError:
        return
    if ip.version != 4 or ip.is_loopback or not ip.is_private:
        return
    queued = db.execute(
        """INSERT OR REPLACE INTO traffic_requests(device,address,port,created,pending)
           SELECT d.id,?,?,?,a.status='pending' FROM devices d JOIN accounts a ON a.id=d.account
           WHERE d.id=? AND d.revoked=0 AND a.is_sample=0 AND a.status IN ('active','pending')""",
        (str(ip), port, int(time.time()), device),
    )
    if queued.rowcount:
        # A new endpoint supersedes any earlier registration on this browser.
        db.execute("DELETE FROM approval_devices WHERE device=?", (device,))
        if authenticated:
            device_ownership.signed_in(db, device)


def match_peers(db, peers, networks, bypass):
    """Match direct HTTPS flows and return links waiting on account approval."""
    from . import approval_devices

    now = int(time.time())
    for table in ("traffic_requests", "device_signouts"):
        db.execute(
            f"DELETE FROM {table} WHERE created NOT BETWEEN ? AND ?", (now - PEER_SECONDS, now)
        )
    db.execute("""DELETE FROM traffic_links WHERE device IN
                  (SELECT id FROM devices WHERE revoked=1)""")
    rows = db.execute(
        """SELECT r.device,r.address,r.port,d.account,a.status,coalesce(s.seq,0) AS seq,
                  NULL AS released,r.pending
           FROM traffic_requests r JOIN devices d ON d.id=r.device JOIN accounts a ON a.id=d.account
           LEFT JOIN device_signins s ON s.device=r.device
           WHERE d.revoked=0 AND a.status IN ('pending','active')
           UNION ALL
           SELECT r.device,r.address,r.port,d.account,a.status,r.seq,r.released,0
           FROM device_signouts r JOIN devices d ON d.id=r.device JOIN accounts a ON a.id=d.account
           WHERE a.status='active'
           ORDER BY seq"""
    ).fetchall()
    # Two applicants may be approved between observer polls, before either
    # registration has a saved MAC. Check the whole batch before linking one.
    applicants = defaultdict(set)
    observed = []
    for row in rows:
        address = row["address"]
        peer = peers.get((address, row["port"]))
        if not peer or not client_address(address, networks):
            continue
        vlan, mac = peer
        mac = canonical_mac(mac).lower()
        if not 0 <= vlan <= 4094:
            continue
        observed.append((row, vlan, mac, address))
        if row["pending"]:
            applicants[mac].add(row["account"])

    pending = set()
    for row, vlan, mac, address in observed:
        if row["status"] == "pending":
            if device_ownership.pending(db, row, vlan, mac):
                pending.add((vlan, mac))
                approval_devices.remember(db, row, vlan, mac, bypass)
            continue
        table = "traffic_requests" if row["released"] is None else "device_signouts"
        # An earlier match in this transaction may have revoked this request.
        if not db.execute(f"DELETE FROM {table} WHERE device=?", (row["device"],)).rowcount:
            continue
        # Approval may have happened even before the first observer poll.
        if row["pending"] and (
            len(applicants[mac]) != 1
            or not approval_devices.fresh(db, row, vlan, mac, address, bypass)
        ):
            continue
        link_browser(db, row, vlan, mac, address, bypass)
    return pending


def link_browser(db, request, vlan, mac, address, bypass):
    """Use the same ownership, handoff and accounting rules for either match."""
    from . import unassigned

    device = device_ownership.match(db, request, vlan, mac, bypass)
    if device is not None:
        db.execute(
            "INSERT OR REPLACE INTO traffic_links VALUES(?,?,?,?)", (device, vlan, mac, address)
        )
        unassigned.linked(db, device, vlan, mac)


def bindings(db, cfg, networks, bypass, *, attachment=None):
    """Eligible linked users only. A grant is always scoped to VLAN, MAC and IP."""
    result = {}
    for record in grants.eligible_links(db, cfg, attachment):
        mac, address = record["mac"], record["address"]
        if mac in bypass or not client_address(address, networks):
            continue
        result[record["vlan"], mac, address] = record["device"], record
    return result


def stable_bindings(db, cfg, networks, bypass, previous):
    """Return eligible registrations with the same attachment and account at both polls."""
    if not previous:
        return {}
    return unchanged_bindings(previous, bindings(db, cfg, networks, bypass))


def unchanged_bindings(previous, current):
    """Keep registrations present under the same account at both observations."""
    return {
        key: link
        for key, link in current.items()
        if key in previous
        and (link[0], link[1]["account"]) == (previous[key][0], previous[key][1]["account"])
    }


def hardware_required(db):
    return bool(db.execute("SELECT hardware_only FROM traffic_settings WHERE id=1").fetchone()[0])


def local_address(mac):
    """IEEE U/L bit. It cannot prove the origin of a hardware-looking address."""
    return bool(int(canonical_mac(mac)[:2], 16) & 2)


def device_status(db, device, address):
    row = db.execute(
        "SELECT mac FROM traffic_links WHERE device=? AND address=?", (device, address)
    ).fetchone()
    if not row:
        return "waiting"
    return "private" if local_address(row["mac"]) else "linked"


def allowed(db, cfg, networks, bypass, *, attachment=None):
    require_hardware = hardware_required(db)
    balances = {}
    links = bindings(db, cfg, networks, bypass, attachment=attachment)
    schedules = None
    for link, (_, account) in links.items():
        if require_hardware and local_address(link[1]):
            continue
        person = account["person"]
        if account["quota_mode"] == "unlimited":
            yield link
            continue
        if person not in balances:
            if schedules is None:
                # A captive check resolves one verified link. Controller sweeps
                # share one schedule query across all limited accounts.
                selected = account["account"] if attachment is not None else None
                schedules = daily_budget.periods(db, cfg, account=selected)
            balances[person] = daily_budget.remaining(db, cfg, account, schedules)
        if balances[person] is not None and balances[person] > 0:
            yield link


def export(db, cfg):
    import csv
    import io

    report = io.StringIO()
    writer = csv.writer(report)
    writer.writerow(
        ("first_sample_utc", "category", "service_estimate", "upload_bytes", "download_bytes")
    )
    for row in db.execute(
        """SELECT stamp,category,service,uploaded,downloaded FROM traffic_hours
           WHERE stamp>=? AND stamp<? ORDER BY stamp,category,service""",
        (cfg["start"], cfg["end"]),
    ):
        writer.writerow(row)
    return report.getvalue()
