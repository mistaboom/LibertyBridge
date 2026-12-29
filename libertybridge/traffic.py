"""Shared policy snapshots, live progress and authenticated mode requests.

The portal cannot open packet sockets or install forwarding rules. A session
identifies a registration. An observation on the LAN supplies its attachment.
"""

import time
from ipaddress import ip_address, ip_network

from . import attribution, grants, state
from .classify import LABELS
from .network import canonical_mac
from .portal import is_lan

MODES = {"monitor": "Monitor only", "quota": "Enforce quotas", "block": "Block all internet"}
STALE = 8
PEER_SECONDS = 30


def status(db, cfg, *, totals=False):
    row = db.execute("SELECT * FROM traffic_state WHERE id=1").fetchone()
    now = int(time.time())
    age = now - row["capture"]
    available = 0 <= age < STALE
    controlled = 0 <= now - row["controller"] < STALE
    message = ""
    if row["fault"] or row["mode"] == "unknown":
        message = "Unable to verify the internet controls. Check the controller service."
    elif row["controller"] and not controlled:
        message = "Controller offline. The last confirmed setting may still apply."
    elif row["unsupported"]:
        message = "Some network frames were unsupported. Usage may be incomplete."
    info = dict(
        enabled=bool(row["capture"] or row["controller"]), available=available,
        mode=row["mode"], requested=row["requested"],
        ready=available and controlled and row["mode"] != "unknown" and not row["fault"],
        updated=f"{age}s ago" if row["capture"] and age >= 0 else "Waiting",
        drops=row["drops"], error=message,
        observed=0, unassigned=0, assigned=0, infrastructure=0, classified=0, network=0, protocol=0, unidentified=0,
        hardware_only=hardware_required(db),
    )
    if totals:
        info.update(capture=row["capture"], unsupported=row["unsupported"])
        services = {}
        for group, service, up, down in db.execute(
            """SELECT category,service,sum(uploaded),sum(downloaded) FROM traffic_hours
               WHERE stamp>=? AND stamp<? GROUP BY category,service""", (cfg["start"], cfg["end"])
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
        info["detection"] = dict(db.execute(
            """SELECT coalesce(sum(queries),0) queries,coalesce(sum(replies),0) replies,
                     coalesce(sum(matches),0) matches,coalesce(sum(dns_bytes),0) dns_bytes,
                     coalesce(sum(missed_events),0) missed_events FROM detection_hours
               WHERE stamp>=? AND stamp<?""", (cfg["start"], cfg["end"])).fetchone())
    return info


def capture_snapshot():
    """Read the aggregate ledger and its capture watermark in one transaction."""
    with state.database() as db:
        cfg = state.config(db)
        info = status(db, cfg, totals=True)
    if not info["available"]:
        raise ValueError("No recent capture. Check the traffic meter and retry.")
    info["period"] = cfg["patrol"], cfg["start"], cfg["end"]
    return info


def capture_delta(before, after):
    """Compare services across all categories so a reassignment adds no bytes."""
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
    return dict(seconds=seconds, drops=drops, unsupported=unsupported, services=rows,
                observed=sum(groups.values()), coverage=groups)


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
    check(not worker_update_active(), "A traffic worker update is in progress. Try again after it finishes.", 409)
    check(previous == current["requested"], "Another operator changed the mode. Refresh first.", 409)
    if mode != "monitor":
        check(current["ready"], "The bridge is not ready for internet controls.", 409)
        check(db.execute("SELECT 1 FROM policy WHERE category='network'").fetchone(),
              "Configure onboard networks before enabling restrictions.", 409)
    if mode != previous:
        db.execute("UPDATE traffic_state SET requested=? WHERE id=1", (mode,))
        state.audit(db, actor, f"Requested internet mode · {MODES[mode]}")


def policy(db):
    networks, infrastructure = grants.exceptions(db)
    return tuple(ip_network(net) for net in networks), frozenset(m.lower() for m in infrastructure)


def client_address(address, networks):
    """Accept private clients on new VLANs without exempting new destinations."""
    return is_lan(address) or any(ip_address(address) in net for net in networks)


def queue_peer(db, device, client):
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
    db.execute(
        """INSERT OR REPLACE INTO traffic_requests(device,address,port,created)
           SELECT d.id,?,?,? FROM devices d JOIN accounts a ON a.id=d.account
           WHERE d.id=? AND d.revoked=0 AND a.is_sample=0 AND a.status IN ('active','pending')""",
        (str(ip), port, int(time.time()), device),
    )


def match_peers(db, peers, networks, bypass):
    """A direct HTTPS flow must have been seen on the client-facing interface."""
    now = int(time.time())
    db.execute("DELETE FROM traffic_requests WHERE created NOT BETWEEN ? AND ?", (now-PEER_SECONDS, now))
    db.execute("""DELETE FROM traffic_links WHERE device IN
                  (SELECT id FROM devices WHERE revoked=1)""")
    rows = db.execute("""SELECT r.* FROM traffic_requests r JOIN devices d ON r.device=d.id
                         WHERE d.revoked=0 ORDER BY created,device""").fetchall()
    for device, address, port, _ in rows:
        peer = peers.get((address, port))
        if not peer or not client_address(address, networks):
            continue
        vlan, mac = peer
        mac = canonical_mac(mac).lower()
        if not 0 <= vlan <= 4094 or mac in bypass:
            continue
        # Only the latest authenticated owner of a physical attachment can
        # receive future usage. Never transfer the previous owner's history.
        db.execute("UPDATE devices SET revoked=1 WHERE id IN "
                   "(SELECT device FROM manual_devices WHERE mac=?)", (mac,))
        db.execute("INSERT OR REPLACE INTO traffic_links VALUES(?,?,?,?)",
                   (device, vlan, mac, address))
        from . import unassigned

        unassigned.linked(db, device, vlan, mac)
        db.execute("DELETE FROM traffic_requests WHERE device=?", (device,))


def bindings(db, cfg, networks, bypass, *, attachment=None):
    """Eligible linked users only. A grant is always scoped to VLAN, MAC and IP."""
    result = {}
    query = "SELECT * FROM traffic_links"
    if attachment is not None:
        query += " WHERE vlan=? AND mac=? AND address=?"
    for device, vlan, mac, address in db.execute(query, attachment or ()):
        if mac in bypass or not client_address(address, networks):
            continue
        record = grants.eligible_device(db, device, cfg["patrol"], cfg["terms"]["version"], cfg["as_of"])
        if record is not None and not record["is_sample"]:
            result[vlan, mac, address] = device, record
    return result


def hardware_required(db):
    return bool(db.execute("SELECT hardware_only FROM traffic_settings WHERE id=1").fetchone()[0])


def local_address(mac):
    """IEEE U/L bit. It cannot prove the origin of a hardware-looking address."""
    return bool(int(canonical_mac(mac)[:2], 16) & 2)


def device_status(db, device, address):
    row = db.execute("SELECT mac FROM traffic_links WHERE device=? AND address=?",
                     (device, address)).fetchone()
    if not row:
        return "waiting"
    return "private" if local_address(row["mac"]) else "linked"


def allowed(db, cfg, networks, bypass, *, attachment=None):
    require_hardware = hardware_required(db)
    balances = {}
    links = bindings(db, cfg, networks, bypass, attachment=attachment)
    for link, (_, account) in links.items():
        if require_hardware and local_address(link[1]):
            continue
        person = account["person"]
        if person not in balances:
            balances[person] = state.balance(db, cfg, account)["left"]
        if balances[person] is None or balances[person] > 0:
            yield link


def export(db, cfg):
    import csv
    import io

    report = io.StringIO()
    writer = csv.writer(report)
    writer.writerow(("first_sample_utc", "category", "service_estimate", "upload_bytes", "download_bytes"))
    for row in db.execute(
        """SELECT stamp,category,service,uploaded,downloaded FROM traffic_hours
           WHERE stamp>=? AND stamp<? ORDER BY stamp,category,service""",
        (cfg["start"], cfg["end"]),
    ):
        writer.writerow(row)
    return report.getvalue()
