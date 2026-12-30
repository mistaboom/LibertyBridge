"""Operator-only changes to the preview. No host networking operations."""

import json
import os
from dataclasses import asdict
from ipaddress import ip_address, ip_network

from . import appliance, portal
from .billing import Plan
from .data_amounts import capacity
from .identity import Problem, check, text
from .ipconfig import IPConfig
from .network import canonical_mac, canonical_network
from .site import edit_services
from .state import audit, now


def _management(db):
    """The loopback listener has no LAN environment. Keep the workers' last known IP."""
    row = db.execute("SELECT * FROM traffic_state WHERE id=1").fetchone()
    commissioned = bool(
        row["capture"]
        or row["controller"]
        or row["management_address"]
        or row["requested"] != "monitor"
        or row["mode"] != "monitor"
    )
    addresses = {row["management_address"], os.environ.get("LB_CREW_HOST")}
    return commissioned, {ip_address(value) for value in addresses if portal.is_lan(value)}


def _prefixes(db, *, excluding=None):
    return [
        ip_network(address)
        for key, address in db.execute("SELECT id,address FROM policy WHERE category='network'")
        if key != excluding
    ]


def pending_network(cfg, previous, *, allow_new=False):
    """Editing, applying and discarding all require the same reviewed settings."""
    pending = cfg["ipconfig"]
    check(
        pending.to_json() == previous if pending else allow_new and not previous,
        "The pending IP and DNS settings changed. Review the latest settings first.",
        409,
    )
    return pending


def check_management_target(db, draft):
    """Check a reviewed static IP at apply time. A draft is not an installed address."""
    if draft.mode != "static":
        return
    commissioned, addresses = _management(db)
    if commissioned or addresses:
        check(portal.is_lan(draft.address), "The LAN portal requires a private IPv4 address.", 409)
    if commissioned:
        check(
            any(ip_address(draft.address) in net for net in _prefixes(db)),
            "Add the new management network to Unmetered networks before applying this address.",
            409,
        )


def _protect_management(db, row, replacement=None):
    """Check the proposed policy before any write. Adding a recovery prefix is always possible."""
    if row["category"] != "network":
        return
    old = ip_network(row["address"])
    if old.version != 4:
        return
    remaining = _prefixes(db, excluding=row["id"])
    if replacement:
        remaining.append(ip_network(replacement))
    if any(net.version == 4 and old.subnet_of(net) for net in remaining):
        return
    commissioned, addresses = _management(db)
    check(
        not commissioned or addresses,
        "Cannot verify the bridge address. Check the traffic workers before narrowing a network.",
        409,
    )
    if commissioned and os.environ.get("LB_ENABLE_NETWORK") == "1":
        # The next boot can already be configured for a different static address.
        try:
            installed = appliance.inspect_host().config
        except ValueError:
            pass  # Custom layouts still have the worker and portal addresses above.
        else:
            if installed.mode == "static":
                addresses.add(ip_address(installed.address))
    for address in addresses:
        if address in old:
            check(
                any(address in net for net in remaining),
                f"Keep {address} in Unmetered networks. Add a replacement management network first.",
                409,
            )


def _save_rule(db, operator, f):
    """Edit the same policy rows used by the simulator and the isolated bridge."""
    action = f["action"]
    row = None
    if action in ("edit", "remove"):
        row = db.execute("SELECT * FROM policy WHERE id=?", (f.get("id"),)).fetchone()
        # Older removal forms identified a row by its category and address alone.
        previous = f.get("address") if action == "remove" else f.get("previous_address")
        check(
            row
            and row["category"] == f.get("category")
            and row["address"] == previous
            and (
                row["label"] == f.get("previous_label")
                or (action == "remove" and "previous_label" not in f)
            ),
            "Rule changed. Refresh this page.",
            409,
        )
        if action == "remove":
            _protect_management(db, row)
            db.execute("DELETE FROM policy WHERE id=?", (row["id"],))
            audit(db, operator, f"Removed {row['category']} entry {row['address']}.")
            return

    category = row["category"] if row else action
    label = text(f.get("label", ""), "label", 60)
    normalize = canonical_network if category == "network" else canonical_mac
    try:
        address = normalize(f.get("address", "").strip())
    except ValueError as exc:
        message = (
            "Enter a LAN network in CIDR notation, such as 192.168.10.0/24."
            if category == "network"
            else "Enter a nonzero unicast MAC address, such as 02:00:00:00:00:01."
        )
        raise Problem(message) from exc
    duplicate = db.execute(
        "SELECT id,label FROM policy WHERE category=? AND address=?", (category, address)
    ).fetchone()
    if duplicate and (not row or duplicate["id"] != row["id"]):
        raise Problem(f"{address} is already listed under {duplicate['label']}.")
    if row:
        check((address, label) != (row["address"], row["label"]), "There are no changes to save.")
        if address != row["address"]:
            _protect_management(db, row, address)
        db.execute("UPDATE policy SET address=?,label=? WHERE id=?", (address, label, row["id"]))
        audit(
            db,
            operator,
            f"Updated {category} entry {row['label']} ({row['address']}) to {label} ({address}).",
        )
    else:
        db.execute(
            "INSERT INTO policy(category,address,label) VALUES(?,?,?)", (category, address, label)
        )
        audit(db, operator, f"Added {category} entry {address}.")


def agreement_body(cfg, form):
    # A rename form opened before the upgrade only confirmed the vessel name.
    if form.get("origin") == "site":
        return cfg["terms"]["body"]
    return form.get("body", "").replace("\r\n", "\n")


def save(db, cfg, operator, f):
    action = f.get("action")
    if action in ("service", "ipconfig"):
        try:
            if action == "service":
                updated = edit_services(cfg["services"], f)
                db.execute("UPDATE settings SET services=?", (updated,))
                audit(db, operator, "Updated onboard service links")
                return "site"
            pending_network(cfg, f.get("previous"), allow_new=True)
            ip = IPConfig.from_form(f)
            db.execute("UPDATE settings SET ipconfig=?", (ip.to_json(),))
            audit(db, operator, "Saved appliance IP and DNS settings for review")
            return "network"
        except ValueError as exc:
            raise Problem(str(exc)) from exc
    if action == "plan":
        total = capacity(f.get("total", ""), f.get("unit"))
        reserve = f.get("reserve", "")
        check(len(reserve) <= 14, "Reserve is too long.")
        try:
            h, m = map(int, f["clock"].split(":"))
            plan = Plan(
                total, int(f["users"]), f["reserve_unit"], reserve, f["zone"], int(f["day"]), h, m
            )
        except (KeyError, ValueError, OverflowError) as exc:
            raise Problem("Check the reserve, user count, time zone and reset schedule.") from exc
        check(plan.allowance_bytes > 0, "Leave at least 0.01 GB per person.")
        db.execute("UPDATE settings SET plan=?", (json.dumps(asdict(plan)),))
        audit(
            db,
            operator,
            f"Saved plan for {plan.users} people with {plan.allowance_bytes} bytes each.",
        )
        return "plan"
    if action in ("network", "infrastructure", "edit", "remove"):
        _save_rule(db, operator, f)
        return "network"
    if action == "publish":
        check(
            f.get("version") == str(cfg["terms"]["version"]),
            "This draft is based on an older version.",
            409,
        )
        vessel = text(f.get("vessel", ""), "vessel name", 50)
        body = agreement_body(cfg, f)
        if body != cfg["terms"]["body"]:
            body = body.strip()
        check(
            10 <= len(body) <= 12000 and all(c.isprintable() or c == "\n" for c in body),
            "Enter 10–12,000 characters of plain text.",
        )
        check(
            body != cfg["terms"]["body"] or vessel != cfg["vessel"],
            "There are no changes to publish.",
        )
        check(f.get("publish") == "yes", "Confirm you want to publish and require acceptance.")
        db.execute("UPDATE settings SET vessel=?", (vessel,))
        v = db.execute(
            "INSERT INTO terms(vessel,body,published) VALUES(?,?,?)", (vessel, body, now())
        ).lastrowid
        audit(db, operator, f"Published agreement v{v}.")
        return "agreement"
    if action == "retire":
        from . import patrols

        patrols.close(db, cfg, operator, f)
        return "patrol"
    raise Problem("Unknown setting.")
