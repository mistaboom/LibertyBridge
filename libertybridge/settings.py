"""Operator-only changes to the preview. No host networking operations."""

import json
from dataclasses import asdict

from .accounts import Problem, capacity, check, text
from .billing import Plan
from .ipconfig import IPConfig
from .network import canonical_mac, canonical_network
from .site import edit_services
from .state import audit, now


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


def save(db, cfg, operator, f):
    action = f.get("action")
    if action in ("service", "ipconfig"):
        try:
            if action == "service":
                updated = edit_services(cfg["services"], f)
                db.execute("UPDATE settings SET services=?", (updated,))
                audit(db, operator, "Updated onboard service links")
                return "site"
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
        rename = f.get("origin") == "site"
        body = cfg["terms"]["body"] if rename else f.get("body", "").replace("\r\n", "\n").strip()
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
        return "site" if rename else "agreement"
    if action == "retire":
        from . import patrols

        patrols.close(db, cfg, operator, f)
        return "patrol"
    raise Problem("Unknown setting.")
