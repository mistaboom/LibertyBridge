"""Crew registrations for devices that cannot open the HTTPS portal."""

import secrets
from collections import Counter, defaultdict
from ipaddress import ip_address

from . import device_ownership, state, traffic, unassigned
from .identity import Problem, check, text
from .network import canonical_mac


def register(db, account, browser, address, form):
    """Reserve a MAC under the signed-in owner, without issuing a grant."""
    check(
        not account["is_sample"] and account["approved_at"] and account["person"],
        "An approved crew account is required.",
        403,
    )
    name = text(form.get("name"), "device name", 45)
    try:
        mac = canonical_mac(form.get("mac")).lower()
    except ValueError as exc:
        raise Problem("Enter a unicast MAC address such as 00:11:22:33:44:55.") from exc
    if traffic.hardware_required(db) and traffic.local_address(mac):
        raise Problem(
            "This looks like a private or locally assigned MAC. Set the device to use "
            "its built-in hardware MAC for this network, then enter that address. "
            "If it’s already set that way, ask an administrator."
        )

    # The submitting browser and the meter supply the network. Never let a
    # form choose the account, VLAN, client IP or forwarding permissions.
    peer = db.execute(
        """SELECT l.vlan FROM traffic_links l JOIN devices d ON d.id=l.device
           WHERE l.device=? AND l.address=? AND d.account=? AND d.revoked=0""",
        (browser, address, account["id"]),
    ).fetchone()
    networks, bypass = traffic.policy(db)
    check(
        peer and traffic.client_address(address, networks),
        "We couldn’t match this connection. Open My usage on the onboard network, "
        "wait a few seconds and try again.",
    )
    reserved = db.execute(
        """SELECT 1 FROM manual_devices WHERE mac=?
           UNION ALL SELECT 1 FROM traffic_links WHERE mac=?
           UNION ALL SELECT 1 FROM device_owners WHERE vlan=? AND mac=? AND released<seq""",
        (mac, mac, peer["vlan"], mac),
    ).fetchone()
    check(
        not reserved and mac not in bypass,
        "This address is already registered or reserved. Check the MAC or ask an administrator.",
    )
    # A manual registration can never be selected by a browser cookie digest.
    device = db.execute(
        "INSERT INTO devices(account,browser_key,name,last_login) VALUES(?,?,?,?)",
        (account["id"], "manual:" + secrets.token_hex(16), name, state.now()),
    ).lastrowid
    db.execute(
        "INSERT INTO manual_devices(device,vlan,mac) VALUES(?,?,?)", (device, peer["vlan"], mac)
    )
    state.audit(db, account["username"], f"Added device #{device} by MAC address")
    return device


def watch(db):
    """Watch only requested MACs. Snapshot the registration before each poll."""
    # A device ID can be reused after deletion. Account IDs never repeat.
    return {
        mac: (vlan, device, account)
        for mac, vlan, device, account in db.execute(
            "SELECT m.mac,m.vlan,m.device,d.account FROM manual_devices m JOIN devices d ON d.id=m.device"
        )
    }


def match(db, previous, attachments, networks, bypass, *, pending=()):
    """Resolve LAN ingress after accounting and direct browser matches.

    A new owner must wait for a new observation. One registration can follow
    DHCP changes within its VLAN, but cannot replace any other device's link.
    """
    current = watch(db)
    addresses = defaultdict(set)
    seen = Counter()
    for vlan, mac, address in attachments:
        if (
            mac not in current
            or current[mac] != previous.get(mac)
            or mac in bypass
            or (vlan, mac) in pending
        ):
            continue
        scope, device, _ = current[mac]
        ip = ip_address(address)
        if vlan != scope or ip.version != 4 or not traffic.client_address(address, networks):
            continue
        addresses[device].add((vlan, mac, address))
        seen[vlan, address] += 1

    for device, matches in addresses.items():
        vlan, mac, address = next(iter(matches))
        if len(matches) != 1 or seen[vlan, address] != 1:
            db.execute("DELETE FROM traffic_links WHERE device=?", (device,))
            continue
        db.execute("DELETE FROM traffic_links WHERE device=? AND address<>?", (device, address))
        inserted = db.execute(
            "INSERT OR IGNORE INTO traffic_links VALUES(?,?,?,?)", (device, vlan, mac, address)
        )
        if inserted.rowcount:
            device_ownership.manual_match(db, device, vlan, mac, bypass)
            unassigned.linked(db, device, vlan, mac)
    return current
