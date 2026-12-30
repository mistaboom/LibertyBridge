"""One portal registration per verified network attachment.

The portal records authentication order and can withdraw a device. Only the
observer supplies VLAN and MAC. All changes run in the caller's transaction.
"""


def signed_in(db, device):
    """A fresh login supersedes retries, including those queued in the same second."""
    return db.execute(
        "INSERT OR REPLACE INTO device_signins(device) VALUES(?)", (device,)
    ).lastrowid


def _revoke(db, device):
    # Do not reuse a former owner's ledger ID after a handoff. Even a transfer
    # away and back between two counter polls must break the billing interval.
    db.execute(
        """UPDATE devices SET revoked=1, browser_key='retired:'||id
                  WHERE id=? AND revoked=0""",
        (device,),
    )


def remove(db, device):
    """Revoke every session on this registration, including administrator sessions."""
    # The observer may not have matched a second browser yet. Keep the original
    # authenticated flow briefly for release only. Never identify it by IP alone.
    db.execute(
        """INSERT OR REPLACE INTO device_signouts
                  SELECT r.device,r.address,r.port,r.created,s.seq,(SELECT max(seq) FROM device_signins)
                  FROM traffic_requests r JOIN device_signins s USING(device)
                  JOIN devices d ON d.id=r.device JOIN accounts a ON a.id=d.account
                  WHERE r.device=? AND a.status='active' AND NOT EXISTS (
                      SELECT 1 FROM device_owners WHERE device=r.device AND released<seq)""",
        (device,),
    )
    _revoke(db, device)


def _owner(db, vlan, mac):
    return db.execute(
        """SELECT o.*,d.account FROM device_owners o JOIN devices d ON d.id=o.device
           WHERE o.vlan=? AND o.mac=?""",
        (vlan, mac),
    ).fetchone()


def pending(db, request, vlan, mac):
    """Withhold a shared device's grant without transferring its ownership."""
    owner = _owner(db, vlan, mac)
    if owner and request["seq"] <= owner["seq"]:
        return False
    # A pending application cannot consume the prior owner's allowance.
    # Keep their registration and sessions so they can rematch after denial.
    db.execute("DELETE FROM traffic_links WHERE vlan=? AND mac=?", (vlan, mac))
    return True


def _remember(db, device, vlan, mac, seq, released):
    # A later owner or release wins even if the account is subsequently erased.
    db.execute(
        "DELETE FROM approval_devices WHERE device=? OR (vlan=? AND mac=? AND seq<=?)",
        (device, vlan, mac, seq),
    )
    # A browser can move to another adapter. Address reuse by a different
    # MAC must never be sufficient to revoke that other device's sessions.
    db.execute(
        """UPDATE device_owners SET released=seq
                  WHERE device=? AND released<seq AND (vlan<>? OR mac<>?)""",
        (device, vlan, mac),
    )
    db.execute(
        "INSERT OR REPLACE INTO device_owners(vlan,mac,device,seq,released) VALUES(?,?,?,?,?)",
        (vlan, mac, device, seq, released),
    )


def manual_match(db, device, vlan, mac, bypass):
    """A manual entry has passed the separate observation and reservation checks."""
    from . import inbox

    owner = _owner(db, vlan, mac)
    if not owner or owner["device"] != device:
        inbox.check_owner(db, device, vlan, mac, bypass)
        _remember(db, device, vlan, mac, signed_in(db, device), -1)


def _merge(db, device, existing, newer):
    """Keep the visible name, pause state, usage and device ID on a second browser."""
    db.execute("UPDATE sessions SET device=? WHERE device=?", (existing, device))
    if newer:
        db.execute(
            """UPDATE devices SET last_login=(SELECT last_login FROM devices WHERE id=?)
                      WHERE id=?""",
            (device, existing),
        )
        db.execute(
            "UPDATE OR REPLACE device_signins SET device=? WHERE device=?", (existing, device)
        )
    # Keep this browser key available as a provisional row for a future login.
    db.execute("UPDATE devices SET revoked=1 WHERE id=?", (device,))


def match(db, request, vlan, mac, bypass):
    """Reconcile an observed HTTPS flow. Return the registration to link, if any."""
    from . import inbox

    device, seq, release = request["device"], request["seq"], request["released"]
    if mac in bypass:
        inbox.check_owner(db, device, vlan, mac, bypass)
        return None
    owner = _owner(db, vlan, mac)
    same = owner and owner["account"] == request["account"]
    active = owner and owner["released"] < owner["seq"]
    cutoff = -1
    if owner:
        # A delayed dashboard refresh cannot reclaim a transferred or removed
        # attachment. An older browser of the current user may still join it.
        cutoff = owner["released"] if same else owner["seq"]
        if same and owner["device"] == device and not active:
            # An unchanged, live registration can return to its earlier adapter.
            # Explicit revocation invalidates that registration and its sessions.
            cutoff = -1
        if release is not None and owner["seq"] > (release if same else seq):
            return None
        if seq <= cutoff:
            if release is None and owner["device"] != device:
                if not same:
                    inbox.owner_change(
                        db, vlan, mac, request["account"], owner["account"], late=True
                    )
                _revoke(db, device)
            return None

    inbox.check_owner(db, device, vlan, mac, bypass)
    # Direct portal authentication takes precedence over a manual reservation.
    db.execute(
        """UPDATE devices SET revoked=1 WHERE id IN
                  (SELECT device FROM manual_devices WHERE mac=?)""",
        (mac,),
    )
    if active and owner["device"] != device:
        previous = owner["device"]
        if (
            same
            and release is None
            and db.execute("SELECT 1 FROM devices WHERE id=? AND revoked=0", (previous,)).fetchone()
        ):
            _merge(db, device, previous, seq > owner["seq"])
            if seq < owner["seq"]:
                return None  # Keep the newer observed address.
            device = previous
        else:
            _revoke(db, previous)

    if release is not None:
        _remember(db, device, vlan, mac, seq, release)
        return None

    _remember(db, device, vlan, mac, seq, cutoff)
    return device
