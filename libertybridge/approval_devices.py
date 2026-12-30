"""Remember verified hardware addresses until approval and fresh LAN activity."""

from . import grants, state, traffic


def _hardware(request, mac, bypass):
    return request["seq"] > 0 and mac not in bypass and not traffic.local_address(mac)


def remember(db, request, vlan, mac, bypass):
    """Only the LAN observer can supply the pending browser's verified address."""
    if not _hardware(request, mac, bypass):
        return
    db.execute(
        """INSERT INTO approval_devices(device,seq,vlan,mac) VALUES(?,?,?,?)
           ON CONFLICT(device) DO UPDATE SET seq=excluded.seq,vlan=excluded.vlan,mac=excluded.mac
           WHERE (seq,vlan,mac)<>(excluded.seq,excluded.vlan,excluded.mac)""",
        (request["device"], request["seq"], vlan, mac),
    )


def fresh(db, request, vlan, mac, address, bypass):
    """Keep the short HTTPS handoff path without displacing an unrelated IP."""
    if not _hardware(request, mac, bypass):
        return False
    conflict = db.execute(
        """SELECT 1 FROM traffic_links WHERE vlan=?1 AND address=?2 AND mac<>?3
           UNION ALL SELECT 1 FROM approval_devices WHERE mac=?3 AND device<>?4
           UNION ALL SELECT 1 FROM manual_devices WHERE mac=?3""",
        (vlan, address, mac, request["device"]),
    ).fetchone()
    return conflict is None


def watch(db):
    """Only approved, unambiguous registrations may start an observation."""
    return {
        mac: (vlan, device, account, seq)
        for mac, vlan, device, account, seq in db.execute(
            """SELECT p.mac,p.vlan,p.device,d.account,p.seq
               FROM approval_devices p JOIN device_signins s USING(device,seq)
               JOIN devices d ON d.id=p.device JOIN accounts a ON a.id=d.account
               WHERE a.patrol=(SELECT patrol FROM settings) AND d.revoked=0 AND a.is_sample=0
               GROUP BY p.mac HAVING count(*)=1 AND a.status='active' AND d.paused=0"""
        )
    }


def match(db, previous, attachments, networks, bypass, *, pending=(), cfg=None):
    """A delayed approval must not displace another device or reuse a stale IP."""
    current = watch(db)
    if not previous or not current:
        return current
    for mac, address in traffic.observed_devices(
        previous, current, attachments, networks, bypass, pending
    ):
        if address is None or traffic.local_address(mac):
            continue
        vlan, device, account, seq = current[mac]
        if db.execute(
            """SELECT 1 FROM traffic_links WHERE device=?1 OR mac=?2 OR (vlan=?3 AND address=?4)
               UNION ALL SELECT 1 FROM manual_devices WHERE mac=?2
               UNION ALL SELECT 1 FROM device_owners WHERE vlan=?3 AND mac=?2
                   AND (released<seq OR seq>=?5)""",
            (device, mac, vlan, address, seq),
        ).fetchone():
            continue
        if cfg is None:
            cfg = state.config(db)
        if (
            grants.eligible_device(db, device, cfg["patrol"], cfg["terms"]["version"], cfg["as_of"])
            is None
        ):
            continue
        request = dict(device=device, account=account, seq=seq, released=None)
        db.execute("DELETE FROM traffic_requests WHERE device=?", (device,))
        traffic.link_browser(db, request, vlan, mac, address, bypass)
        del current[mac]
    return current
