"""Short-lived HTTPS attachment hints shared by the meter and CAPPORT."""

import time
from itertools import islice

from . import portal_settings, traffic
from .portal import is_lan

MAX_PEERS = 512
MAX_AGE = 4


def record(db, peers):
    """Replace the entire snapshot so an ambiguous or expired flow disappears."""
    if db.execute("SELECT 1 FROM portal_peers LIMIT 1").fetchone():
        db.execute("DELETE FROM portal_peers")
    settings = portal_settings.read(db)
    if not peers or settings.mode == "off" or not settings.active(traffic.status(db, None)):
        return
    # Observer.peers is ordered oldest first. Retain only recent, in-scope
    # HTTPS endpoints and never retain other clients during a single-MAC test.
    now = int(time.time())
    entries = (
        (address, port, vlan, mac.lower(), now)
        for (address, port), (vlan, mac) in reversed(peers.items())
        if settings.includes(mac) and is_lan(address)
    )
    db.executemany("INSERT INTO portal_peers VALUES(?,?,?,?,?)", islice(entries, MAX_PEERS))


def lookup(db, client):
    """Never substitute an IP-only observation for the server's socket peer."""
    now = int(time.time())
    row = db.execute(
        """SELECT vlan,mac,address FROM portal_peers
           WHERE address=? AND port=? AND seen BETWEEN ? AND ?""",
        (*client, now - MAX_AGE, now),
    ).fetchone()
    return tuple(row) if row else None
