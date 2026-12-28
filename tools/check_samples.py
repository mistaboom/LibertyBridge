"""Replay delivered test traffic into disposable storage. Run as a regular user."""

import os
import secrets
import shutil
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from libertybridge import accounts, cli, meter, state


def check(up1, down1, up2, down2):
    if os.geteuid() == 0:
        raise SystemExit("Run the replay as an unprivileged user.")
    expected = up1 + down1 + up2 + down2
    if not (0 < expected < 9000 and min(up1, down1, up2, down2) > 0):
        raise ValueError("Invalid lab counters")
    with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, LIBERTYBRIDGE_DATA=work):
        state.init()
        password = secrets.token_urlsafe()
        with state.database(write=True) as db:
            cfg = state.config(db)
            account = accounts.register(
                db,
                cfg,
                dict(
                    first_name="Test",
                    last_name="Person",
                    username="fixture",
                    password=password,
                    confirm=password,
                    agree="yes",
                    version="1",
                    method="typed",
                    typed="Test Person",
                ),
            )
            uid = account["id"]
            accounts.review(db, cfg, "test", dict(id=uid, action="approve", verified="yes"))
            person = db.execute("SELECT person FROM accounts WHERE id=?", (uid,)).fetchone()[0]
            a = accounts.bind_browser(db, uid, "alice", "Phone")
            b = accounts.bind_browser(db, uid, "bob", "Laptop")
            stamp = datetime.now(UTC)
            samples = [
                meter.Sample(person, a, stamp, up1, down1),
                meter.Sample(person, b, stamp, up2, down2),
            ]
            if meter.import_usage(db, samples) != 2:
                raise ValueError("Incomplete sample import")
            db.execute("INSERT INTO password_setup VALUES(?, 'sample', 1)", (uid,))
        snapshot = cli.backup()
        restored = Path(work) / "restored"
        restored.mkdir()
        with patch.dict(os.environ, LIBERTYBRIDGE_DATA=str(restored)):
            shutil.copy(snapshot, state.location())
            state.init()
            with state.database(write=True) as db:
                if (
                    meter.import_usage(db, samples)
                    or db.execute("SELECT 1 FROM password_setup").fetchone()
                ):
                    raise ValueError("A duplicate sample or credential survived")
                cfg = state.config(db)
                member = accounts.authenticate(db, cfg, dict(username="fixture", password=password))
                balance = state.balance(db, cfg, member)
                if (balance["up"], balance["down"], balance["left"]) != (
                    up1 + up2,
                    down1 + down2,
                    cfg["plan"].allowance_bytes - expected,
                ):
                    raise ValueError("Balance mismatch")
                if not accounts.document(db, uid, 1).startswith(b"%PDF-"):
                    raise ValueError("Missing PDF")
                print(
                    f"PASS  Restored two devices, one agreement, and {expected} delivered bytes. Retry added zero."
                )


if __name__ == "__main__":
    events = sys.stdin.read().splitlines()
    samples = [s.split()[1:] for s in events if s.startswith("SAMPLES ")]
    if (
        not events
        or events[-1] != "PASS  Bridge smoke test complete"
        or len(samples) != 1
        or len(samples[0]) != 4
    ):
        raise SystemExit("Expected output of a successful isolated lab run.")
    check(*map(int, samples[0]))
