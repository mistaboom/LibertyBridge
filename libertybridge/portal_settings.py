"""Network-wide sign-in prompts. This setting never changes internet access."""

from dataclasses import dataclass

MODES = {"off": "Off", "on": "On for all devices"}


@dataclass(frozen=True, slots=True)
class Settings:
    mode: str = "off"

    def active(self, status):
        return (
            self.mode == "on"
            and status.get("ready") is True
            and status.get("mode") == status.get("requested") == "quota"
        )


def migrate(db):
    """Retire the single-device option without expanding it to the whole network."""
    if any(row[1] == "mac" for row in db.execute("PRAGMA table_info(portal_settings)")):
        enabled = db.execute("SELECT 1 FROM portal_settings WHERE id=1 AND mode='on'").fetchone()
        db.execute("DROP TABLE portal_settings")
        db.execute("""CREATE TABLE portal_settings (
            id INTEGER PRIMARY KEY CHECK(id=1),
            mode TEXT NOT NULL DEFAULT 'off' CHECK(mode IN ('off','on'))
        )""")
        db.execute("INSERT INTO portal_settings VALUES(1,?)", ("on" if enabled else "off",))
        db.execute("DELETE FROM portal_peers")


def read(db):
    mode = db.execute("SELECT mode FROM portal_settings WHERE id=1").fetchone()[0]
    return Settings(mode) if mode in MODES else Settings()


def save(db, operator, form):
    from . import state
    from .identity import check

    current = read(db)
    check(
        form.get("previous") == current.mode,
        "Captive portal settings changed. Reload and review the saved settings first.",
        409,
    )
    mode = form.get("mode")
    check(mode in MODES, "Choose Off or On for all devices.")
    if mode != current.mode:
        db.execute("UPDATE portal_settings SET mode=? WHERE id=1", (mode,))
        db.execute("DELETE FROM portal_peers")
        state.audit(db, operator, f"Captive portal prompts · {MODES[mode]}")
