"""Administrator-selected prompt scope. This setting never changes internet access."""

from dataclasses import dataclass

from .network import canonical_mac

MODES = {"off": "Off", "test": "Test one device", "on": "On for all devices"}


@dataclass(frozen=True, slots=True)
class Settings:
    mode: str = "off"
    mac: str = ""

    def active(self, status):
        return (
            self.mode in ("test", "on")
            and status.get("ready") is True
            and status.get("mode") == status.get("requested") == "quota"
        )

    def includes(self, mac):
        if self.mode != "test":
            return self.mode == "on"
        try:
            return canonical_mac(mac).lower() == self.mac
        except ValueError:
            return False


def read(db):
    return Settings(*db.execute("SELECT mode,mac FROM portal_settings WHERE id=1").fetchone())


def save(db, operator, form):
    from . import state, traffic
    from .identity import Problem, check

    current = read(db)
    check(
        (form.get("previous"), form.get("previous_mac", "")) == (current.mode, current.mac),
        "Captive portal settings changed. Reload and review the saved settings first.",
        409,
    )
    mode = form.get("mode")
    check(mode in MODES, "Choose who should receive captive portal prompts.")
    mac = ""
    if mode == "test":
        try:
            mac = canonical_mac(form.get("mac")).lower()
        except ValueError as exc:
            raise Problem("Enter the test device’s hardware MAC address.") from exc
        check(
            not traffic.local_address(mac),
            "Use the device’s hardware MAC. Turn off private addressing on this network.",
        )
        _, bypass = traffic.policy(db)
        check(mac not in bypass, "Choose a device outside the infrastructure bypass list.")
    if Settings(mode, mac) != current:
        db.execute("UPDATE portal_settings SET mode=?,mac=? WHERE id=1", (mode, mac))
        db.execute("DELETE FROM portal_peers")
        state.audit(db, operator, f"Captive portal prompts · {MODES[mode]}")
