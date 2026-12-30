"""Capability-free controller. IPC via inherited pipes, no server or host data."""

import json
import os
import shutil
import sys
import tempfile
import time
from contextlib import ExitStack
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from libertybridge import attribution, cli, collector, meter, state
from libertybridge import engine as coordinator
from libertybridge.engine import Engine, Reading
from tools.lab_portal import Portal, check_capport
from tools.lab_traffic import PEERS

LOCAL, OUTSIDE = PEERS


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def passed(message):
    print("PASS ", message, file=sys.stderr, flush=True)


def call(operation, *args):
    print(json.dumps([operation, *args]), flush=True)
    return json.loads(sys.stdin.readline())


class Bridge:
    def install(self, generation, policy):
        check(call("install", generation, asdict(policy)), "Rules not installed")

    def hold(self):
        check(call("hold"), "Cannot hold forwarding")

    def renew(self, generation):
        call("renew", generation)

    def read(self):
        record, self.diagnostics = call("read")
        counters = {int(k): tuple(v) for k, v in record["devices"].items()}
        return Reading(record["generation"], counters, tuple(record["infrastructure"]))

    def allow(self, name, peer=OUTSIDE):
        check(call("ping", name, peer), f"{name} cannot reach {peer}")

    def deny(self, name, reason="blocked", peer=OUTSIDE):
        before = self.read()
        old = self.diagnostics[reason]
        check(not call("ping", name, peer), f"Unexpected access by {name} to {peer}")
        after = self.read()
        check(
            after == before and self.diagnostics[reason] > old,
            f"Expected unbilled {reason} for {name}",
        )

    def transfer(self, name, up, down, peer=OUTSIDE, *, profile="ordinary"):
        result = call("tcp", name, peer, up, down, profile)
        check(result, f"Failed TCP transfer for {name}")
        if peer == LOCAL or name == "server":
            check(result is True, "Local or infrastructure transfer returned a crew estimate")
            return
        key, sent, received = result
        check((sent, received) == (up, down), "Transferred payload size mismatch")
        return {key: (sent, received)}


class Clock(datetime):
    """Shift only application billing time, never the kernel or session clock."""

    offset = timedelta()

    @classmethod
    def now(cls, tz=None):
        return super().now(tz) + cls.offset


def balance(uid):
    with state.database() as db:
        account = db.execute("SELECT * FROM accounts WHERE id=?", (uid,)).fetchone()
        return state.balance(db, state.config(db), account)


def verify_estimates(generation, member, transfers, up, down):
    """Match only completed lab transfers to this generation's just-committed delta."""
    with state.database() as db:
        person = db.execute("SELECT person FROM accounts WHERE id=?", (member,)).fetchone()[0]
        stamp = datetime.fromisoformat(
            db.execute(
                "SELECT stamp FROM collector_head WHERE generation=?", (generation,)
            ).fetchone()[0]
        )
    for first in (True, False):
        with state.database(write=True) as db:
            for device, amounts in transfers.items():
                added = attribution.attach(db, person, device, stamp, amounts=amounts)
                check(added is first, "Service estimate retry mismatch")
    with state.database() as db:
        services = attribution.breakdown(db, state.config(db), person)[None]
    by_service = {item.key: (item.up, item.down) for item in services}
    check(
        by_service
        == {"instagram": (1_000_000, 2_000_000), "unknown": (up - 1_000_000, down - 2_000_000)}
        and up > 1_750_000
        and down > 2_250_000,
        "Unidentified transfers or network overhead incorrectly attributed",
    )
    return services


def verify_checkpoint(engine, bridge, portal, member, phone, laptop, free, transfers):
    # Stop new admissions before comparing a dashboard with exact kernel totals.
    bridge.hold()
    data = bridge.read()
    one, two = data.devices[phone], data.devices[laptop]
    up, down = one[0] + two[0], one[1] + two[1]
    check(up >= 1_750_000 and down >= 2_250_000, "Bulk data missing from counters")
    expected = up + down + sum(data.devices[free]) + sum(data.infrastructure)
    check(engine.checkpoint() == expected, "Unexpected charged amount")
    services = verify_estimates(data.generation, member, transfers, up, down)
    check(Engine(bridge).checkpoint() == 0, "Collector restart counted traffic twice")
    account = balance(member)
    check((account["up"], account["down"]) == (up, down), "Combined accounting mismatch")
    page = portal.dashboard(phone)
    limit = account["limit"]
    check(limit is not None, "Expected a capped allowance")
    check(
        f"{state.volume(up + down)} of {state.volume(limit)} used" in page
        and f'<strong class="number">{state.volume(max(0, limit - up - down))}</strong>' in page,
        "Dashboard allowance mismatch",
    )
    for label, amount in (("Uploads", up), ("Downloads", down)):
        check(f"{label} <b>{state.volume(amount)}</b>" in page, "Dashboard mismatch")
    for amount in (sum(one), sum(two)):
        check(f"{state.volume(amount)} this cycle" in page, "Missing device balance")
    for item in services:
        check(item.label in page and state.volume(item.total) in page, "Missing service breakdown")
    check(
        "Instagram" not in portal.dashboard(free), "Another member saw a private service estimate"
    )
    passed("Synthetic Instagram payload and unclassified bytes reconciled privately after retry")
    with state.database() as db:
        totals = collector.infrastructure_totals(db, state.config(db))
        check(
            tuple(totals.values()) == data.infrastructure and min(data.infrastructure) > 0,
            "Infrastructure mismatch",
        )
    passed(
        f"Dashboard reconciled {up:,} up + {down:,} down on two devices. Infrastructure {sum(data.infrastructure):,} bytes separate."
    )
    # Reopen an actual cold backup while counters remain in the lab kernel.
    snapshot = cli.backup()
    with (
        tempfile.TemporaryDirectory() as restored,
        patch.dict(os.environ, LIBERTYBRIDGE_DATA=restored),
    ):
        shutil.copy(snapshot, state.location())
        state.init()
        check(
            Engine(bridge).stop() == 0 and balance(member) == account, "Backup replay changed usage"
        )
    check(engine.stop() == 0, "Final drain duplicated a checkpoint")
    passed(
        "Reopened database and restored backup reconciled with the running bridge without duplicate charges"
    )


def exhaust(engine, bridge, member):
    # Fill the pool with real data. Leave a small tail for exact packet sizing.
    left = balance(member)["left"]
    check(2_000_000 < left < 7_000_000, "Unexpected balance before bulk delivery")
    bridge.transfer("laptop", 0, left - 750_000)
    engine.checkpoint()
    left = balance(member)["left"]
    check(3000 < left < 1_000_000, f"Unexpected TCP overhead, remaining {left}")
    burst = left // 2056 - 1
    check(call("ping", "laptop", OUTSIDE, burst, 1000), "Lost a metered ping")
    engine.checkpoint()
    left = balance(member)["left"]
    check(2056 <= left < 4112, "ICMP measurement changed")
    # Leave at most one packet. ICMPv4 headers add 28 bytes per direction.
    final = 1200 + left % 2
    check(call("ping", "laptop", OUTSIDE, 1, (left - final) // 2 - 28), "Could not fill allowance")
    engine.checkpoint()
    check(balance(member)["left"] == final, "Wrong residual quota")
    # This last upload fits. Its response must be denied.
    check(not call("ping", "laptop", OUTSIDE, 1, final - 28), "Reply crossed quota")
    charged = engine.checkpoint()
    check(charged == final, f"Expected {final} final admitted bytes, received {charged}")
    check(balance(member)["left"] == 0, "Expected empty balance")
    bridge.deny("laptop", "quota_drop")
    bridge.deny("phone", "quota_drop")
    bridge.allow("other")
    bridge.allow("server")
    bridge.transfer("phone", 0, 1_000_000, LOCAL)
    engine.stop()
    check(balance(member)["used"] == 10_000_000, "Blocked or local bytes were billed")
    passed(
        "10,000,000 admitted bytes across both devices. Internet cut off for both. LAN, unlimited and infrastructure still work."
    )


def exercise(portal, bridge):
    engine = Engine(bridge)
    phone = call("mac", "phone")
    laptop = call("mac", "laptop")
    other = call("mac", "other")
    guest = call("mac", "guest")
    server = call("mac", "server")
    portal.network("192.0.2.0/24")
    portal.network("2001:db8:1::/64")
    portal.infrastructure(server)
    member = portal.signup("crew-one")
    mobile = portal.signup_device(member)
    bindings = {phone: mobile}
    policy = engine.start(bindings)
    check_capport(policy, guest, blocked=True)
    check_capport(policy, phone, mobile, blocked=True)
    bridge.allow("guest", LOCAL)
    bridge.deny("phone")
    bridge.deny("guest")
    bridge.transfer("guest", 0, 1_000_000, LOCAL)
    bridge.allow("guest", "2001:db8:1::10")
    bridge.deny("guest", "v6_drop", "2001:db8:2::1")
    check(engine.stop() == 0, "Local services were billed")
    passed("Guests and pending members have local access only. Local TCP and IPv6 are free.")
    portal.approve(member)
    portal.allowance(member, "0.01")
    notebook = portal.login("crew-one")
    bindings[laptop] = notebook
    second = portal.signup("crew-two")
    portal.approve(second)
    portal.allowance(second, None)
    free = portal.signup_device(second)
    bindings[other] = free
    policy = engine.start(bindings)
    check(len(policy.devices) == 3, "Expected three grants")
    check_capport(policy, phone, mobile, blocked=False, remaining=10_000_000)
    check_capport(policy, laptop, notebook, blocked=False, remaining=10_000_000)
    check_capport(policy, other, free, blocked=False)
    check_capport(policy, server, blocked=False)
    bridge.allow("phone")
    bridge.allow("laptop")
    bridge.deny("phone", "v6_drop", "2001:db8:2::1")
    bridge.allow("server")
    bridge.allow("other")
    transfers = {
        mobile: bridge.transfer("phone", 1_000_000, 2_000_000, profile="media"),
        notebook: bridge.transfer("laptop", 750_000, 250_000),
    }
    passed("Portal approval and a second login enabled both devices")
    verify_checkpoint(engine, bridge, portal, member, mobile, notebook, free, transfers)
    portal.pause(mobile)
    policy = engine.start(bindings)
    check_capport(policy, phone, mobile, blocked=True)
    check_capport(policy, laptop, notebook, blocked=False, remaining=balance(member)["left"])
    bridge.deny("phone")
    bridge.allow("phone", LOCAL)
    bridge.allow("laptop")
    check(engine.stop() == 2056, "Pause affected the wrong device")
    portal.pause(mobile, paused=False)
    engine.start(bindings)
    bridge.allow("phone")
    changed = call("rotate")
    bridge.deny("phone")
    bridge.allow("phone", LOCAL)
    engine.stop()
    previous = balance(member)["left"]
    mobile = portal.login("crew-one")
    del bindings[phone]
    bindings[changed] = mobile
    policy = engine.start(bindings)
    check(
        next(d.remaining for d in policy.devices if d.device == mobile) == previous,
        "Private address change reset allowance",
    )
    bridge.allow("phone")
    engine.stop()
    passed("Device pause, resume, changed private address and sign-in preserved the shared balance")
    engine.start(bindings)
    exhaust(engine, bridge, member)
    check("Allowance exhausted" in portal.dashboard(mobile), "Missing dashboard exhaustion notice")

    # Rebuilding the table in the same cycle cannot reset the shared allowance.
    policy = engine.start(bindings)
    check_capport(policy, changed, mobile, blocked=True)
    check_capport(policy, laptop, notebook, blocked=True)
    bridge.deny("phone", "quota_drop")
    bridge.deny("laptop", "quota_drop")
    bridge.allow("other")
    engine.stop()
    check(
        balance(second)["used"] > 0 and balance(second)["limit"] is None, "Unlimited usage missing"
    )
    check("Unlimited" in portal.dashboard(free), "Expected unlimited dashboard")
    Clock.offset += timedelta(minutes=10)
    check(balance(member)["left"] == 10_000_000, "Allowance failed to reset")
    check(balance(second)["used"] == 0, "Unlimited usage failed to reset")
    policy = engine.start(bindings)
    check_capport(policy, changed, mobile, blocked=False, remaining=10_000_000)
    bridge.allow("phone")
    bridge.allow("laptop")
    check(engine.stop() == 4112, "New cycle should contain two ping pairs")
    passed("In-process captive portal API matched blocked, capped, unlimited and server access")
    passed("Rebuilt rules retained exhaustion. Only the simulated provider reset restored access.")
    portal.publish()
    policy = engine.start(bindings)
    check(not policy.devices, "Unsigned devices obtained grants")
    bridge.deny("other")
    bridge.deny("phone")
    engine.stop()
    portal.accept(mobile)
    portal.accept(free)
    engine.start(bindings)
    bridge.allow("laptop")
    engine.stop()
    portal.remove(notebook)
    engine.start(bindings)
    bridge.deny("laptop")
    bridge.allow("phone")
    engine.stop()
    portal.suspend(member)
    engine.start(bindings)
    bridge.deny("phone")
    bridge.allow("phone", LOCAL)
    engine.stop()
    portal.restore(member)
    engine.start(bindings)
    bridge.deny("phone")
    engine.stop()
    bindings[changed] = portal.login("crew-one")
    engine.start(bindings)
    bridge.allow("phone")
    passed("Agreement renewal, removal, suspension and restoration required valid current grants")

    # Reject stale counters and close internet until the original readings reconcile.
    original = bridge.read()
    with patch.object(
        bridge, "read", return_value=Reading("old", original.devices, original.infrastructure)
    ):
        try:
            engine.checkpoint()
        except ValueError as exc:
            check("generations differ" in str(exc), "Unexpected collector fault")
        else:
            raise RuntimeError("Wrong counter generation was accepted")
    bridge.deny("phone", "held")
    bridge.allow("guest", LOCAL)
    check(engine.stop() == 2056, "Wrong recovery after failed read")
    policy = engine.start(bindings)
    bridge.allow("phone")
    check(call("short-lease", bridge.read().generation), "Could not shorten test lease")
    time.sleep(0.65)
    check_capport(policy, changed, bindings[changed], blocked=True, healthy=False)
    check_capport(policy, server, blocked=True, healthy=False)
    bridge.deny("phone", "held")
    bridge.deny("other", "held")
    bridge.allow("guest", LOCAL)
    check(engine.stop() == 2056, "Watchdog changed accounting")
    passed(
        "Stale counters and an expired kernel lease each stopped internet while preserving LAN access"
    )

    admin = portal.administrator_device()
    portal.accept(admin)
    engine.start({guest: admin})
    bridge.allow("guest")
    engine.stop()
    portal.end_patrol()
    new = portal.administrator_device()
    check(new != admin, "Administrator retained an old registration")
    engine.start({guest: new, changed: bindings[changed]})
    bridge.deny("guest")
    bridge.deny("phone")
    bridge.allow("guest", LOCAL)
    engine.stop()
    portal.accept(new)
    engine.start({guest: new})
    bridge.allow("guest")
    engine.stop()
    passed(
        "End patrol preserved the admin console, invalidated old registrations and required a new signature for internet"
    )


def main():
    status = Path("/proc/self/status").read_text().splitlines()
    check(
        all(int(line.split()[1], 16) == 0 for line in status if line.startswith("Cap")),
        "Worker must have no capabilities",
    )
    with tempfile.TemporaryDirectory(prefix="libertybridge-lab-") as tmp, ExitStack() as stack:
        os.environ["LIBERTYBRIDGE_DATA"] = tmp
        Clock.offset = datetime(2026, 2, 28, 23, 55, tzinfo=UTC) - datetime.now(UTC)
        for mod in (state, collector, coordinator, meter):
            stack.enter_context(patch.object(mod, "datetime", Clock))
        state.init()
        with Portal() as portal:
            exercise(portal, Bridge())


if __name__ == "__main__":
    main()
