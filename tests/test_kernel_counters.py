"""Offline accounting table lifecycle tests. Kernel packet tests run separately."""

import json
import unittest
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from types import SimpleNamespace
from unittest.mock import patch

from libertybridge import kernel_counters as counters

PORTS = SimpleNamespace(lan="inside", router="outside", address="10.0.0.1", macs=(), bridge_mac="")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
LATER = NOW + timedelta(days=31)
CURRENT = "a" * 32
NEXT = "b" * 32
KEY = (4094, "02:00:00:00:00:01", "2001:db8::1")


class CounterTests(unittest.TestCase):
    def setUp(self):
        self.nft = self.enterContext(patch.object(counters.traffic_rules, "_nft"))

    def dispatch_update(self):
        self.nft.assert_called_once()
        commands = self.nft.call_args.kwargs["data"]
        for forbidden in ("delete table", "delete set", "create set", "flush", " drop"):
            self.assertNotIn(forbidden, commands)
        return commands

    def test_never_changes_foreign_table_or_unreadable_inventory(self):
        table = {"family": "bridge", "name": counters.TABLE, "handle": 10}
        for response in ("", "{}", '{"nftables":[]}', json.dumps({"nftables": [{"table": table}]})):
            with self.subTest(response=response):
                self.nft.reset_mock()
                self.nft.return_value = response
                with self.assertRaises(RuntimeError):
                    counters.sample(PORTS, (), NOW, LATER)
                self.nft.assert_called_once_with("-j", "list", "tables")

    def test_shutdown_only_reads_existing_banks_and_keeps_late_rollover_bytes(self):
        empty = counters.Snapshot(NEXT, LATER, {})
        current = counters.Snapshot(CURRENT, NOW, {KEY: (20, 40)})
        groups = {NEXT: empty, CURRENT: current}
        with patch.object(counters, "_read", return_value=("installed", groups, {})):
            self.assertEqual(counters.final_sample(LATER), (current,))
            groups[NEXT] = counters.Snapshot(NEXT, LATER, {KEY: (3, 4)})
            self.assertEqual(counters.final_sample(LATER), (current, groups[NEXT]))
        with patch.object(counters, "_read", return_value=(None, {}, {})):
            self.assertEqual(counters.final_sample(LATER), ())
        self.nft.assert_not_called()

    def test_invalid_billing_boundaries_rejected_before_inspection(self):
        for start in (NOW.replace(tzinfo=None), NOW.replace(microsecond=1), LATER):
            with self.assertRaises(ValueError):
                counters.sample(PORTS, (), start, LATER)
        self.nft.assert_not_called()

    def test_same_configuration_reads_only_and_revisions_preserve_counters(self):
        fingerprint, _ = counters._dispatch(PORTS, (), CURRENT, NEXT, int(LATER.timestamp()))
        groups = {
            CURRENT: counters.Snapshot(CURRENT, NOW, {KEY: (20, 40)}),
            NEXT: counters.Snapshot(NEXT, LATER, {}),
        }
        read = self.enterContext(
            patch.object(counters, "_read", return_value=(fingerprint, groups, {}))
        )
        (current,) = counters.sample(PORTS, (), NOW, LATER)
        self.nft.assert_not_called()
        with self.assertRaises(TypeError):
            current.readings[KEY] = (0, 0)
        local = (ip_network("192.0.2.0/24"),)
        updated, _ = counters._dispatch(PORTS, local, CURRENT, NEXT, int(LATER.timestamp()))
        read.side_effect = [(fingerprint, groups, {}), (updated, groups, {})]
        self.assertEqual(counters.sample(PORTS, local, NOW, LATER), (current,))
        self.assertIn("192.0.2.0/24", self.dispatch_update())

    def test_replacing_bridge_ports_preserves_counters_and_rebinds_both_directions(self):
        def ports(lan, router, macs):
            return SimpleNamespace(
                lan=lan, router=router, macs=macs, bridge_mac=macs[1], address=PORTS.address
            )

        old = ports("inside", "outside", ("02:00:00:00:00:10", "02:00:00:00:00:11"))
        new = ports("nic2", "nic3", ("02:00:00:00:00:20", "02:00:00:00:00:21"))
        groups = {
            CURRENT: counters.Snapshot(CURRENT, NOW, {KEY: (20, 40)}),
            NEXT: counters.Snapshot(NEXT, LATER, {}),
        }
        reads = [
            (counters._dispatch(pair, (), CURRENT, NEXT, int(LATER.timestamp()))[0], groups, {})
            for pair in (old, new)
        ]
        with patch.object(counters, "_read", side_effect=reads):
            self.assertEqual(counters.sample(new, (), NOW, LATER), (groups[CURRENT],))
        commands = self.dispatch_update()
        for generation in (CURRENT, NEXT):
            self.assertIn(f'"nic2" . "nic3" : goto u_{generation}', commands)
            self.assertIn(f'"nic3" . "nic2" : goto d_{generation}', commands)
        for mac in new.macs:
            self.assertIn(mac, commands)
        for stale in (old.lan, old.router, *old.macs):
            self.assertNotIn(stale, commands)

    def test_each_frame_dispatches_after_its_own_exclusions_in_cutoff_order(self):
        cutoff = int(LATER.timestamp())
        rules = list(counters._filters(PORTS, (), CURRENT, NEXT, cutoff))
        for tag in ("", "vlan", "8021ad"):
            for protocol in ("ip", "ip6"):
                frame = counters.frame_match(tag, protocol)
                scoped = [rule for rule in rules if rule.startswith(frame + " ")]
                self.assertEqual(sum("iifname" in r and r.endswith("return") for r in scoped), 4)
                self.assertIn(f"meta time >= {cutoff}", scoped[-2])
                self.assertNotIn("meta time", scoped[-1])
                for rule, generation in zip(scoped[-2:], (NEXT, CURRENT)):
                    self.assertIn(f'"inside" . "outside" : goto u_{generation}', rule)
                    self.assertIn(f'"outside" . "inside" : goto d_{generation}', rule)
        first_vlan = next(i for i, rule in enumerate(rules) if "vlan" in rule)
        self.assertEqual(sum("vmap" in r for r in rules[:first_vlan]), 4)

    def test_tagged_and_native_cumulative_values_and_unattributed_fallback(self):
        chains, sets, rules = {}, {}, {}
        for direction in ("u", "d"):
            chain = f"{direction}_{CURRENT}"
            chains[chain] = {"comment": str(int(NOW.timestamp()))}
            rules[chain] = [
                [{"set": {"op": "update"}}, {"return": None}],
                [{"counter": {"packets": 0, "bytes": 0}}, {"return": None}],
            ] * 6
        rules[f"d_{CURRENT}"][1] = [{"counter": {"packets": 1, "bytes": 88}}, {"return": None}]
        for direction, version, tagged, name in counters._set_names(CURRENT):
            data = sets[name] = {"size": 1024, "flags": ["dynamic"]}
            if version == 6:
                values = [*KEY] if tagged else [*KEY[1:]]
                data["elem"] = [
                    {
                        "elem": {
                            "val": {"concat": values},
                            "counter": {"bytes": 42 if direction == "d" else 63},
                        }
                    }
                ]
        snapshot = counters._snapshot(CURRENT, chains, sets, rules)
        self.assertEqual(snapshot.start, NOW)
        self.assertEqual(snapshot.readings, {KEY: (63, 42), (0, *KEY[1:]): (63, 42)})
        self.assertTrue(snapshot.overflow)
        self.assertEqual(snapshot.unattributed, (0, 88))
        sets[f"d6t_{CURRENT}"]["elem"][0]["elem"]["counter"]["bytes"] = -1
        with self.assertRaises(ValueError):
            counters._snapshot(CURRENT, chains, sets, rules)
