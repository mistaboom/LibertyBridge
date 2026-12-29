"""Pure rule generation and ownership tests. No test here calls nftables."""

import json
import unittest
from ipaddress import ip_network
from unittest.mock import patch

from libertybridge import traffic_rules as gate

MAC = "02:11:22:33:44:55"
GRANTS = [(0, MAC, "192.0.2.6"), (2, MAC, "2001:db8::a")]
NETWORKS = [ip_network("192.0.2.0/24"), ip_network("2001:db8::/64")]


def tables(*entries):
    data = [{"metainfo": {"json_schema_version": 1}}]
    data.extend({"table": row} for row in entries)
    return json.dumps({"nftables": data})


def owned(mode):
    return dict(name=gate.TABLE, family="bridge", handle=123, comment=gate._OWNER + mode)


class TrafficRulesTests(unittest.TestCase):
    def setUp(self):
        self.nft = self.enterContext(patch.object(gate, "_nft"))
        self.nft.return_value = tables()

    def apply(self, mode, **changes):
        options = dict(lan="lan", router="wan", networks=NETWORKS, allowed=GRANTS, bypass=[MAC])
        gate.apply(mode, **(options | changes))
        return self.nft.call_args.kwargs.get("data")

    def test_monitor_is_read_only_in_absence_of_our_gate(self):
        self.nft.return_value = tables(
            dict(family="bridge", name="other"), dict(family="inet", name=gate.TABLE)
        )
        self.assertIsNone(self.apply("monitor"))
        self.nft.assert_called_once_with("-j", "list", "tables")
        self.assertEqual(gate.current(), "monitor")

    def test_monitor_recovers_even_with_broken_grants(self):
        for mode in ("quota", "block"):
            self.nft.return_value = tables(owned(mode))
            self.assertEqual(gate.current(), mode)
            data = self.apply("monitor", allowed=None, networks=None, lan=None)
            self.assertEqual(data, "delete table bridge handle 123\n")

    def test_name_collision_does_not_take_over_foreign_table(self):
        self.nft.return_value = tables(owned("unfamiliar"))
        self.assertEqual(gate.current(), "unknown")
        for mode in ("monitor", "quota", "block"):
            with self.assertRaises(RuntimeError):
                self.apply(mode)
        self.assertFalse(any(call.kwargs for call in self.nft.call_args_list))

    def test_query_failure_is_unknown_never_monitor(self):
        for failure in (RuntimeError(), OSError()):
            self.nft.side_effect = failure
            self.assertEqual(gate.current(), "unknown")
        self.nft.side_effect = None
        self.nft.return_value = "{}"
        self.assertEqual(gate.current(), "unknown")

    def test_atomic_quota_replacement_is_scoped(self):
        self.nft.return_value = tables(owned("block"))
        data = self.apply("quota")
        self.assertEqual(self.nft.call_count, 2)
        self.assertTrue(data.startswith("delete table bridge handle 123\ncreate table bridge "))
        self.assertNotIn("flush", data)
        self.assertIn("192.0.2.0/24", data)
        self.assertIn("2001:db8::/64", data)
        self.assertIn('iifname "lan" oifname "wan" jump uploads', data)
        self.assertIn('iifname "wan" oifname "lan" jump downloads', data)
        self.assertIn("ip daddr @local4 accept", data)
        self.assertIn("ip6 saddr @local6 accept", data)
        self.assertIn("vlan id . ether daddr . ip6 daddr @tagged6 accept", data)
        self.assertIn("vlan id . ether saddr . ip saddr @tagged4 accept", data)
        self.assertIn(f"native4 {{ {MAC} . 192.0.2.6 }}", data)
        self.assertIn(f"tagged6 {{ 2 . {MAC} . 2001:db8::a }}", data)
        self.assertIn(f"timeout {gate.LEASE_SECONDS}s", data)
        self.assertIn("iifname != @lease drop", data)
        self.assertNotIn("hook input", data)
        self.assertNotIn("hook output", data)

    def test_block_includes_infrastructure_and_has_no_leased_grants(self):
        data = self.apply("block")
        for prohibited in ("lease", "exempt", MAC):
            self.assertNotIn(prohibited, data)
        self.assertIn("ip saddr @local4 accept", data)
        self.assertIn("ether type vlan vlan type ip6 drop", data)

    def test_invalid_inputs_refused_before_execution(self):
        for change in (
            dict(lan="bad\nsyntax"),
            dict(lan="wan"),
            dict(router="*"),
            dict(bypass=["00:00:00:00:00:00"]),
            dict(networks=[ip_network("0.0.0.0/0")]),
            dict(networks=["192.0.2.1;"]),
            dict(allowed=[(4095, MAC, "192.0.2.5")]),
            dict(allowed=[(True, MAC, "192.0.2.5")]),
            dict(allowed=[(2, MAC, "2001:db8::5%tag")]),
            dict(allowed=[(0, MAC, "ff02::1")]),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.apply("quota", **change)
        with self.assertRaises(ValueError):
            self.apply("unknown")
        self.nft.assert_not_called()
