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
        self.tc = self.enterContext(patch.object(gate.portal_vlan, "_tc", return_value=[]))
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
        self.tc.assert_not_called()

    def test_startup_is_forward_only_without_allowances_or_local_exemptions(self):
        data = self.apply("startup", install_only=True)
        self.assertIn('iifname { "lan", "wan" } drop', data)
        self.assertIn("hook forward", data)
        for rule in ("hook input", "hook output", "local4", "exempt", "lease", "ether type"):
            self.assertNotIn(rule, data)
        self.nft.return_value = tables(owned("startup"))
        self.assertEqual(gate.current(), "startup")
        self.assertEqual(self.apply("monitor"), "delete table bridge handle 123\n")

    def test_startup_guard_cannot_overwrite_a_running_gate(self):
        self.nft.return_value = tables(owned("quota"))
        with self.assertRaises(RuntimeError):
            self.apply("block", install_only=True)
        self.assertFalse(any(call.kwargs for call in self.nft.call_args_list))

    def test_foreign_vlan_return_table_and_filter_are_preserved(self):
        self.nft.return_value = tables(
            owned("quota"),
            dict(family="netdev", name=gate.portal_vlan.TABLE, handle=9, comment="other"),
        )
        self.assertEqual(gate.current(), "unknown")
        with self.assertRaises(RuntimeError):
            self.apply("monitor")
        self.tc.assert_not_called()
        self.nft.return_value = tables()
        self.tc.side_effect = [[{"kind": "clsact"}], [{"pref": 57123, "options": {}}]]
        with self.assertRaises(RuntimeError):
            self.apply(
                "quota",
                networks=[ip_network("10.0.0.0/24")],
                prompt=gate.Prompt("br-test", "10.0.0.1", MAC),
            )
        self.assertTrue(all(call.args[1] == "show" for call in self.tc.call_args_list))

    def test_failed_transaction_rolls_back_only_new_reply_filters(self):
        self.nft.side_effect = [tables(), RuntimeError()]
        with patch.object(gate.portal_vlan.ReturnPath, "remove") as undo:
            with self.assertRaises(RuntimeError):
                self.apply(
                    "quota",
                    networks=[ip_network("10.0.0.0/24")],
                    prompt=gate.Prompt("br-test", "10.0.0.1", MAC),
                )
            undo.assert_called_once()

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

    def test_readback_checks_both_live_leases_and_exact_installed_permissions(self):
        entries = {
            "lease": [{"elem": {"val": port, "expires": 5}} for port in ("lan", "wan")],
            "exempt": [MAC],
            "native4": [{"concat": [MAC, "192.0.2.6"]}],
            "native6": [],
            "tagged4": [],
            "tagged6": [{"concat": [2, MAC, "2001:db8::a"]}],
        }

        def verify(**overrides):
            rows = [{"table": owned("quota")}]
            rows.extend(
                {"set": {"name": name, "elem": elements}}
                for name, elements in (entries | overrides).items()
            )
            self.nft.return_value = json.dumps({"nftables": rows})
            gate.verify_grants("lan", "wan", GRANTS, [MAC])

        verify()
        for change in (
            dict(lease=entries["lease"][:1]),
            dict(lease=[{"elem": {"val": port, "expires": 0}} for port in ("lan", "wan")]),
            dict(exempt=[]),
            dict(native4=[{"concat": [MAC, "192.0.2.9"]}]),
            dict(tagged6=[{"concat": [3, MAC, "2001:db8::a"]}]),
            dict(tagged4=[{"concat": [3, MAC, "192.0.2.6"]}]),
        ):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                verify(**change)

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

    def test_early_grants_always_require_a_live_lease_on_the_matching_port(self):
        for upload in (True, False):
            rules = gate._direction("quota", upload)
            grants = [rule for rule in rules if "@native" in rule or "@tagged" in rule]
            self.assertEqual(len(grants), 6)
            self.assertEqual(grants[0], rules[0])
            for rule in grants:
                self.assertIn(" iifname @lease ", rule)
                self.assertIn("ether saddr" if upload else "ether daddr", rule)
                self.assertEqual("vlan id . " in rule, "@tagged" in rule)

    def test_only_quota_can_enable_network_wide_prompts(self):
        prompt = gate.Prompt("br-test", "10.0.0.1", "02:00:00:00:00:01")
        cases = dict(prompt=prompt, networks=[ip_network("10.0.0.0/24")])
        self.assertIsNone(self.apply("monitor", **cases))
        self.assertNotIn("prerouting", self.apply("block", **cases))
        self.assertNotIn("prerouting", self.apply("quota"))
        data = self.apply("quota", **cases)
        for line in (
            "iifname != @lease return",
            "ip daddr @local4 return",
            "ether saddr @exempt return",
            "ether saddr . ip saddr @native4 return",
            "ether type ip ip saddr { 10.0.0.0/8",
            "dnat to 10.0.0.1:80",
            "vlan id . ether saddr . ip saddr @tagged4 return",
            "vlan id set 0 accept",
            "create table netdev libertybridge_return",
        ):
            self.assertIn(line, data)
        self.assertNotIn("443", data)
        for invalid in (
            gate.Prompt("br-test", "10.0.1.1", MAC),
            gate.Prompt("br-test", "10.0.0.1", "bad"),
            gate.Prompt('br-test"', "10.0.0.1", MAC),
        ):
            with self.assertRaises(ValueError):
                self.apply("quota", **(cases | dict(prompt=invalid)))

    def test_captive_table_is_owned_and_removed_with_the_bridge(self):
        nat = dict(name=gate.PORTAL, family="ip", handle=456, comment=gate._PROMPT_OWNER)
        self.nft.return_value = tables(owned("quota"), nat)
        data = self.apply("monitor")
        self.assertEqual(
            set(data.splitlines()), {"delete table ip handle 456", "delete table bridge handle 123"}
        )
        self.assertNotIn("create table ip", self.apply("quota"))
        for entries in ((nat,), (owned("quota"), dict(nat, comment="foreign"))):
            self.nft.return_value = tables(*entries)
            self.assertEqual(gate.current(), "unknown")
            with self.assertRaises(RuntimeError):
                self.apply("monitor")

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
