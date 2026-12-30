"""Read a synthetic netlink report and matching sysfs adapters."""

import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import ethernet


class EthernetTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(ethernet, "_SYS", self.root))
        self.ip = self.enterContext(patch.object(subprocess, "check_output"))
        self.report = []

    def adapter(self, name, **fields):
        index = len(self.report) + 1
        entry = dict(
            ifname=name,
            ifindex=index,
            link_type="ether",
            address=f"02:00:00:00:00:{index:02x}",
            flags=[],
            addr_info=[],
        )
        entry.update(fields)
        self.report.append(entry)
        path = self.root / name
        (path / "device").mkdir(parents=True)
        (path / "ifindex").write_text(str(index))
        (path / "address").write_text(entry["address"])
        (path / "addr_assign_type").write_text("0")
        if master := fields.get("master"):
            owner = self.root / master
            owner.mkdir(exist_ok=True)
            (path / "master").symlink_to(owner)
            (path / f"upper_{master}").symlink_to(owner)
        return path

    def read(self):
        self.ip.return_value = json.dumps(self.report).encode()
        return ethernet.inventory()

    def test_include_down_ports_managed_bridge_and_addressed_interfaces(self):
        self.adapter("usb0")
        self.adapter(
            "eth1",
            master="br-lb",
            linkinfo={"info_slave_kind": "bridge"},
            flags=["UP", "LOWER_UP"],
            addr_info=[{"family": "inet6", "scope": "link"}],
        )
        self.adapter("eth2", flags=["UP"], addr_info=[{"family": "inet6", "scope": "global"}])
        self.adapter("eth3", master="bond0", addr_info=[{"family": "inet", "scope": "global"}])
        self.assertEqual(
            self.read(),
            (
                ethernet.Port("eth1", "02:00:00:00:00:02", "Connected", "br-lb"),
                ethernet.Port("eth2", "02:00:00:00:00:03", "Disconnected", addressed=True),
                ethernet.Port("eth3", "02:00:00:00:00:04", "Down", "bond0", True),
                ethernet.Port("usb0", "02:00:00:00:00:01", "Down"),
            ),
        )
        self.assertEqual(self.ip.call_args.args[0], ["/usr/bin/ip", "-j", "-d", "address", "show"])

    def test_exclude_virtual_wireless_and_unsafe_names(self):
        for name in ("lo", "br-lb", "e" * 16, "eth0.5", "-1", "../port", None):
            self.assertFalse(ethernet.valid_name(name))
        self.assertTrue(ethernet.valid_name("usb-eth_1"))
        self.adapter("lo", link_type="loopback")
        self.adapter("br-lb")
        self.adapter("virtual0").joinpath("device").rmdir()
        self.adapter("tap0", linkinfo={"info_kind": "tun"})
        self.adapter("wlan0").joinpath("wireless").mkdir()
        self.adapter("wlan1").joinpath("phy80211").mkdir()
        self.adapter("eth0.5")
        self.assertEqual(self.read(), ())

    def test_report_incompatible_or_busy_hardware(self):
        self.adapter("eth0", permaddr="02:00:00:00:00:ff")
        self.adapter("eth1").joinpath("addr_assign_type").write_text("3")
        self.adapter("eth2", master="br-lb").joinpath("upper_vlan5").touch()
        self.adapter("eth3", max_mtu=1400)
        self.adapter("eth4", min_mtu=1600)
        self.adapter("eth5", address="02:00:00:00:00:aa")
        self.adapter("eth6", address="02:00:00:00:00:aa")
        reasons = [port.unavailable for port in self.read()]
        self.assertEqual(len(reasons), 7)
        expected = ["permanent", "permanent", "depends", "MTU", "MTU", "Duplicate", "Duplicate"]
        for reason, part in zip(reasons, expected, strict=True):
            self.assertIn(part, reason)

    def test_reject_changed_or_ambiguous_snapshots(self):
        path = self.adapter("eth0")
        for field, value in (("ifindex", 3), ("master", "br-lb"), ("address", "02:00:00:00:00:ab")):
            with self.subTest(field=field), patch.dict(self.report[0], {field: value}):
                with self.assertRaises(ValueError):
                    self.read()
        (path / "address").unlink()
        with self.assertRaises(ValueError):
            self.read()

    def test_no_partial_result_on_lookup_failure(self):
        for raw in (b"{", b"{}", b"[{}]"):
            self.ip.return_value = raw
            with self.assertRaises(ValueError):
                ethernet.inventory()
        self.ip.side_effect = subprocess.TimeoutExpired("ip", 3)
        with self.assertRaises(ValueError):
            ethernet.inventory()
