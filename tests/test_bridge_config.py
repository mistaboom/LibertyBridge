"""Offline checks for staged management and HTTPS configuration."""

import tempfile
import unittest
from pathlib import Path

from libertybridge import appliance
from tools import bridge_config

INTERFACES = b"""# Management via nic1
source /etc/network/interfaces.d/*
auto lo
iface lo inet loopback

allow-hotplug nic1
# Keep this comment
iface nic1 inet static
    address 10.30.4.7/24
    gateway 10.30.4.1
    # Local DNS
    dns-nameservers 10.30.0.2
"""
RESOLVER = b"# Site\nnameserver 10.30.0.2\n"
ENV = b"# Portal\nLB_INTERFACE=nic1\nLB_WEB_ADMIN=1\nLB_ENABLE_NETWORK=1\n"
TARGET = dict(interface="nic1", address="10.30.0.9/23", gateway="10.30.0.1", dns="10.30.0.2")


class BridgeConfigTests(unittest.TestCase):
    def render(self, interfaces=INTERFACES, resolver=RESOLVER, portal=ENV, **options):
        return bridge_config.render(interfaces, resolver, portal, **(TARGET | options))

    def test_new_subnet_keeps_comments_dns_and_management_options(self):
        expected = (
            INTERFACES.replace(b"allow-hotplug nic1", b"auto br-lb")
            .replace(b"iface nic1", b"iface br-lb")
            .replace(b"10.30.4.7/24", b"10.30.0.9/23")
            .replace(b"10.30.4.1", b"10.30.0.1")
        )
        for activation in (b"allow-hotplug", b"auto"):
            staged = self.render(INTERFACES.replace(b"allow-hotplug", activation))
            self.assertEqual(staged, (expected, RESOLVER, ENV.replace(b"nic1", b"br-lb")))
            self.assertEqual(appliance._inspect(staged[:2]).interface, "br-lb")
            for name in ("nic1", "br-lb"):
                self.assertEqual(self.render(*staged, interface=name), staged)
            changed = self.render(*staged, address="10.30.1.12/23", dns="10.30.0.8")
            self.assertIn(b"address 10.30.1.12/23", changed[0])
            self.assertIn(b"dns-nameservers 10.30.0.8", changed[0])
            self.assertEqual(changed[1], b"# Site\nnameserver 10.30.0.8\n")

    def test_preserve_secondary_resolver_and_restricted_portal(self):
        inputs = INTERFACES.replace(b"10.30.0.2", b"10.30.0.2 10.30.0.3")
        resolver = RESOLVER + b"nameserver 10.30.0.3"
        restricted = ENV.replace(b"=1", b"=0")
        staged = self.render(inputs, resolver, restricted)
        self.assertEqual(staged[1], resolver)
        self.assertEqual(staged[2], restricted.replace(b"nic1", b"br-lb"))
        self.assertIn(b"dns-nameservers 10.30.0.2 10.30.0.3", staged[0])

    def test_reject_mismatches_and_unsupported_layouts(self):
        for options in (
            dict(interface="nic2"),
            dict(interface="lo"),
            dict(address="198.51.100.12/24", gateway="198.51.100.1"),
            dict(address="10.30.0.1/23"),
            dict(address="10.30.0.9"),
            dict(gateway="10.30.2.1"),
            dict(dns=""),
            dict(dns="10.30.0.2\noptions rotate"),
            dict(interfaces=INTERFACES + b"iface nic2 inet dhcp\n"),
            dict(interfaces=INTERFACES.replace(b"allow-hotplug", b"manual")),
            dict(interfaces=INTERFACES.split(b"static")[0] + b"dhcp\n"),
            dict(resolver=RESOLVER + b"search test.example\n"),
            dict(portal=ENV.replace(b"nic1", b"nic2")),
            dict(portal=ENV + b"LB_WEB_ADMIN=1\n"),
            dict(portal=ENV + b"OTHER=1\n"),
            dict(portal=ENV.replace(b"=1", b"=true")),
            dict(portal=ENV.split(b"LB_WEB_ADMIN")[0]),
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.render(**options)

    def test_cli_creates_only_new_private_files_and_never_overwrites(self):
        source = Path(self.enterContext(tempfile.TemporaryDirectory()))
        out = source / "staged"
        inputs = (INTERFACES, RESOLVER, ENV)
        for name, content in zip(bridge_config.FILES, inputs, strict=True):
            (source / name).write_bytes(content)
        args = ["--source", str(source), "--out", str(out)]
        for key, value in TARGET.items():
            args.extend(["--" + key, value])
        bridge_config.main(args)
        self.assertEqual(out.stat().st_mode & 0o777, 0o700)
        for name, raw, updated in zip(bridge_config.FILES, inputs, self.render(), strict=True):
            self.assertEqual((source / name).read_bytes(), raw)
            self.assertEqual((out / name).read_bytes(), updated)
            self.assertEqual((out / name).stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            bridge_config.stage(source, out, **TARGET)
        path = source / "lan.env"
        path.unlink()
        path.symlink_to(out / "lan.env")
        with self.assertRaises(OSError):
            bridge_config.stage(source, source / "other", **TARGET)
        self.assertFalse((source / "other").exists())
