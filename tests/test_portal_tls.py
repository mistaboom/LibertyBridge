"""Exercise real OpenSSL issuance without opening ports or changing trust."""

import os
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from libertybridge import portal
from libertybridge import portal_tls as tls


class PortalIdentityTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ip = "172.20.10.7"
        self.current = self.path / "current"

    def test_lan_only(self):
        for value in ("10.0.1.2", self.ip, "192.168.1.12"):
            with patch.dict(os.environ, LB_CREW_HOST=value):
                self.assertEqual(portal.portal_address(), value)
        for value in (
            "127.0.0.1",
            "172.32.0.1",
            "::1",
            "0.0.0.0",
            "10.0.0.1:443",
            "169.254.1.15",
            "example.org",
            "172.20.10.7\n",
            "../other",
            "",
        ):
            with self.assertRaises(ValueError):
                tls.provision(self.path, value)
        self.assertEqual(list(self.path.iterdir()), [])

    def test_only_selected_live_adapter(self):
        addr = dict(family="inet", scope="global", local=self.ip)
        link = dict(ifname="lan", flags=["UP"], addr_info=[addr])
        self.assertEqual(portal.interface_address([link, dict(link, ifname="wan")], "lan"), self.ip)
        for links in (
            [],
            [dict(link, flags=[])],
            [dict(link, addr_info=[addr, addr])],
            [dict(link, ifname="wan")],
            [dict(link, addr_info=[dict(addr, local="8.8.8.8")])],
        ):
            with self.assertRaises(ValueError):
                portal.interface_address(links, "lan")

    def test_only_expected_ip_validates_and_no_dns(self):
        self.assertTrue(tls.provision(self.path, self.ip))
        self.assertEqual((self.current / "portal.env").read_text(), f"LB_CREW_HOST={self.ip}\n")
        self.assertEqual((self.current / "tls.key").stat().st_mode & 0o077, 0)
        self.assertEqual((self.path / self.ip / "root.key").stat().st_mode & 0o077, 0)
        leaf = self.current / "tls.crt"
        root = self.current / "root.crt"
        self.assertEqual(
            ssl._ssl._test_decode_cert(str(leaf))["subjectAltName"], (("IP Address", self.ip),)
        )
        self.assertNotEqual(
            tls.openssl(
                "verify", "-CAfile", root, "-verify_ip", "172.20.10.8", leaf, check=False
            ).returncode,
            0,
        )
        self.assertFalse(tls.provision(self.path, self.ip))

    def test_reissue_and_switch_ip(self):
        tls.provision(self.path, self.ip)
        root = (self.current / "root.crt").read_bytes()
        old = self.current.resolve()
        (self.current / "tls.key").unlink()
        self.assertTrue(tls.provision(self.path, self.ip))
        self.assertFalse(old.exists())
        self.assertEqual(root, (self.current / "root.crt").read_bytes())
        self.assertTrue(tls.provision(self.path, "192.168.10.2"))
        self.assertNotEqual(root, (self.current / "root.crt").read_bytes())
        self.assertTrue(tls.provision(self.path, self.ip))
        self.assertEqual(root, (self.current / "root.crt").read_bytes())

    def test_bad_replacement_preserves_working_bundle(self):
        tls.provision(self.path, self.ip)
        old = self.current.resolve()
        with patch.object(tls, "issue", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            tls.provision(self.path, "10.0.0.14")
        self.assertEqual(old, self.current.resolve())
        self.assertFalse(tls.provision(self.path, self.ip))
        (self.path / self.ip / "root.key").unlink()
        with self.assertRaises(RuntimeError):
            tls.provision(self.path, self.ip)
        self.assertEqual(old, self.current.resolve())
