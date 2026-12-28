"""Exercise the socket handler exclusively against a disposable fixture tree."""

import fcntl
import io
import json
import os
import socket
import tempfile
import threading
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from libertybridge import appliance
from libertybridge.ipconfig import IPConfig

PREFIX = """# Debian network interfaces
source /etc/network/interfaces.d/*

# The loopback network interface
auto lo
iface lo inet loopback

# Management
allow-hotplug test0
"""
STATIC = """iface test0 inet static
    address 192.0.2.30/24
    gateway 192.0.2.1
    dns-nameservers 198.51.100.2
"""
RESOLV = "# Site resolver\nnameserver 198.51.100.2\n"
CONFIG = IPConfig("static", "192.0.2.30", 24, "192.0.2.1", "198.51.100.2")
NEW = IPConfig("static", "192.0.2.50", 24, "192.0.2.1", "198.51.100.5", "fd00::2")


class ApplianceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(appliance, "_ROOT", self.root))
        self.enterContext(patch.object(appliance, "_OWNER", (os.getuid(), os.getgid())))
        self.enterContext(patch.object(appliance, "_SOCKET", str(self.root / "ipc.sock")))
        self.nic = self.root / "etc/network/interfaces"
        self.dns = self.root / "etc/resolv.conf"
        self.backups = self.root / "var/lib/libertybridge-network"
        self.extra = self.nic.parent / "interfaces.d"
        self.extra.mkdir(parents=True)
        self.backups.mkdir(parents=True, mode=0o700)
        for path in (
            self.nic.parent,
            self.dns.parent,
            self.backups.parent,
            self.root / "var",
            self.extra,
        ):
            path.chmod(0o755)
        self.nic.write_text(PREFIX + STATIC)
        self.dns.write_text(RESOLV)
        self.nic.chmod(0o644)
        self.dns.chmod(0o644)
        self.host = appliance.inspect_host()

    def request(self, raw):
        output = io.BytesIO()
        appliance._serve(io.BytesIO(raw), output)
        return json.loads(output.getvalue())

    def apply(self, target, revision=None):
        raw = json.dumps({"revision": revision or self.host.revision, "config": asdict(target)})
        return self.request(raw.encode())

    def test_read_and_noop_do_not_write_any_files(self):
        self.assertEqual(self.host.interface, "test0")
        self.assertEqual(self.host.config, CONFIG)
        self.assertRegex(self.host.revision, r"^[a-f0-9]{64}$")
        mtimes = [p.stat().st_mtime_ns for p in (self.nic, self.dns)]
        with patch.object(appliance, "_write", side_effect=AssertionError):
            self.assertEqual(self.apply(CONFIG), {"changed": False})
        self.assertEqual([p.stat().st_mtime_ns for p in (self.nic, self.dns)], mtimes)
        self.assertEqual(list(self.backups.iterdir()), [])

    def test_client_on_private_unix_socket(self):
        def answer_once():
            with (
                server.accept()[0] as client,
                client.makefile("rb") as source,
                client.makefile("wb") as sink,
            ):
                appliance._serve(source, sink)

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.settimeout(3)
            server.bind(appliance._SOCKET)
            server.listen(1)
            for target, expected in ((CONFIG, False), (NEW, True), (NEW, None)):
                worker = threading.Thread(target=answer_once)
                worker.start()
                try:
                    if expected is None:
                        with self.assertRaisesRegex(ValueError, "changed"):
                            appliance.apply_saved(target, self.host.revision)
                    else:
                        self.assertIs(appliance.apply_saved(target, self.host.revision), expected)
                finally:
                    worker.join(4)
                    self.assertFalse(worker.is_alive())
        self.assertEqual(appliance.inspect_host().config, NEW)

    def test_static_persistence_private_backup_and_replay(self):
        self.assertEqual(self.apply(NEW), {"changed": True})
        self.assertEqual(self.nic.read_text(), PREFIX + NEW.ifupdown("test0").split("\n", 1)[1])
        self.assertEqual(
            self.dns.read_text(), "# Site resolver\nnameserver 198.51.100.5\nnameserver fd00::2\n"
        )
        self.assertEqual(appliance.inspect_host().config, NEW)
        (backup,) = self.backups.iterdir()
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
        for path, content in ((self.nic, PREFIX + STATIC), (self.dns, RESOLV)):
            self.assertEqual((backup / path.name).read_text(), content)
            self.assertEqual((backup / path.name).stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertIn("error", self.apply(NEW))
        self.assertEqual(self.apply(NEW, appliance.inspect_host().revision), {"changed": False})
        self.assertEqual(len(list(self.backups.iterdir())), 1)

    def test_preserve_comments_auto_and_dhcp_resolver(self):
        prefix = PREFIX.replace("allow-hotplug", "auto")
        self.nic.write_text(
            prefix + STATIC.replace("    gateway", "# In stanza\n    gateway") + "\n# Tail\n"
        )
        self.assertEqual(
            self.apply(IPConfig(), appliance.inspect_host().revision), {"changed": True}
        )
        self.assertEqual(
            self.nic.read_text(), prefix + "iface test0 inet dhcp\n# In stanza\n\n# Tail\n"
        )
        self.assertEqual(self.dns.read_text(), RESOLV)
        self.assertEqual(appliance.inspect_host().config, IPConfig())
        self.assertEqual(self.apply(CONFIG, appliance.inspect_host().revision), {"changed": True})
        self.assertEqual(self.nic.read_text(), prefix + STATIC + "# In stanza\n\n# Tail\n")

    def test_dns_only_correction_and_stale_review(self):
        self.dns.write_text("nameserver 198.51.100.3\n")
        self.assertIn("error", self.apply(CONFIG))
        self.assertFalse(list(self.backups.iterdir()))
        self.assertEqual(self.apply(CONFIG, appliance.inspect_host().revision), {"changed": True})
        self.assertEqual(self.dns.read_text(), "nameserver 198.51.100.2\n")
        self.assertEqual(self.nic.read_text(), PREFIX + STATIC)

    def test_failures_restore_both_files(self):
        real = appliance._write
        calls = []

        def interrupt(fd, data):
            calls.append(data)
            if len(calls) == 2:
                os.pwrite(fd, b"partial", 0)
                raise OSError("failed")
            real(fd, data)

        with patch.object(appliance, "_write", side_effect=interrupt):
            self.assertIn("preserved", self.apply(NEW)["error"])
        self.assertEqual(len(calls), 4)
        self.assertEqual(self.nic.read_text(), PREFIX + STATIC)
        self.assertEqual(self.dns.read_text(), RESOLV)
        self.assertEqual(appliance.inspect_host(), self.host)

    def test_backup_refusal_and_failed_recovery_are_visible(self):
        self.backups.chmod(0o755)
        self.assertIn("error", self.apply(NEW))
        self.assertEqual(appliance.inspect_host(), self.host)
        self.backups.chmod(0o700)
        with patch.object(appliance, "_write", side_effect=OSError):
            self.assertIn("Rollback failed", self.apply(NEW)["error"])
        self.assertEqual(len(list(self.backups.iterdir())), 1)

    def test_external_change_during_backup_aborts_commit(self):
        original = appliance._backup

        def external_change(data):
            original(data)
            self.dns.write_text("nameserver 192.0.2.54\n")

        with patch.object(appliance, "_backup", side_effect=external_change):
            self.assertIn("error", self.apply(NEW))
        self.assertEqual(self.nic.read_text(), PREFIX + STATIC)
        self.assertEqual(self.dns.read_text(), "nameserver 192.0.2.54\n")

    def test_reject_unsupported_layouts(self):
        for stanza in (
            STATIC + "    pre-up example\n",
            STATIC + "iface other inet dhcp\n",
            STATIC + "    address 192.0.2.3/24\n",
            "iface other inet dhcp\n",
            "iface test0 inet manual\n",
            "iface test0 inet dhcp\n    gateway 192.0.2.1\n",
            STATIC + "source /another/file\n",
            STATIC + "# Generated by NetworkManager\n",
        ):
            self.nic.write_text(PREFIX + stanza)
            with self.subTest(stanza=stanza), self.assertRaises(ValueError):
                appliance.inspect_host()
        self.nic.write_text(PREFIX + STATIC)
        for resolver in (
            "search example.org\n",
            RESOLV + "# systemd-resolved\n",
            "nameserver invalid\n",
        ):
            self.dns.write_text(resolver)
            with self.subTest(resolver=resolver), self.assertRaises(ValueError):
                appliance.inspect_host()
        self.dns.write_text(RESOLV)
        (self.extra / "uplink").touch()
        with self.assertRaises(ValueError):
            appliance.inspect_host()
        (self.extra / "uplink").unlink()
        manager = self.root / "run/systemd/netif/state"
        manager.parent.mkdir(parents=True)
        manager.touch()
        with self.assertRaises(ValueError):
            appliance.inspect_host()

    def test_reject_links_permissions_and_other_owners(self):
        for path in self.nic, self.dns:
            original = path.with_suffix(".saved")
            path.rename(original)
            path.symlink_to(original)
            with self.assertRaises(ValueError):
                appliance.inspect_host()
            path.unlink()
            path.hardlink_to(original)
            with self.assertRaises(ValueError):
                appliance.inspect_host()
            path.unlink()
            original.rename(path)
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                appliance.inspect_host()
            path.chmod(0o644)
        with patch.object(appliance, "_OWNER", (os.getuid() + 1, os.getgid())):
            self.assertIn("error", self.apply(NEW))
        self.assertFalse(list(self.backups.iterdir()))

    def test_protocol_rejects_untrusted_data(self):
        valid = {"revision": self.host.revision, "config": asdict(NEW)}
        for invalid in (
            {},
            [],
            {"config": {}, "revision": self.host.revision},
            {**valid, "interface": "other"},
            {**valid, "revision": False},
            {**valid, "config": {**asdict(NEW), "dns1": "192.0.2.2\noptions rotate"}},
            {**valid, "config": {**asdict(NEW), "address": "host.example"}},
            {**valid, "config": {**asdict(NEW), "iface": "another"}},
        ):
            self.assertIn("error", self.request(json.dumps(invalid).encode()))
        for raw in (b"x", b"", b"\xff", b" " * 5000, b"[" * 2000):
            self.assertIn("error", self.request(raw))
        self.assertEqual(appliance.inspect_host(), self.host)
        self.assertFalse(list(self.backups.iterdir()))

    def test_missing_socket_is_not_silent(self):
        with self.assertRaises(ValueError):
            appliance.apply_saved(NEW, self.host.revision)

    def test_lock_contention_cannot_apply_a_partial_update(self):
        with self.dns.open() as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertIn("error", self.apply(NEW))
            with self.assertRaises(ValueError):
                appliance.inspect_host()
        self.assertFalse(list(self.backups.iterdir()))
        self.assertEqual(self.host, appliance.inspect_host())

    def test_reject_alternate_directory_and_writable_parent(self):
        actual = self.nic.parent.with_name("original")
        self.nic.parent.rename(actual)
        self.nic.parent.symlink_to(actual, target_is_directory=True)
        with self.assertRaises(ValueError):
            appliance.inspect_host()
        self.nic.parent.unlink()
        actual.rename(self.nic.parent)
        self.nic.parent.chmod(0o777)
        self.assertIn("error", self.apply(NEW))
        self.assertFalse(list(self.backups.iterdir()))

    def test_reject_malformed_or_truncated_files(self):
        for content in (
            b"# bad encoding \xff\n",
            b"# line continuation \\\n",
            b"# hidden separator\x0b",
            b"# oversized " + b" " * 65536,
        ):
            self.nic.write_bytes(content + (PREFIX + STATIC).encode())
            with self.subTest(length=len(content)), self.assertRaises(ValueError):
                appliance.inspect_host()

    def test_preserve_non_ascii_comments_and_no_trailing_newline(self):
        self.dns.write_text("# Résolveur réseau\nnameserver 198.51.100.2")
        current = appliance.inspect_host()
        self.assertEqual(self.apply(CONFIG, current.revision), {"changed": False})
        self.assertEqual(self.apply(NEW, current.revision), {"changed": True})
        self.assertEqual(self.dns.read_text(), "# Résolveur réseau\n" + NEW.resolv_conf())

    def test_duplicate_json_field_is_rejected(self):
        valid = json.dumps({"config": asdict(NEW), "revision": self.host.revision})
        payload = '{"revision":"ignored",' + valid[1:]
        self.assertIn("error", self.request(payload.encode()))
        self.assertEqual(self.host, appliance.inspect_host())
