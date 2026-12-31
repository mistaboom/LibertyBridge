"""Exercise the updater's real Unix protocol and file locks without host changes."""

import fcntl
import json
import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import Mock, patch

from libertybridge import release, updates
from libertybridge import update_service as service

TARGET = "1.10.0"
INFO = {"version": TARGET, "size": 1024}


def portal(**changes):
    connection = Mock()
    response = connection.getresponse.return_value
    response.status = 200
    body = {"version": TARGET, "mode": "quota", "enforcement": True, "status": "ok"}
    response.read.return_value = json.dumps(body | changes).encode()
    return connection


class UpdateServiceTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(
            patch.multiple(
                updates,
                DIRECTORY=root,
                STATUS=root / "status",
                LOCK=root / "lock",
                SOCKET=root / "sock",
            )
        )
        self.enterContext(patch.multiple(service, LAN=root / "lan", __version__="1.9.0"))
        self.enterContext(patch.multiple(release, PIN=root / "pin", CURRENT=root / "version"))
        release.PIN.write_bytes(b"verification marker")
        release.CURRENT.write_text(f'__version__ = "{service.__version__}"')
        self.latest = self.enterContext(patch.object(release, "latest", return_value=INFO))
        self.enterContext(patch.object(release, "preflight"))
        self.stage = self.enterContext(patch.object(release, "stage"))
        self.run_script = self.enterContext(patch.object(service.subprocess, "run"))
        self.run_script.return_value.returncode = 0
        self.local = self.enterContext(
            patch.object(service, "HTTPConnection", return_value=portal())
        )
        self.tls = self.enterContext(
            patch.object(service, "HTTPSConnection", return_value=portal())
        )
        self.enterContext(patch.object(service.time, "sleep"))
        self.listener = self.enterContext(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        self.listener.bind(str(updates.SOCKET))
        self.listener.listen()
        self.listener.settimeout(4)
        self.workers = self.enterContext(ThreadPoolExecutor(max_workers=2))

    def serve_once(self):
        client, _ = self.listener.accept()
        with client:
            service.serve(client)

    def exchange(self, *args):
        worker = self.workers.submit(self.serve_once)
        try:
            updates.request(*args)
        finally:
            worker.result(timeout=5)
        return updates.status()

    def test_ack_before_download_and_exclusive_lock_until_finished(self):
        proceed = Event()

        def download(key):
            self.assertEqual(key, release.PIN.read_bytes())
            self.assertTrue(proceed.wait(5))
            return INFO

        self.latest.side_effect = download
        worker = self.workers.submit(self.serve_once)
        try:
            updates.request("check")
            self.assertEqual(updates.status()["phase"], "checking")
            with self.assertRaisesRegex(ValueError, "operation is running"):
                self.exchange("check")
        finally:
            proceed.set()
            worker.result(timeout=5)
        offered = updates.status()
        self.assertEqual(offered["phase"], "available")
        self.assertEqual(offered["size"], INFO["size"])
        self.assertEqual(offered["notes_url"], f"{release.RELEASES}/tag/v{TARGET}")
        self.assertEqual(updates.STATUS.stat().st_mode & 0o777, 0o644)
        self.assertEqual(updates.LOCK.stat().st_mode & 0o777, 0o644)
        self.stage.assert_not_called()

    def test_status_read_problems_do_not_report_a_failed_install(self):
        for raw in ("{", "[]", '{"phase":null}', '{"phase":"available","size":"invalid"}'):
            with self.subTest(raw=raw):
                updates.STATUS.write_text(raw)
                self.assertEqual(updates.status()["phase"], "unknown")
        with patch.object(Path, "read_bytes", side_effect=PermissionError):
            self.assertEqual(updates.status()["phase"], "unknown")
        with updates.LOCK.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(updates.status()["phase"], "unavailable")
        self.assertEqual(updates.status()["phase"], "unknown")
        self.assertEqual(self.exchange("check")["phase"], "available")
        service.record("installing", "Applying release.", TARGET)
        with patch.object(fcntl, "flock", side_effect=PermissionError):
            self.assertEqual(updates.status()["phase"], "unavailable")

    def test_idle_interrupted_and_absent_service(self):
        self.assertEqual(updates.status()["phase"], "idle")
        with updates.LOCK.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            service.record("installing", "Applying release.", TARGET)
            self.assertEqual(updates.status()["phase"], "installing")
        self.assertEqual(updates.status()["phase"], "interrupted")
        updates.LOCK.unlink()
        self.assertEqual(updates.status()["phase"], "interrupted")
        updates.SOCKET.unlink()
        self.assertEqual(updates.status()["phase"], "disabled")
        with self.assertRaisesRegex(ValueError, "unavailable"):
            updates.request("check")

    def test_final_status_wins_when_worker_finishes_between_read_and_lock(self):
        updates.LOCK.touch()
        service.record("checking")
        flock = fcntl.flock

        def finish_then_lock(fd, flags):
            service.record("available", "", TARGET)
            flock(fd, flags)

        with patch.object(fcntl, "flock", side_effect=finish_then_lock):
            result = updates.status()
        self.assertEqual((result["phase"], result["version"]), ("available", TARGET))

    def test_only_fixed_commands_and_the_advertised_version_are_accepted(self):
        self.assertFalse(service.accept(["install", TARGET, "preview"]))
        service.record("available", "", TARGET)
        for mode in ("preview", "monitor", "quota"):
            self.assertTrue(service.accept(["install", TARGET, mode]))
        for invalid in (
            None,
            {},
            [],
            ["install"],
            ["check", TARGET, ""],
            ["check", "", "quota"],
            ["run", "", ""],
            ["install", TARGET, "block"],
            ["install", TARGET, "unknown"],
            ["install", "2.0.0", "quota"],
            ["install", TARGET, "quota", "extra"],
        ):
            with self.subTest(request=invalid):
                self.assertFalse(service.accept(invalid))
        with self.assertRaisesRegex(ValueError, "Check for updates"):
            self.exchange("install", TARGET, "block")
        self.latest.assert_not_called()
        self.run_script.assert_not_called()

    def test_failed_check_is_distinct_from_a_failed_install(self):
        self.latest.side_effect = release.ReleaseError("No release available.")
        result = self.exchange("check")
        self.assertEqual(result["phase"], "check_failed")
        self.assertIn("No release available.", result["message"])
        self.run_script.assert_not_called()

    def test_no_upgrade_or_changed_release(self):
        for version in ("1.8.9", service.__version__):
            self.latest.return_value = INFO | {"version": version}
            self.assertEqual(self.exchange("check")["phase"], "current")
        service.record("available", "", TARGET)
        self.latest.return_value = INFO | {"version": "2.0.0"}
        result = self.exchange("install", TARGET, "monitor")
        self.assertEqual(result["phase"], "failed")
        self.assertIn("changed", result["message"])
        self.stage.assert_not_called()
        self.run_script.assert_not_called()

    def test_another_install_finished_while_downloading(self):
        self.exchange("check")
        self.stage.side_effect = lambda *_: release.CURRENT.write_text(f'__version__ = "{TARGET}"')
        self.assertEqual(self.exchange("install", TARGET, "preview")["phase"], "failed")
        self.stage.assert_called_once()
        self.run_script.assert_not_called()

    def configure_lan(self):
        current = service.LAN / "current"
        current.mkdir(parents=True)
        (service.LAN / "lan.env").touch()
        (current / "portal.env").write_text("LB_CREW_HOST=192.0.2.10\n")
        return current

    def test_install_uses_verified_stage_confirmed_mode_and_both_listeners(self):
        current = self.configure_lan()
        self.exchange("check")

        def applying(*args, **kwargs):
            progress = updates.status()
            self.assertEqual(progress["phase"], "installing")
            self.assertIn("The portal is restarting", progress["message"])
            return Mock(returncode=0)

        self.run_script.side_effect = applying
        with patch.object(service.ssl, "create_default_context") as trust:
            result = self.exchange("install", TARGET, "quota")
        self.assertEqual((result["phase"], result["version"]), ("installed", TARGET))
        (command,) = self.run_script.call_args.args
        options = self.run_script.call_args.kwargs
        self.assertEqual(command, ["/bin/bash", "deploy/apply-release.sh"])
        self.assertEqual(options["env"], release.SAFE_ENV | {"LB_EXPECTED_MODE": "quota"})
        stage = Path(options["cwd"])
        self.stage.assert_called_once_with(stage, INFO, release.PIN.read_bytes())
        self.assertFalse(stage.exists())
        self.local.return_value.request.assert_called_once_with("GET", "/health")
        trust.assert_called_once_with(cafile=current / "root.crt")
        self.tls.assert_called_once_with("192.0.2.10", context=trust.return_value, timeout=2)
        self.tls.return_value.close.assert_called_once()
        with self.assertRaises(ValueError):
            self.exchange("install", TARGET, "quota")
        self.run_script.assert_called_once()

    def test_local_success_cannot_replace_a_failed_https_check(self):
        self.configure_lan()
        self.tls.return_value.request.side_effect = service.ssl.SSLCertVerificationError()
        with (
            patch.object(service.ssl, "create_default_context"),
            self.assertRaises(release.ReleaseError),
        ):
            service.verify_portals(TARGET, "quota")
        self.assertGreater(self.tls.call_count, 1)
        self.assertEqual(self.tls.return_value.close.call_count, self.tls.call_count)
        for request in self.local.call_args_list:
            self.assertEqual(request.args, ("127.0.0.1", 8787))

    def test_failed_install_or_unconfirmed_health_never_reports_success(self):
        self.exchange("check")
        self.run_script.return_value.returncode = 1
        self.assertEqual(self.exchange("install", TARGET, "quota")["phase"], "failed")
        self.local.assert_not_called()
        self.run_script.return_value.returncode = 0
        self.local.return_value = portal(status="degraded")
        self.exchange("check")
        result = self.exchange("install", TARGET, "quota")
        self.assertEqual(result["phase"], "unverified")
        self.assertIn("portal health", result["message"])
        self.assertGreater(self.local.call_count, 1)

    def test_health_rejects_mismatched_version_mode_enforcement_and_http_status(self):
        for change in ({"version": "1.9.0"}, {"mode": "block"}, {"enforcement": False}, {}):
            connection = portal(**change)
            if not change:
                connection.getresponse.return_value.status = 503
            self.assertFalse(service.health(connection, TARGET, "quota"))
            connection.close.assert_called_once()
        for mode in ("monitor", "preview"):
            self.assertTrue(service.health(portal(mode=mode, enforcement=False), TARGET, mode))

    def test_unexpected_errors_do_not_publish_diagnostics(self):
        detail = "internal-only diagnostic"
        self.latest.side_effect = OSError(detail)
        with self.assertRaises(SystemExit) as stopped:
            self.exchange("check")
        self.assertEqual(updates.status()["phase"], "check_failed")
        self.assertNotIn(detail, updates.STATUS.read_text())
        self.assertNotIn(detail, str(stopped.exception))
