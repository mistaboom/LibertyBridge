"""One systemd socket request, with a lock held across download and installation."""

import fcntl
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path

from . import __version__, release, updates

LAN = Path("/etc/libertybridge-crew")
REVIEW = "Check the installed version, portal and internet mode before retrying."


def record(*args):
    with tempfile.NamedTemporaryFile(dir=updates.DIRECTORY, delete=False) as stream:
        try:
            stream.write(release.canonical(updates.snapshot(*args)))
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
            os.replace(stream.name, updates.STATUS)
        finally:
            Path(stream.name).unlink(missing_ok=True)


def health(connection, version, mode):
    try:
        connection.request("GET", "/health")
        response = connection.getresponse()
        data = json.loads(response.read(4096))
        return (
            response.status == 200
            and data["status"] == "ok"
            and data["version"] == version
            and data["mode"] == mode
            and data["enforcement"] is (mode == "quota")
        )
    finally:
        connection.close()


def verify_portals(version, mode):
    """Allow time for PartOf services and the LAN TLS listener to come back."""
    for _ in range(12):
        try:
            if health(HTTPConnection("127.0.0.1", 8787, timeout=2), version, mode):
                if not (LAN / "lan.env").exists():
                    return
                current = LAN / "current"
                host = (current / "portal.env").read_text().strip().removeprefix("LB_CREW_HOST=")
                address = str(ipaddress.IPv4Address(host))
                context = ssl.create_default_context(cafile=current / "root.crt")
                if health(HTTPSConnection(address, context=context, timeout=2), version, mode):
                    return
        except (OSError, HTTPException, ValueError, KeyError, TypeError):
            pass
        time.sleep(1)
    raise release.ReleaseError("Could not confirm portal health after installation. " + REVIEW)


def perform(action, version, mode):
    key = release.PIN.read_bytes()
    info = release.latest(key)
    target = info["version"]
    if action == "check":
        if release.version_tuple(target) <= release.version_tuple(__version__):
            record("current", "No newer stable release is available.")
        else:
            record(
                "available",
                "A verified release is available.",
                target,
                info["size"],
                f"{release.RELEASES}/tag/v{target}",
            )
        return
    if target != version:
        raise release.ReleaseError("The available version changed. Check for updates again.")
    release.preflight()
    release.require_newer(info)
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        release.stage(Path(tmp), info, key)
        release.require_newer(info)
        record("installing", "Applying the update. The portal is restarting.", target)
        result = subprocess.run(
            ["/bin/bash", "deploy/apply-release.sh"],
            cwd=tmp,
            env={**release.SAFE_ENV, "LB_EXPECTED_MODE": mode},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
        if result.returncode:
            raise release.ReleaseError("The installer stopped. " + REVIEW)
    try:
        verify_portals(target, mode)
    except release.ReleaseError as exc:
        record("unverified", str(exc), target)
        return
    record("installed", f"Installed version {target}. Portal and internet mode verified.", target)


def accept(request):
    if request == ["check", "", ""]:
        return True
    if not (
        isinstance(request, list)
        and len(request) == 3
        and request[0] == "install"
        and request[2] in ("monitor", "quota", "preview")
    ):
        return False
    try:
        release.version_tuple(request[1])
        advertised = json.loads(updates.STATUS.read_bytes())
        return advertised["phase"] == "available" and advertised["version"] == request[1]
    except (release.ReleaseError, OSError, ValueError, TypeError, KeyError):
        return False


def serve(connection):
    connection.settimeout(4)
    try:
        with connection.makefile("rb") as stream:
            raw = stream.read(128)
        request = json.loads(raw) if len(raw) < 128 else None
    except (ValueError, OSError):
        return
    with updates.LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            connection.sendall(b"busy")
            return
        os.fchmod(lock.fileno(), 0o644)
        if not accept(request):
            connection.sendall(b"invalid")
            return
        if request[0] == "check":
            failure = "check_failed"
            record("checking", "Checking GitHub for a signed stable release…")
        else:
            failure = "failed"
            record("installing", "Downloading and verifying the release…", request[1])
        try:
            connection.sendall(b"ok")
            connection.shutdown(socket.SHUT_WR)
            perform(*request)
        except release.ReleaseError as exc:
            record(failure, str(exc))
        except Exception as exc:
            # Do not expose paths, signed redirect URLs or host details to the portal or journal.
            record(failure, "Software maintenance could not finish. " + REVIEW)
            raise SystemExit(f"Software maintenance failed ({type(exc).__name__}).") from None


if __name__ == "__main__":
    with socket.socket(fileno=0) as client:
        serve(client)
