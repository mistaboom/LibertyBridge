"""Unprivileged client for the appliance's fixed update operations."""

import fcntl
import json
import socket
from pathlib import Path

SOCKET = Path("/run/libertybridge-update.sock")
DIRECTORY = Path("/var/lib/libertybridge-updates")
STATUS = DIRECTORY / "status.json"
LOCK = DIRECTORY / "job.lock"
BUSY = ("checking", "installing")
UNAVAILABLE = "Software updates are unavailable. Check the appliance update service."


def snapshot(phase, message="", version="", size=0, notes_url=""):
    return {
        "phase": phase,
        "message": message,
        "version": version,
        "size": size,
        "notes_url": notes_url,
    }


def _read_status():
    return snapshot(**json.loads(STATUS.read_bytes()))


def status():
    """Read a root-owned snapshot even while the web portal is restarting."""
    if not SOCKET.is_socket():
        return snapshot("disabled", UNAVAILABLE)
    try:
        try:
            data = _read_status()
        except FileNotFoundError:
            return snapshot("idle")
        if data["phase"] not in BUSY:
            return data
        with LOCK.open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return data
            # The worker may have published its final status and released
            # the lock between our first read and this successful lock.
            final = _read_status()
            if final["phase"] not in BUSY:
                return final
    except FileNotFoundError:
        pass  # A busy snapshot without its lock cannot confirm a running job.
    except (OSError, ValueError, KeyError, TypeError):
        return snapshot("failed", "Unable to read update status. Check again.")
    return snapshot(
        "failed", "Maintenance was interrupted. Check appliance health and internet mode."
    )


def request(action, version="", mode=""):
    """The service acknowledges the request before doing any network or installation work."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        try:
            connection.settimeout(4)
            connection.connect(str(SOCKET))
            connection.sendall(json.dumps([action, version, mode]).encode("ascii"))
            connection.shutdown(socket.SHUT_WR)
            with connection.makefile("rb") as reply:
                result = reply.read(512)
        except OSError as exc:
            raise ValueError(UNAVAILABLE) from exc
    if result == b"busy":
        raise ValueError("Another update operation is running. Check its status first.")
    if result != b"ok":
        raise ValueError("Check for updates again before installing.")
