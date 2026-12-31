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
STATUS_UNAVAILABLE = "Update status is temporarily unavailable."


def snapshot(phase, message="", version="", size=0, notes_url=""):
    return {
        "phase": phase,
        "message": message,
        "version": version,
        "size": size,
        "notes_url": notes_url,
    }


def _read_status():
    try:
        data = snapshot(**json.loads(STATUS.read_bytes()))
    except FileNotFoundError:
        raise
    except (OSError, ValueError, TypeError):
        return None
    if type(data["size"]) is not int or not all(
        isinstance(data[key], str) for key in ("phase", "message", "version", "notes_url")
    ):
        return None
    return data


def status():
    """Read a root-owned snapshot even while the web portal is restarting."""
    try:
        if not SOCKET.is_socket():
            return snapshot("disabled", UNAVAILABLE)
        data = _read_status()
    except FileNotFoundError:
        return snapshot("idle")
    except OSError:
        return snapshot("unavailable", STATUS_UNAVAILABLE)
    if data and data["phase"] not in BUSY:
        return data
    try:
        with LOCK.open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return data or snapshot("unavailable", STATUS_UNAVAILABLE)
            # The worker may have published its final status and released
            # the lock between our first read and this successful lock.
            data = _read_status()
            if data and data["phase"] not in BUSY:
                return data
    except FileNotFoundError:
        pass  # A busy snapshot without its lock cannot confirm a running job.
    except OSError:
        return snapshot("unavailable", STATUS_UNAVAILABLE)
    if not data:
        # No worker can repair this record. Allow an operator to request a fresh check.
        return snapshot(
            "unknown",
            "Couldn’t read the last result. Verify the version and internet mode before checking again.",
        )
    return snapshot(
        "interrupted",
        "Check the installed version, appliance health and internet mode before retrying.",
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
