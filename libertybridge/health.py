"""Read-only appliance checks shared by the operator console and maintenance CLI."""

import os
import shutil
import sqlite3
import subprocess
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from functools import lru_cache

from . import state


@dataclass(frozen=True, slots=True)
class Health:
    synchronized: bool | None
    free: int | None
    total: int | None
    database: int | None
    archives: int | None
    backups: int | None
    latest: datetime | None

    @staticmethod
    def size(value: int | None) -> str:
        if value is None:
            return "Unknown"
        return state.volume(value) if value else "0 bytes"

    @property
    def clock(self) -> str:
        return {True: "Synchronized", False: "Unsynchronized", None: "Unknown"}[self.synchronized]

    @property
    def low_space(self) -> bool:
        # A fresh backup and a working copy for VACUUM need temporary headroom.
        return self.free is not None and (
            self.free * 10 < self.total or self.free < 2 * (self.database or 0)
        )

    def backup_warning(self, now: datetime) -> str:
        if self.backups is None:
            return "Cannot check local snapshots."
        if self.latest is None:
            return "No local snapshots found."
        if self.latest > now + timedelta(minutes=1):
            return "Snapshot timestamp is in the future. Check the clock."
        if now - self.latest > timedelta(hours=36):
            return "Latest snapshot is over 36 hours old."
        return ""


@lru_cache(maxsize=1)
def _clock(minute: int) -> bool | None:
    """Query local systemd over its system bus at most once per minute per listener."""
    try:
        result = subprocess.run(
            ["/usr/bin/timedatectl", "show", "--property=NTPSynchronized", "--value"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
            timeout=0.3,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return {b"yes": True, b"no": False}.get(result.stdout.strip())


def _backups(directory):
    size, newest = 0, None
    try:
        with os.scandir(directory) as files:
            for entry in files:
                if not fnmatchcase(entry.name, "libertybridge-????-??-??.sqlite3"):
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                info = entry.stat(follow_symlinks=False)
                size += info.st_size
                if info.st_size and (newest is None or info.st_mtime > newest):
                    newest = info.st_mtime
    except FileNotFoundError:
        # An installation without a first backup has no snapshots directory yet.
        return None, 0
    except OSError:
        return None, None
    return datetime.fromtimestamp(newest, UTC) if newest is not None else None, size


def archive_size(db):
    query = "SELECT coalesce(sum(size),0) FROM patrol_archives"
    try:
        if db is not None:
            return db.execute(query).fetchone()[0]
        # Never create a missing database or wait behind a busy writer for diagnostics.
        with closing(
            sqlite3.connect(state.location().as_uri() + "?mode=ro", uri=True, timeout=0)
        ) as reader:
            return reader.execute(query).fetchone()[0]
    except sqlite3.Error:
        return None


def snapshot(db=None) -> Health:
    """Report local file sizes in bytes. Archive ZIPs are part of the database."""
    return inspect_system(archive_size(db))


def inspect_system(archives) -> Health:
    """Run local probes outside the portal's SQLite read transaction."""
    path = state.location()
    try:
        disk = shutil.disk_usage(path.parent)
        free, total = disk.free, disk.total
    except OSError:
        free = total = None
    try:
        database = path.stat().st_size
    except OSError:
        database = None
    latest, backups = _backups(path.parent / "snapshots")
    return Health(
        _clock(int(time.monotonic() // 60)),
        free,
        total,
        database,
        archives,
        backups,
        latest,
    )
