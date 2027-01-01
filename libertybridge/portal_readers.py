"""Reuse SQLite's parsed schema and statements across read-only portal requests."""

import sqlite3
from contextlib import contextmanager
from queue import Empty, LifoQueue

from . import state


class PortalReaders:
    """One exclusive connection per worker admitted by the portal's reader limit.

    Ownership starts and ends inside the synchronous worker, including when the
    HTTP request is cancelled. Never cache sessions, results or transactions.
    """

    def __init__(self):
        self.idle = LifoQueue()

    def close(self):
        while True:
            try:
                _, db = self.idle.get_nowait()
            except Empty:
                return
            db.close()

    @contextmanager
    def snapshot(self):
        path = state.location()
        stat = path.stat()
        identity = path, stat.st_dev, stat.st_ino
        try:
            previous, db = self.idle.get_nowait()
        except Empty:
            db = None
        else:
            if previous != identity:
                db.close()
                db = None
        if db is None:
            db = sqlite3.connect(
                path.as_uri() + "?mode=ro",
                uri=True,
                timeout=state.LOCK_SECONDS,
                check_same_thread=False,
            )
            db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            yield db
            db.rollback()
        except BaseException:
            db.close()
            raise
        else:
            self.idle.put((identity, db))
