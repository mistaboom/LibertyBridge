"""Disposable appliance state for tests that use the real SQLite schema."""

import os
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import state


def fresh_state(test):
    """Register cleanup on the test so even a failed setUp restores the environment."""
    directory = test.enterContext(TemporaryDirectory())
    test.enterContext(patch.dict(os.environ, LIBERTYBRIDGE_DATA=directory))
    state.init()


def writable_database(test):
    """Close the writer before removing its temporary data directory."""
    fresh_state(test)
    return test.enterContext(state.database(write=True))
