"""Small atomic exchanges between separately sandboxed workers."""

import os
import stat
import tempfile
from pathlib import Path


def publish(path, blob, *, mode=0o640):
    """Publish a complete replacement on the same filesystem."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(blob)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.fsync(tmp.fileno())
            tmp.close()
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read(path, limit):
    """Refuse links, blocking pipes, devices and oversized worker output."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected regular worker file.")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Worker file too large.")
    return data
