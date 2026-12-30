"""Authenticate a stable release. Also shipped as a standalone Debian bootstrap."""

import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit

REPOSITORY = "mistaboom/LibertyBridge"
RELEASES = f"https://github.com/{REPOSITORY}/releases"
MANIFEST = "libertybridge.json"
BUNDLE = "libertybridge.tar.gz"
INSTALLER = "libertybridge-install.py"
PIN = Path("/etc/libertybridge-updates/release-signing.pub")
CURRENT = Path("/opt/libertybridge/current/libertybridge/__init__.py")
MAX_BYTES = 32 * 1024 * 1024
BOOTSTRAP_KEY = b""  # Replaced at build time for the standalone installer.
SAFE_ENV = {"PATH": "/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}


class ReleaseError(Exception):
    """Only fixed, operator-facing diagnostics cross the service boundary."""


def version_tuple(version):
    if not isinstance(version, str) or not re.fullmatch(
        r"(?:0|[1-9]\d{0,5})(?:\.(?:0|[1-9]\d{0,5})){2}", version, re.ASCII
    ):
        raise ReleaseError("Expected a stable release version.")
    return tuple(map(int, version.split(".")))


def read_version(path):
    match = re.search(r'^__version__ = "([^"]+)"$', path.read_text(), re.MULTILINE)
    if not match:
        raise ReleaseError("Cannot identify the software version.")
    version_tuple(match[1])
    return match[1]


def canonical(fields):
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
        "ascii"
    )


def verify(raw, public_key):
    """Authenticate the complete description before using a version, digest or length."""
    try:
        envelope = json.loads(raw)
        fields = envelope["release"]
        signature = base64.b64decode(envelope["signature"], validate=True)
        if not isinstance(fields, dict) or len(signature) != 64 or len(raw) > 4096:
            raise ValueError
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "key").write_bytes(public_key)
            (directory / "data").write_bytes(canonical(fields))
            (directory / "sig").write_bytes(signature)
            subprocess.run(
                [
                    "/usr/bin/openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    "key",
                    "-rawin",
                    "-in",
                    "data",
                    "-sigfile",
                    "sig",
                ],
                cwd=tmp,
                check=True,
                timeout=10,
                env=SAFE_ENV,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        if (
            fields["format"] != 1
            or fields["repository"] != REPOSITORY
            or not re.fullmatch("[a-f0-9]{64}", fields["sha256"])
            or not re.fullmatch("[a-f0-9]{40}", fields["commit"])
            or type(fields["size"]) is not int
            or not 0 < fields["size"] <= MAX_BYTES
        ):
            raise ValueError
        version_tuple(fields["version"])
        return fields
    except (ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError) as exc:
        raise ReleaseError("Could not verify the signed release information.") from exc


class _GitHubOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urlsplit(newurl)
        if parts.scheme != "https" or parts.netloc not in (
            "github.com",
            "release-assets.githubusercontent.com",
            "objects.githubusercontent.com",
        ):
            raise ReleaseError("Refused an unexpected download destination.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, limit):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), _GitHubOnly())
    deadline = time.monotonic() + 180
    try:
        with client.open(url, timeout=30) as response:
            if response.status != 200:
                raise ReleaseError("Unexpected response from GitHub.")
            data = bytearray()
            while chunk := response.read1(min(65536, limit + 1 - len(data))):
                data.extend(chunk)
                if len(data) > limit or time.monotonic() > deadline:
                    raise ReleaseError("Release download exceeded the safety limits.")
            return bytes(data)
    except (OSError, HTTPException, ValueError) as exc:
        raise ReleaseError(
            "Unable to download the release. Check connectivity, clock and TLS."
        ) from exc


def asset(filename, limit, version="", offline=None):
    if offline is not None:
        with (offline / filename).open("rb") as source:
            data = source.read(limit + 1)
            if len(data) > limit:
                raise ReleaseError("The local release file exceeds its size limit.")
            return data
    route = f"download/v{version}" if version else "latest/download"
    return download(f"{RELEASES}/{route}/{filename}", limit)


def latest(key, offline=None):
    return verify(asset(MANIFEST, 4096, offline=offline), key)


def stage(directory, info, key, offline=None):
    """Extract regular files only, into a fresh private directory, after authentication."""
    payload = asset(BUNDLE, info["size"], info["version"], offline)
    if len(payload) != info["size"] or hashlib.sha256(payload).hexdigest() != info["sha256"]:
        raise ReleaseError("Release download incomplete or damaged. No files were installed.")
    total = 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        for index, item in enumerate(archive):
            parts = item.name.split("/")
            total += item.size
            if (
                not item.isreg()
                or index >= 2048
                or total > 128 * 1024**2
                or len(parts) < 2
                or parts[0] not in ("libertybridge", "deploy")
                or not all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", p) for p in parts)
            ):
                raise ReleaseError("Unsafe file in the release package.")
            destination = directory / item.name
            destination.parent.mkdir(exist_ok=True, parents=True)
            with archive.extractfile(item) as source, destination.open("xb") as target:
                shutil.copyfileobj(source, target)
            destination.chmod(0o755 if item.mode & 0o111 else 0o644)
    if (
        read_version(directory / "libertybridge/__init__.py") != info["version"]
        or (directory / "deploy/release-signing.pub").read_bytes() != key
    ):
        raise ReleaseError("The package version or verification key does not match.")


def require_newer(info):
    if CURRENT.exists() and version_tuple(info["version"]) <= version_tuple(read_version(CURRENT)):
        raise ReleaseError("Only a newer stable release can be installed.")


def preflight():
    if (
        os.uname().sysname != "Linux"
        or Path("/etc/debian_version").read_text().split(".")[0] != "13"
    ):
        raise ReleaseError("This release requires Debian 13.")
    db = Path("/var/lib/libertybridge/libertybridge.sqlite3")
    if any(
        shutil.disk_usage(path).free < 128 * 1024**2
        for path in ("/var/tmp", "/opt" if Path("/opt").exists() else "/")
    ):
        raise ReleaseError("Free disk space before installing the release.")
    if db.exists() and shutil.disk_usage(db.parent).free < 2 * db.stat().st_size + 64 * 1024**2:
        raise ReleaseError("Free disk space for a database backup before installing.")


def bootstrap():
    parser = argparse.ArgumentParser(
        description="Install the latest verified LibertyBridge release."
    )
    parser.add_argument(
        "--offline", type=Path, help="directory holding the signed manifest and archive"
    )
    args = parser.parse_args()
    if os.geteuid() != 0 or not BOOTSTRAP_KEY:
        raise ReleaseError("Run the published installer with sudo on the appliance.")
    os.umask(0o077)
    preflight()
    key = PIN.read_bytes() if PIN.exists() else BOOTSTRAP_KEY
    info = latest(key, args.offline)
    require_newer(info)
    print("Verified LibertyBridge", info["version"], flush=True)
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp:
        stage(Path(tmp), info, key, args.offline)
        require_newer(info)
        subprocess.run(["/bin/bash", "deploy/setup.sh"], cwd=tmp, env=SAFE_ENV, check=True)


if __name__ == "__main__":
    try:
        bootstrap()
    except ReleaseError as error:
        raise SystemExit(str(error)) from None
    except (OSError, EOFError, tarfile.TarError, subprocess.SubprocessError):
        raise SystemExit(
            "Installation failed. Check prerequisites, backup and service status."
        ) from None
