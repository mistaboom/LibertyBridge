"""Production signing and offline verification with ephemeral keys."""

import hashlib
import io
import json
import subprocess
import tarfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from libertybridge import release
from tools import build_release as build


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.key = subprocess.check_output(["openssl", "genpkey", "-algorithm", "ed25519"])
        self.public = subprocess.check_output(["openssl", "pkey", "-pubout"], input=self.key)
        self.members = {
            "deploy/release-signing.pub": self.public,
            "deploy/setup.sh": b"#!/bin/bash\nexit 0\n",
            "libertybridge/__init__.py": b'__version__ = "1.2.3"\n',
            "deploy/lan.env": b"",
            "local/settings.json": b"{}",
            "libertybridge/static/private.json": b"{}",
            "libertybridge/libertybridge.sqlite3": b"",
        }
        for name, data in self.members.items():
            dest = self.root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        self.payload = build.bundle(self.root, self.members)
        self.info = dict(
            format=1,
            repository=release.REPOSITORY,
            version="1.2.3",
            commit="a" * 40,
            size=len(self.payload),
            sha256=hashlib.sha256(self.payload).hexdigest(),
        )
        self.manifest = build.sign(self.info, self.key)
        (self.root / release.MANIFEST).write_bytes(self.manifest)
        (self.root / release.BUNDLE).write_bytes(self.payload)
        self.stage = self.root / "stage"

    def test_reproducible_and_filters_local_files(self):
        self.assertEqual(self.payload, build.bundle(self.root, reversed(self.members)))
        info = release.latest(self.public, self.root)
        release.stage(self.stage, info, self.public, self.root)
        names = {str(p.relative_to(self.stage)) for p in self.stage.rglob("*") if p.is_file()}
        self.assertEqual(
            names, {"deploy/setup.sh", "deploy/release-signing.pub", "libertybridge/__init__.py"}
        )
        self.assertTrue((self.stage / "deploy/setup.sh").stat().st_mode & 0o100)

    def test_signature_binds_length_version_source_and_digest(self):
        for field, value in (
            ("version", "1.2.4"),
            ("size", 3),
            ("sha256", "0" * 64),
            ("repository", "someone/else"),
            ("commit", "b" * 40),
        ):
            with self.subTest(field=field), self.assertRaises(release.ReleaseError):
                data = json.loads(self.manifest)
                data["release"][field] = value
                release.verify(release.canonical(data), self.public)
        with self.assertRaises(release.ReleaseError):
            release.verify(self.manifest, b"not a verification key")
        for bad in ("../path", "01.1.1", "1.0.0-rc1", "1.0", "1.2.3\n", 100):
            with self.subTest(bad=bad), self.assertRaises(release.ReleaseError):
                release.verify(build.sign(dict(self.info, version=bad), self.key), self.public)

    def test_truncated_or_tampered_archive_never_extracts(self):
        for data in (self.payload[:-1], self.payload + b"x", b"x" + self.payload[1:]):
            (self.root / release.BUNDLE).write_bytes(data)
            with self.assertRaises(release.ReleaseError):
                release.stage(self.stage, self.info, self.public, self.root)
            self.assertFalse(self.stage.exists())

    def test_unsafe_members_rejected_even_with_correct_digest(self):
        for name, kind in (
            ("../escape", tarfile.REGTYPE),
            ("deploy/../escape", tarfile.REGTYPE),
            ("deploy/run", tarfile.SYMTYPE),
            ("libertybridge/link", tarfile.LNKTYPE),
        ):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
                item = tarfile.TarInfo(name)
                item.type = kind
                tar.addfile(item)
            data = buffer.getvalue()
            (self.root / release.BUNDLE).write_bytes(data)
            info = dict(self.info, size=len(data), sha256=hashlib.sha256(data).hexdigest())
            with self.assertRaises(release.ReleaseError):
                release.stage(self.stage, info, self.public, self.root)
            self.assertFalse((self.root / "escape").exists())

    def test_numerical_version_comparison_and_no_downgrade(self):
        with patch.object(release, "CURRENT", self.root / "libertybridge/__init__.py"):
            release.require_newer(dict(version="1.10.0"))
            for version in ("1.2.3", "1.1.10", "0.99.99"):
                with self.assertRaises(release.ReleaseError):
                    release.require_newer(dict(version=version))

    def test_redirect_rejects_other_origins_and_tls_downgrade(self):
        for url in (
            "http://github.com/test",
            "https://github.com.example.test/test",
            "file:///tmp/data",
        ):
            with self.assertRaises(release.ReleaseError):
                release._GitHubOnly().redirect_request(None, None, 302, "", {}, url)
