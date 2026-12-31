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
from tools import build_packet_reader as reader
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
            reader.EXTENSION: b"stale developer build",
            **{path: b"unreviewed" for path in reader.PACKAGED.values()},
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

    def test_only_both_generated_readers_are_signed_and_staged(self):
        source = self.root / reader.SOURCE
        source.parent.mkdir()
        source.write_bytes(b"local copy")
        names = ["deploy/release-signing.pub", "libertybridge/__init__.py", reader.SOURCE]
        paths = "\0".join(names).encode()
        compiled = {"amd64": b"\x7fELF\x00x86", "arm64": b"\x7fELF\x00arm"}
        with (
            patch.object(build, "ROOT", self.root),
            patch.object(build.check_public, "git", side_effect=[b"", paths, b"reviewed"]) as git,
            patch.object(reader, "release_readers", return_value=compiled) as compile_readers,
        ):
            payload = build.product_payload(signed=True, cross_root=self.root)
        git.assert_called_with("cat-file", "blob", f"HEAD:{reader.SOURCE}")
        compile_readers.assert_called_once_with(b"reviewed", self.root)
        (self.root / release.BUNDLE).write_bytes(payload)
        info = dict(self.info, size=len(payload), sha256=hashlib.sha256(payload).hexdigest())
        verified = release.verify(build.sign(info, self.key), self.public)
        release.stage(self.stage, verified, self.public, self.root)
        for arch, data in compiled.items():
            path = self.stage / reader.PACKAGED[arch]
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertFalse((self.stage / reader.EXTENSION).exists())
        self.assertFalse((self.stage / reader.SOURCE).exists())

    def test_signed_releases_require_both_architectures(self):
        for root in (None, self.root):
            with (
                self.subTest(cross_root=root),
                patch.object(build, "ROOT", self.root),
                patch.object(
                    build.check_public, "git", side_effect=[b"", reader.SOURCE.encode(), b"source"]
                ),
                patch.object(reader, "release_readers", return_value={"amd64": b"one"}),
                self.assertRaisesRegex(ValueError, "architecture"),
            ):
                build.product_payload(signed=True, cross_root=root)

    def test_reject_missing_or_binary_source_and_tracked_object_before_build(self):
        for paths in (
            [],
            [reader.SOURCE],
            [reader.SOURCE, reader.EXTENSION],
            [reader.SOURCE, reader.PACKAGED["arm64"]],
        ):
            with (
                self.subTest(paths=paths),
                patch.object(build, "ROOT", self.root),
                patch.object(
                    build.check_public, "git", side_effect=[b"", "\0".join(paths).encode(), b"\0"]
                ),
                patch.object(reader, "release_readers") as compile_readers,
                self.assertRaises(ValueError),
            ):
                build.product_payload(signed=True, cross_root=self.root)
            compile_readers.assert_not_called()

    def test_preview_and_unsupported_builds_can_omit_native_reader(self):
        with (
            patch.object(reader.sys, "platform", "linux"),
            patch.object(reader.platform, "machine", return_value="x86_64"),
            patch.object(reader.shutil, "which", return_value=None),
        ):
            self.assertIsNone(reader.compile_reader(b"", required=False))
            with self.assertRaisesRegex(ValueError, "development headers"):
                reader.compile_reader(b"", required=True)
        with patch.object(reader.platform, "machine", return_value="armv7l"):
            self.assertIsNone(reader.compile_reader(b"", required=True))

    def test_cross_compiler_and_emulator_match_the_other_architecture(self):
        for host, other in (("amd64", "arm64"), ("arm64", "amd64")):
            with (
                self.subTest(host=host),
                patch.object(reader.sys, "platform", "linux"),
                patch.object(reader.platform, "machine", return_value=reader.MACHINES[host]),
                patch.object(reader, "_compile", return_value=b"cross") as cross,
                patch.object(reader, "compile_reader", return_value=b"native"),
            ):
                self.assertEqual(reader.host_arch(), host)
                self.assertEqual(reader.release_readers(b"source"), {host: b"native"})
                self.assertEqual(
                    reader.release_readers(b"source", self.root),
                    {host: b"native", other: b"cross"},
                )
                data, cc, headers, runner = cross.call_args.args
                self.assertEqual(data, b"source")
                self.assertEqual(cc, f"{reader.MACHINES[other]}-linux-gnu-gcc")
                self.assertIn(self.root / "usr/include", headers)
                self.assertEqual(runner[:3], [f"qemu-{reader.MACHINES[other]}", "-L", self.root])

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
