"""Use only synthetic content and disposable Git object databases."""

import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tools import check_public

ROOT = Path(__file__).resolve().parents[1]
HOOKS = ROOT / ".githooks"
ZERO = "0" * 40


class PublicContentTests(unittest.TestCase):
    def test_rejects_operational_files_even_when_forced_into_git(self):
        for path in (
            "local/target",
            "etc/.env.production",
            "tools/local-known-hosts",
            "settings.json",
            "host/config.local.toml",
            "backup.sqlite3-wal",
            "session.DB",
            "private/id_ed25519",
            "gateway.key",
            "site.crt",
            "crew.sql",
            "export.zip",
            "secrets/key",
            "lan.env",
        ):
            with self.subTest(path=path):
                self.assertIsNotNone(check_public.inspect_file(path, b""))
        self.assertIsNotNone(check_public.inspect_file("notes", b"SQLite format 3\0"))
        self.assertIsNotNone(check_public.inspect_file("notes", b"\xff"))

    def test_rejects_credentials_even_inside_tests(self):
        for data in (
            b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----",
            b"ghp_" + b"x" * 36,
            b"admin_password" + b' = "synthetic-marker"',
            b"Authorization: " + b"Bearer " + b"x" * 16,
            b"https://user:" + b"marker@host/",
        ):
            with self.subTest(kind=data[:3]):
                self.assertIsNotNone(check_public.inspect_file("tests/example.py", data))

    def test_rejects_site_details_and_changed_defaults(self):
        for data in (
            b"https://10.20.30.42/",
            b"https://bridge." + b"lan/",
            b"enx" + b"1" * 12,
            b":".join([b"10", b"20", b"30", b"40", b"50", b"60"]),
            b'DEFAULT_VESSEL = "Test cutter"',
        ):
            self.assertIsNotNone(check_public.inspect_file("README.md", data))
        self.assertIsNotNone(
            check_public.inspect_file("libertybridge/site.py", b"https://example.org")
        )
        self.assertIsNotNone(
            check_public.inspect_file("libertybridge/ipconfig.py", b'mode = "static"')
        )

    def test_public_key_is_the_only_key_exception(self):
        path = check_public.PUBLIC_KEY
        key = (ROOT / path).read_bytes()
        self.assertIsNone(check_public.inspect_file(path, key))
        self.assertIsNotNone(check_public.inspect_file(path, key + b"unexpected"))
        self.assertIsNotNone(check_public.inspect_file("other.pub", key))

    def test_examples_and_workflows_remain_publishable(self):
        for path, data in (
            ("docs/updates.md", b"https://portal.example.test/"),
            (".github/workflows/release.yml", b"env:\n  SIGNING_KEY: ${{ secrets.SIGNING_KEY }}"),
            ("tests/test_lab.py", b"https://192.168.50.41/"),
            ("docs/example.md", b"https://192.0.2.10/ 00:00:5e:00:53:ab"),
        ):
            self.assertIsNone(check_public.inspect_file(path, data))


@unittest.skipUnless(shutil.which("git"), "Git is needed for hook integration tests")
class GitGuardTests(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(TemporaryDirectory()))
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(
            HOME=str(self.repo),
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_AUTHOR_NAME="Test Author",
            GIT_AUTHOR_EMAIL="author@example.test",
            GIT_COMMITTER_NAME="Test Author",
            GIT_COMMITTER_EMAIL="author@example.test",
        )
        self.git("init", "-q", "--object-format=sha1")
        (self.repo / "tools").mkdir()
        shutil.copy(check_public.__file__, self.repo / "tools")
        self.file = self.repo / "example"
        self.file.write_text("safe")
        self.git("add", "example")

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, env=self.env, text=True
        ).strip()

    def commit(self, parent=None):
        args = ["-p", parent] if parent else []
        return self.git("commit-tree", self.git("write-tree"), *args, "-m", "Synthetic test")

    def run_check(self, action, lines="", *, blocked=False):
        command = (
            ["sh", str(HOOKS / action)]
            if action.startswith("pre-")
            else [sys.executable, "-IB", "tools/check_public.py", action]
        )
        result = subprocess.run(
            command,
            check=False,
            input=lines,
            text=True,
            cwd=self.repo,
            env=self.env,
            capture_output=True,
        )
        self.assertNotIn("private-marker", result.stdout + result.stderr)
        self.assertEqual(result.returncode, int(blocked), result.stderr)
        if blocked:
            self.assertIn("Public check", result.stderr)

    def test_staged_content_and_committed_tree_are_independent(self):
        safe = self.commit()
        self.file.write_text("password" + "=private-marker")
        self.run_check("pre-commit")
        self.git("add", "example")
        self.file.write_text("safe")
        self.run_check("pre-commit", blocked=True)
        self.run_check(safe)
        self.run_check(self.commit(safe), blocked=True)

    def test_new_branch_and_tag_cannot_hide_a_removed_private_file(self):
        start = self.commit()
        bad = self.repo / "private-marker.db"
        bad.write_bytes(b"")
        self.git("add", "-f", bad.name)
        middle = self.commit(start)
        self.git("rm", "--cached", "-q", bad.name)
        tip = self.commit(middle)
        self.run_check(tip)
        self.run_check("pre-push", f"main {start} main {ZERO}\n")
        self.run_check(
            "pre-push", f"main {start} main {ZERO}\nnew {tip} new {ZERO}\n", blocked=True
        )
        self.run_check("pre-push", f"new {tip} new {start}\n", blocked=True)
        self.git("tag", "-a", "example", "-m", "Synthetic tag", tip)
        tag = self.git("rev-parse", "refs/tags/example")
        self.run_check("pre-push", f"tag {tag} tag {ZERO}\n", blocked=True)
        self.run_check("pre-push", f"(delete) {ZERO} main {tip}\n")

    def test_bad_inputs_fail_closed_without_printing_them(self):
        self.run_check("private-marker", blocked=True)
        self.run_check("pre-push", "private-marker\n", blocked=True)
        self.run_check("pre-push", f"branch {'1' * 40} remote {ZERO}\n", blocked=True)
