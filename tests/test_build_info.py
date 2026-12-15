import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from core.build_info import snapshot_token


class TestSnapshotToken(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        (self.root / "core").mkdir()
        module = patch("core.build_info.__file__", str(self.root / "core" / "build_info.py"))
        module.start()
        self.addCleanup(module.stop)

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.root), "-c", "user.name=NetProbe Tests",
             "-c", "user.email=tests@example.invalid", "-c", "commit.gpgsign=false",
             *args],
            text=True,
        ).strip()

    @unittest.skipUnless(shutil.which("git"), "git is unavailable")
    def test_checkout_revision_and_dirty_state(self):
        self.git("init", "--quiet")
        source = self.root / "core" / "build_info.py"
        source.write_text("# First revision\n")
        self.git("add", "core/build_info.py")
        self.git("commit", "--quiet", "-m", "First test revision")
        first = self.git("rev-parse", "HEAD")[:7]
        self.assertEqual(snapshot_token(), first)

        source.write_text("# Second revision\n")
        self.assertEqual(snapshot_token(), first + "+")
        self.git("commit", "--quiet", "-am", "Second test revision")
        second = self.git("rev-parse", "HEAD")[:7]
        self.assertNotEqual(first, second)
        (self.root / "local-file").touch()
        self.assertEqual(snapshot_token(), second)

        self.git("checkout", "--quiet", "--detach", first)
        with patch.dict(os.environ, {"GIT_DIR": str(self.root / "unrelated")}):
            self.assertEqual(snapshot_token(), first)

        copied_module = self.root / "copy" / "core" / "build_info.py"
        with patch("core.build_info.__file__", str(copied_module)):
            self.assertIsNone(snapshot_token())

    def test_fallback_is_read_from_the_launched_copy(self):
        metadata = self.root / "core" / "_snapshot.txt"
        project = self.root / "pyproject.toml"
        project.write_text('[other]\nversion = "9.0.0"\n[project]\nversion = "3.1.0"\n')
        self.assertEqual(snapshot_token(), "v3.1.0")

        metadata.write_text("https://example.invalid/user/repo\n")
        self.assertEqual(snapshot_token(), "v3.1.0")
        metadata.write_text("0123456789abcdef" * 2 + "01234567\n")
        self.assertEqual(snapshot_token(), "0123456")

        metadata.unlink()
        project.unlink()
        self.assertIsNone(snapshot_token())

    def test_git_timeout_uses_the_local_fallback(self):
        (self.root / ".git").mkdir()
        (self.root / "pyproject.toml").write_text('[project]\nversion = "3.1.0"\n')
        git_outputs = [
            os.fsencode(self.root) + b"\n" + b"a" * 40 + b"\n",
            subprocess.TimeoutExpired("git", 0.5),
        ]
        with patch("core.build_info.subprocess.check_output", side_effect=git_outputs) as git:
            self.assertEqual(snapshot_token(), "v3.1.0")
            self.assertEqual(git.call_count, 2)
            for call in git.call_args_list:
                self.assertEqual(call.kwargs["timeout"], 0.5)
