"""Resolve the snapshot token for the source tree that supplied this module."""

import os
from pathlib import Path
import re
import subprocess
from typing import Optional


_REVISION = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def _git_snapshot(root: Path) -> Optional[str]:
    # Git must find a checkout here, even when the caller is in another repo.
    if not (root / ".git").exists():
        return None

    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(root), "-c", "core.fsmonitor=false", *args],
            env=env, stderr=subprocess.DEVNULL, timeout=0.5,
        )

    try:
        checkout, revision = git("rev-parse", "--show-toplevel", "HEAD").splitlines()
        if Path(os.fsdecode(checkout)).resolve() != root:
            return None
        revision = revision.decode("ascii")
        if not _REVISION.fullmatch(revision):
            return None
        dirty = git("status", "--porcelain=v1", "--untracked-files=no")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        return None
    return revision[:7] + ("+" if dirty else "")


def snapshot_token() -> Optional[str]:
    """Return a short revision, a release version, or None when unavailable."""
    root = Path(__file__).resolve().parent.parent
    revision = _git_snapshot(root)
    if revision:
        return revision

    # A Git-free build can ship its full source commit alongside this module.
    try:
        revision = (root / "core" / "_snapshot.txt").read_text(encoding="ascii").strip()
        if _REVISION.fullmatch(revision):
            return revision[:7]
    except (OSError, UnicodeError):
        pass

    # NetProbe declares a static version in [project]. Read just that field so
    # Git-free source copies work on Python 3.8 too.
    try:
        project_file = (root / "pyproject.toml").read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    project = re.search(r"(?ms)^\[project\][^\S\n]*\n(.*?)(?=^\[|\Z)", project_file)
    if project:
        version = re.search(
            r"""(?m)^version[ \t]*=[ \t]*(["'])([0-9][a-zA-Z0-9.!+_-]*)\1[ \t]*(?:#.*)?$""",
            project[1],
        )
        if version:
            return "v" + version[2]
    return None
