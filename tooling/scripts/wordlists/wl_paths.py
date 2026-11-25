"""Where the import tooling reads and writes, and the guard that keeps third-party raw data out
of git.

The tooling writes three kinds of output:
  --library-out  the redistributable library, committed: mcp/kali-sandbox/wordlists/ by default
  --pending-out  lists whose source has no licence: NEVER committed
  --work-dir     raw clones, CDN downloads, removed lines, profiles: NEVER committed (removed
                 lines can hold real-world data)
The guard refuses a pending or work path that git could commit: inside this worktree and not
ignored. A gitignored folder such as /_local/ is fine.
"""
from __future__ import annotations

import argparse
import os
import subprocess

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
DEFAULT_LIBRARY = os.path.join(REPO, "mcp", "kali-sandbox", "wordlists")
DEFAULT_VOCAB = os.path.join(REPO, "agentic", "tradecraft", "vocab.json")


def _nearest_existing(path: str) -> str:
    p = os.path.abspath(path)
    while not os.path.exists(p):
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    return p if os.path.isdir(p) else os.path.dirname(p)


def worktree_of(path: str) -> str | None:
    """The git worktree that holds `path` (existing or not), or None."""
    try:
        out = subprocess.run(["git", "-C", _nearest_existing(path), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    return os.path.realpath(out) if out else None


def committable(path: str) -> bool:
    """True when git could pick the path up: inside a worktree and not ignored there."""
    top = worktree_of(path)
    if not top:
        return False
    real = os.path.realpath(os.path.abspath(path))
    if not (real == top or real.startswith(top + os.sep)):
        return False
    rel = os.path.relpath(real, top)
    probe = rel if rel != "." else "."
    # check-ignore exits 0 when ignored, 1 when not; a directory is probed with a trailing slash
    # and a file inside it, so a `dir/` pattern matches too.
    for candidate in (probe, probe.rstrip("/") + "/", os.path.join(probe, ".probe")):
        r = subprocess.run(["git", "-C", top, "check-ignore", "-q", "--no-index", candidate], capture_output=True)
        if r.returncode == 0:
            return False
    return True


def guard(path: str, what: str) -> None:
    if committable(path):
        raise SystemExit(
            f"refusing {what} at {path}: it is inside the git worktree and not ignored, so it could be "
            f"committed. Use a folder outside the repository or a gitignored one (for example _local/).")


def parse(description: str, *, library: bool = True, pending: bool = True, argv=None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument("--work-dir", required=True,
                    help="raw clones (raw/git), downloads (raw/files), profiles/, removed/, inventory-image.json")
    if library:
        ap.add_argument("--library-out", default=DEFAULT_LIBRARY, help="the committed library (default: %(default)s)")
    if pending:
        ap.add_argument("--pending-out", required=True, help="lists without a licence: kept out of git")
    ap.add_argument("--vocab", default=DEFAULT_VOCAB, help="Tradecraft's vocab.json (technology ids)")
    ap.add_argument("--repo", default=REPO, help="repository root, for the prompt paths it names")
    a = ap.parse_args(argv)
    a.work_dir = os.path.abspath(a.work_dir)
    guard(a.work_dir, "the work dir (raw clones, removed lines, profiles)")
    if pending:
        a.pending_out = os.path.abspath(a.pending_out)
        guard(a.pending_out, "the pending library (lists without a licence)")
    if library:
        a.library_out = os.path.abspath(a.library_out)
    return a
