"""Confine every model-supplied path to the checked-out repository.

The codefix agent is steered by remediation text that ultimately comes from
scanner output, so `file_path` is untrusted input. `repo_path / file_path`
alone is not a boundary: an absolute path replaces the base entirely, and
`../` walks out of it into the agent container, where the environment holds
NEO4J_PASSWORD, INTERNAL_API_KEY and DATABASE_URL.

Every tool that turns a model string into a filesystem path goes through
`resolve_in_repo`. Symlinks are resolved before the containment check, so a
link committed inside the repo cannot be used as the escape hatch.

Checking the model's path is not enough for a tool that searches: the walk
itself hands back links, which the repository or a build can plant. So every
search takes its files from `repo_files`, and every read goes through
`read_repo_file_bytes`, which follows no link even if one appears after the
check (GHSA-8j8h-3c27-m9r2).

A `.git` directory is refused too, at any depth and however it is reached. The
agent commits and pushes from this checkout itself, so a model that could write
`.git/config` would choose what git runs there: `core.fsmonitor` is a shell
command run on `git add`, and a rewritten `remote.origin.url` receives the
GitHub token from GIT_ASKPASS (GHSA-vhjw-gfmx-j3fx). The build sandbox mounts
`.git` read-only for the same reason.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator, Set
from pathlib import Path


class RepoPathError(ValueError):
    """A model-supplied path pointed outside the repository."""


def resolve_in_repo(repo_path, relative: str | None, *, allow_root: bool = True) -> Path:
    """Resolve `relative` under `repo_path` and refuse anything outside it.

    Raises:
        RepoPathError: the path escapes the repo, or it is empty when the repo
            root itself is not an acceptable answer.
    """
    if repo_path is None:
        raise RepoPathError("No repository is checked out.")

    base = Path(repo_path).resolve()
    text = (relative or "").strip()

    if not text:
        if allow_root:
            return base
        raise RepoPathError("A file path is required.")

    candidate = Path(text)
    if candidate.is_absolute():
        raise RepoPathError(
            f"Path '{text}' is absolute. Use a path relative to the repository root."
        )

    resolved = (base / candidate).resolve()
    if resolved != base and base not in resolved.parents:
        raise RepoPathError(
            f"Path '{text}' resolves outside the repository and was refused."
        )
    # Checked on the resolved path, so a committed symlink to `.git` is caught.
    if any(part.casefold() == ".git" for part in resolved.relative_to(base).parts):
        raise RepoPathError(
            f"Path '{text}' is inside a .git directory, which CodeFix never reads or changes."
        )
    return resolved


def repo_relative(repo_path, resolved: Path) -> str:
    """The repo-relative spelling of an already-confined path."""
    base = Path(repo_path).resolve()
    if resolved == base:
        return "."
    return str(resolved.relative_to(base))


def repo_files(repo_path, root: Path, pattern: str,
               skip_dirs: Set[str] = frozenset()) -> Iterator[Path]:
    """Entries under `root` matching `pattern`, without the links and what is behind them.

    Leaving out a link to a file of the repository loses nothing: the walk finds
    the file itself. `skip_dirs` compares with the part of the path inside the
    repository only.
    """
    base = Path(repo_path).resolve()
    for found in root.rglob(pattern):
        try:
            rel = found.relative_to(base)
            if not skip_dirs.isdisjoint(rel.parts):
                continue
            if resolve_in_repo(base, str(rel), allow_root=False) == found:
                yield found
        except (ValueError, OSError, RuntimeError):
            # Outside the repository, unreadable, or a link that points at itself.
            continue


def read_repo_file_bytes(
    repo_path,
    candidate: Path,
    *,
    max_bytes: int | None = None,
) -> bytes | None:
    """Read a regular file inside `repo_path` without following symlinks.

    Walks each path component from the resolved repository root using
    ``O_DIRECTORY | O_NOFOLLOW`` and opens the leaf with ``O_NOFOLLOW``,
    refusing symlinks, ``.git`` entries, non-regular files, and paths
    outside the repository. Returns ``None`` when refused or missing.
    """
    if repo_path is None:
        return None
    base = Path(repo_path).resolve()
    cand = Path(candidate)
    try:
        rel = cand.relative_to(base)
    except ValueError:
        try:
            rel = cand.relative_to(Path(repo_path))
        except ValueError:
            return None
    if not rel.parts or any(part.casefold() == ".git" for part in rel.parts):
        return None
    if any(part in ("", ".", "..") for part in rel.parts):
        return None

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)

    try:
        dir_fd = os.open(base, os.O_RDONLY | o_directory | o_cloexec)
    except OSError:
        return None

    try:
        for part in rel.parts[:-1]:
            try:
                next_fd = os.open(
                    part,
                    os.O_RDONLY | o_directory | o_nofollow | o_cloexec,
                    dir_fd=dir_fd,
                )
            except OSError:
                return None
            os.close(dir_fd)
            dir_fd = next_fd

        try:
            file_fd = os.open(
                rel.parts[-1],
                os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec,
                dir_fd=dir_fd,
            )
        except OSError:
            return None

        try:
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            if max_bytes is not None and st.st_size > max_bytes:
                return None
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(file_fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    return None
                chunks.append(chunk)
            return b"".join(chunks)
        except OSError:
            return None
        finally:
            os.close(file_fd)
    finally:
        os.close(dir_fd)
