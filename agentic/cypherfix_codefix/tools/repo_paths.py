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
search takes its files from `repo_files`, and every read, write and removal goes
through this module, which follows no link even if one appears after the check
(GHSA-8j8h-3c27-m9r2).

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
from contextlib import contextmanager, suppress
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


@contextmanager
def _open_parent(repo_path, path: Path, *, create: bool = False) -> Iterator[tuple[int, str]]:
    """The folder that holds `path`, open and reached without following a link, and the file's name.

    The build sandbox shares the worktree, so a process it left running can put a
    link in place of a folder after `resolve_in_repo` said yes. Each folder is
    therefore opened from the one before it, and what is opened stays the same
    folder whatever happens to its name. Raises RepoPathError or OSError.
    """
    base = Path(repo_path).resolve()
    path = Path(path)
    root = base if path.is_relative_to(base) else Path(repo_path)
    if not path.is_relative_to(root):
        raise RepoPathError(f"'{path}' is outside the repository.")
    parts = path.relative_to(root).parts
    if not parts or any(part == ".." or part.casefold() == ".git" for part in parts):
        raise RepoPathError(f"'{path}' is not a file CodeFix may use.")

    folder = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    dir_fd = os.open(base, folder)
    try:
        for part in parts[:-1]:
            if create:
                with suppress(FileExistsError):
                    os.mkdir(part, dir_fd=dir_fd)
            next_fd = os.open(part, folder | os.O_NOFOLLOW, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        yield dir_fd, parts[-1]
    finally:
        os.close(dir_fd)


def _open_regular(name: str, flags: int, dir_fd: int) -> int:
    # O_NONBLOCK: a pipe planted under a source file's name would block the agent.
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o666, dir_fd=dir_fd)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise RepoPathError(f"'{name}' is not a regular file.")
    return fd


def read_repo_file_bytes(repo_path, candidate: Path, *,
                         max_bytes: int | None = None) -> bytes | None:
    """A regular file's content, read without following a link.

    None when the file is missing, refused or larger than `max_bytes`.
    """
    if repo_path is None:
        return None
    try:
        with _open_parent(repo_path, candidate) as (dir_fd, name):
            with os.fdopen(_open_regular(name, os.O_RDONLY, dir_fd), "rb") as file:
                data = file.read() if max_bytes is None else file.read(max_bytes + 1)
    except (OSError, RepoPathError):
        return None
    return None if max_bytes is not None and len(data) > max_bytes else data


def write_repo_file(repo_path, path: Path, text: str) -> None:
    """Create or replace a file of the repository, never through a link.

    Raises RepoPathError or OSError.
    """
    with _open_parent(repo_path, path, create=True) as (dir_fd, name):
        # Emptied only once it is known to be a regular file of this repository.
        with os.fdopen(_open_regular(name, os.O_WRONLY | os.O_CREAT, dir_fd), "w",
                       encoding="utf-8", newline="") as file:
            file.truncate(0)
            file.write(text)


def remove_repo_file(repo_path, path: Path) -> None:
    """Delete a file of the repository, never through a link. A missing file is fine."""
    with _open_parent(repo_path, path) as (dir_fd, name), suppress(FileNotFoundError):
        os.unlink(name, dir_fd=dir_fd)
