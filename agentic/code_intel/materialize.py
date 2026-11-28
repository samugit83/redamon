"""Copy a source into a fresh snapshot: a workspace folder, or a GitHub repo at one commit.

Both end as the same object (`src/` + a signed manifest), so everything downstream is
source-agnostic.

A workspace folder is writable by the agent (fs_*), by Kali and by the host, so it is
walked by directory descriptor (`os.fwalk`, which never follows a symlink into another
tree) and every file is opened with O_NOFOLLOW: a symlink, or one swapped in mid-walk,
is skipped, never read. The GitHub path reuses the URL importer's guarded fetcher,
tarball URL and safe extractor, at the commit SHA the ref resolves to, so the snapshot
is pinned even when the branch moves.
"""
from __future__ import annotations

import hashlib
import logging
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from code_intel import store

logger = logging.getLogger(__name__)

_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)


class MaterializeError(store.SnapshotError):
    pass


@dataclass
class CopyReport:
    files: list = field(default_factory=list)      # [{path, sha256, size}]
    bytes: int = 0
    excluded: dict = field(default_factory=dict)   # reason -> count
    skipped_symlinks: int = 0
    truncated: bool = False

    def exclude(self, reason: str) -> None:
        key = reason.split(":", 1)[0] if not reason.startswith("avoid:") else reason
        self.excluded[key] = self.excluded.get(key, 0) + 1


def _copy_fd(src_fd: int, dst: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(dst, "wb") as out:
        while True:
            chunk = os.read(src_fd, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            out.write(chunk)
            size += len(chunk)
            if size > store.MAX_FILE_BYTES:
                break
    return h.hexdigest(), size


def copy_tree(src_root: Path, dest_src: Path, *, avoid=(), cancel: Optional[Callable[[], bool]] = None) -> CopyReport:
    """Copy `src_root` into `dest_src` (created), applying the exclusions and the caps."""
    report = CopyReport()
    dest_src.mkdir(parents=True, exist_ok=False)
    cap_files, cap_bytes = store.max_files(), store.max_total_bytes()
    try:
        root_fd = os.open(src_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise MaterializeError("source_missing", "The source folder does not exist or is not a folder.")
    try:
        for dirpath, dirnames, filenames, dirfd in os.fwalk(".", dir_fd=root_fd, follow_symlinks=False):
            if cancel and cancel():
                raise MaterializeError("cancelled", "The snapshot was cancelled.")
            rel_dir = "" if dirpath == "." else dirpath[2:] if dirpath.startswith("./") else dirpath
            kept = []
            for d in sorted(dirnames):
                rel = f"{rel_dir}/{d}" if rel_dir else d
                try:
                    st = os.stat(d, dir_fd=dirfd, follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    report.skipped_symlinks += 1
                    continue
                reason = store.is_excluded(rel + "/x", avoid)
                if reason and reason.startswith(("dir:", "avoid:")):
                    report.exclude(reason)
                    continue
                kept.append(d)
            dirnames[:] = kept
            for name in sorted(filenames):
                rel = f"{rel_dir}/{name}" if rel_dir else name
                reason = store.is_excluded(rel, avoid)
                if reason:
                    report.exclude(reason)
                    continue
                try:
                    fd = os.open(name, _FLAGS, dir_fd=dirfd)
                except OSError:
                    # ELOOP: a symlink (or one swapped in); anything else is unreadable.
                    report.skipped_symlinks += 1
                    continue
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if st.st_size > store.MAX_FILE_BYTES:
                        report.exclude("large")
                        continue
                    if len(report.files) >= cap_files or report.bytes + st.st_size > cap_bytes:
                        report.truncated = True
                        report.exclude("cap")
                        continue
                    digest, size = _copy_fd(fd, dest_src / rel)
                finally:
                    os.close(fd)
                report.files.append({"path": rel, "sha256": digest, "size": size})
                report.bytes += size
    finally:
        os.close(root_fd)
    if not report.files:
        raise MaterializeError("empty_source", "The source holds no file that can be analysed.")
    return report


def workspace_source_path(project_id: str, rel_path: str) -> Path:
    """The folder `rel_path` names inside the project's workspace, refused if it escapes."""
    import workspace_fs

    workspace_fs._validate_project_id(project_id)
    base = workspace_fs._workspace_root_for(project_id).resolve()
    text = (rel_path or "").strip().strip("/")
    candidate = (base / text).resolve() if text else base
    if candidate != base and base not in candidate.parents:
        raise MaterializeError("invalid_path", "The folder is outside the project's workspace.")
    if not candidate.is_dir():
        raise MaterializeError("source_missing", f"No folder '{text or '.'}' in the workspace.")
    return candidate


def workspace_provenance(project_id: str, folder: Path) -> dict:
    """The commit a verified URL import of `folder` recorded, if any (`.import.json`)."""
    try:
        from workspace_import import provenance

        rec = provenance.read(folder, project_id=project_id) or {}
    except Exception:
        return {}
    src = rec.get("source") or {}
    if src.get("commit"):
        return {"commitSha": str(src.get("commit")), "importedFrom": src.get("url", "")}
    return {}


async def fetch_github(owner: str, repo: str, ref: str, subpath: str, token: str, dest_dir: Path,
                       cancel_event=None) -> dict:
    """Download owner/repo at the commit `ref` resolves to into `dest_dir` (an empty folder).
    Returns {commitSha, ref, private, subpath, tokenRefused}. The token lives only in this call.

    A token GitHub refuses (expired, revoked, scoped to other repositories) fails every request, a
    public repository's too; a public repository needs none, so the fetch is tried once without it.
    A private repository then answers not_found, and the token's refusal is the truer error."""
    try:
        return {**await _fetch_github(owner, repo, ref, subpath, token, dest_dir, cancel_event), "tokenRefused": False}
    except MaterializeError as e:
        if not token or e.code != "auth_failed":
            raise
        refused = e
    shutil.rmtree(dest_dir, ignore_errors=True)
    try:
        got = await _fetch_github(owner, repo, ref, subpath, "", dest_dir, cancel_event)
    except MaterializeError as e:
        if e.code == "not_found":
            raise refused
        raise
    return {**got, "tokenRefused": True}


async def _fetch_github(owner: str, repo: str, ref: str, subpath: str, token: str, dest_dir: Path,
                        cancel_event=None) -> dict:
    from workspace_import import github
    from workspace_import.errors import ImportFailure
    from workspace_import.extract import safe_extract
    from workspace_import.fetch import GuardedFetcher
    from workspace_import.limits import max_bytes, max_entries

    rest = "/".join(p for p in ((ref or "").strip("/"), (subpath or "").strip("/")) if p)
    tmp = Path(tempfile.mkdtemp(prefix="wb-gh-", dir=str(dest_dir.parent)))
    try:
        async with GuardedFetcher(github_token=token or "") as fetcher:
            try:
                info = await github.resolve_repo(fetcher, owner, repo, rest)
            except ImportFailure as e:
                raise MaterializeError(e.code, f"GitHub: {e.code}")
            url = github.tarball_url(owner, repo, info.sha, with_token=bool(token))
            tarball = tmp / "repo.tar.gz"
            try:
                await fetcher.download(url, tarball, max_bytes=max_bytes(), cancel_event=cancel_event)
            except ImportFailure as e:
                raise MaterializeError(e.code, f"GitHub download: {e.code}")
        prefix = info.subpath.strip("/") + "/" if info.subpath else ""

        def keep(name: str) -> Optional[str]:
            parts = name.split("/", 1)
            if len(parts) < 2 or not parts[1]:
                return None
            rest_name = parts[1]
            if prefix:
                if not rest_name.startswith(prefix):
                    return None
                rest_name = rest_name[len(prefix):]
            return rest_name or None

        dest_dir.mkdir(parents=True, exist_ok=True)
        try:
            safe_extract(tarball, dest_dir, max_bytes=max_bytes(), max_entries=max_entries(), member_filter=keep)
        except ImportFailure as e:
            raise MaterializeError(e.code, f"GitHub archive: {e.code}")
        return {"commitSha": info.sha, "ref": info.ref, "private": info.private, "subpath": info.subpath}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def build_snapshot_from_dir(project_id: str, snapshot_id: str, folder: Path, *, source: dict, avoid=(),
                            cancel: Optional[Callable[[], bool]] = None) -> dict:
    """Copy `folder` into a new snapshot and write its signed manifest. Returns the manifest."""
    root = store.snapshot_dir(project_id, snapshot_id)
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    report = copy_tree(folder, root / "src", avoid=avoid, cancel=cancel)
    languages: dict = {}
    for f in report.files:
        ext = os.path.splitext(f["path"])[1].lower() or "(none)"
        languages[ext] = languages.get(ext, 0) + 1
    record = {
        "source": source,
        "commitSha": source.get("commitSha", ""),
        "files": report.files,
        "manifestSha256": store.manifest_hash(report.files),
        "stats": {"files": len(report.files), "bytes": report.bytes,
                  "extensions": dict(sorted(languages.items(), key=lambda kv: -kv[1])[:20]),
                  "skippedSymlinks": report.skipped_symlinks, "truncated": report.truncated},
        "excluded": {"counts": report.excluded, "avoid": list(avoid)},
    }
    manifest = store.write_manifest(project_id, snapshot_id, record)
    store.seal_src(project_id, snapshot_id)
    return manifest
