"""Where snapshots live, what a snapshot holds, and how a reader trusts it.

Layout of one snapshot (`/workspace/.code/<projectId>/<snapshotId>/`):

    src/            the code, copied once, never written again
    snapshot.json   the signed manifest (source, commit, per-file sha256, manifestSha256)
    index.json      the deterministic index (index.py)
    brief.json      the Code Intelligence Brief (brief.py), when built
    brief.md        the same, rendered for people
    brief_block.txt the compact Tier-1 block, fenced ONCE at build time

Derived data that depends only on the code is cached per project under
`.cache/<manifestSha256>/`, so a Refresh that changes nothing reuses the brief and
analyst answers, and another project's cache is never read.

Nobody but the snapshot job writes here: the directory sits outside every project folder
(fs_* is confined to `/workspace/<pid>/`), and the sandbox mounts only folders matching
the project-id pattern, which has no dot. The manifest is still signed (a key derived
from INTERNAL_API_KEY, bound to the project and snapshot) and its manifestSha256 is
compared with the database's on every run, so a stray write is noticed, not trusted.
"""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

WORKSPACE_ROOT = Path(os.environ.get("WORKSPACE_ROOT", "/workspace"))
MANIFEST_VERSION = 1
_KEY_LABEL = b"redamon-code-snapshot-v1"
_WEAK_KEYS = ("", "changeme")

#: cuid / cuid2 and our own ids: lowercase letters and digits only, so an id can never
#: carry a dot, a slash or `..`.
_ID_RE = re.compile(r"^[a-z0-9]{8,64}$")

#: Never copied, so no tool, analyst or sandbox can see them.
DEFAULT_EXCLUDED_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "bower_components",
    "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache", ".pytest_cache",
    "dist", "build", "out", "target", ".next", ".nuxt", "coverage", ".gradle", ".idea",
    ".vscode", "site-packages", ".terraform", ".cache",
})
#: Copied although a dependency folder beside them is not: they say what is installed.
KEEP_FILES = frozenset({
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt",
    "requirements-dev.txt", "Pipfile", "Pipfile.lock", "poetry.lock", "pyproject.toml",
    "setup.py", "setup.cfg", "go.mod", "go.sum", "Gemfile", "Gemfile.lock", "composer.json",
    "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml", "Cargo.lock",
})
BINARY_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".pdf", ".zip", ".gz",
    ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".jar", ".war", ".ear", ".class", ".so",
    ".dll", ".dylib", ".exe", ".bin", ".o", ".a", ".pyc", ".pyo", ".woff", ".woff2", ".ttf",
    ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".webm", ".wav", ".flac", ".sqlite",
    ".db", ".iso", ".dmg", ".psd", ".min.js.map",
})
MAX_FILE_BYTES = 1024 * 1024


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


def max_files() -> int:
    return _int_env("WHITE_BOX_MAX_FILES", 50_000)


def max_total_bytes() -> int:
    return _int_env("WHITE_BOX_MAX_MB", 500) * 1024 * 1024


class SnapshotError(ValueError):
    """A snapshot that is missing, malformed, or does not verify. `code` is stable."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def valid_id(value: str) -> bool:
    return isinstance(value, str) and bool(_ID_RE.match(value))


def code_root() -> Path:
    return WORKSPACE_ROOT / ".code"


def project_dir(project_id: str) -> Path:
    if not valid_id(project_id):
        raise SnapshotError("invalid_project_id")
    return code_root() / project_id


def snapshot_dir(project_id: str, snapshot_id: str) -> Path:
    if not valid_id(snapshot_id):
        raise SnapshotError("invalid_snapshot_id")
    return project_dir(project_id) / snapshot_id


def src_dir(project_id: str, snapshot_id: str) -> Path:
    return snapshot_dir(project_id, snapshot_id) / "src"


def cache_dir(project_id: str, manifest_sha256: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{64}", manifest_sha256 or ""):
        raise SnapshotError("invalid_manifest_hash")
    return project_dir(project_id) / ".cache" / manifest_sha256


# --------------------------------------------------------------------------- exclusions

def is_excluded(rel_path: str, extra_globs: Iterable[str] = ()) -> Optional[str]:
    """Why `rel_path` (a POSIX path relative to the source root) is not copied, or None."""
    parts = [p for p in rel_path.split("/") if p]
    if not parts:
        return None
    name = parts[-1]
    for part in parts[:-1]:
        if part in DEFAULT_EXCLUDED_DIRS:
            return f"dir:{part}"
    if name in DEFAULT_EXCLUDED_DIRS:
        return f"dir:{name}"
    lower = name.lower()
    if name not in KEEP_FILES:
        if any(lower.endswith(sfx) for sfx in BINARY_SUFFIXES):
            return "binary"
        if lower.endswith(".min.js") or lower.endswith(".min.css") or lower.endswith(".map"):
            return "generated"
    for glob in extra_globs or ():
        glob = (glob or "").strip().lstrip("/")
        if not glob:
            continue
        if fnmatch.fnmatch(rel_path, glob) or fnmatch.fnmatch(rel_path, glob.rstrip("/") + "/*") \
                or any(fnmatch.fnmatch("/".join(parts[:i]), glob.rstrip("/")) for i in range(1, len(parts))):
            return f"avoid:{glob}"
    return None


def clean_globs(raw) -> list[str]:
    """At most 50 avoid globs, each a short relative pattern with no `..`."""
    out: list[str] = []
    for item in (raw or [])[:50]:
        if not isinstance(item, str):
            continue
        g = item.strip().lstrip("/")
        if not g or len(g) > 200 or ".." in g.split("/") or "\x00" in g:
            continue
        out.append(g)
    return out


# --------------------------------------------------------------------------- manifest

def _key() -> Optional[bytes]:
    master = os.environ.get("INTERNAL_API_KEY", "")
    if master in _WEAK_KEYS:
        return None
    return hmac.new(master.encode(), _KEY_LABEL, hashlib.sha256).digest()


def _canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def manifest_hash(files: list[dict]) -> str:
    """One hash over every file's path and sha256, in path order (Merkle-style, flat)."""
    h = hashlib.sha256()
    for f in sorted(files, key=lambda x: x["path"]):
        h.update(f["path"].encode("utf-8"))
        h.update(b"\0")
        h.update(f["sha256"].encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def write_manifest(project_id: str, snapshot_id: str, record: dict) -> dict:
    """Bind `record` to the project and snapshot, sign it and write snapshot.json."""
    stored = dict(record, version=MANIFEST_VERSION, projectId=project_id, snapshotId=snapshot_id)
    key = _key()
    payload = dict(stored)
    if key is not None:
        payload["sig"] = hmac.new(key, _canonical(stored), hashlib.sha256).hexdigest()
    path = snapshot_dir(project_id, snapshot_id) / "snapshot.json"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    return stored


def read_manifest(project_id: str, snapshot_id: str, *, expected_hash: Optional[str] = None) -> dict:
    """The verified manifest. Raises SnapshotError when it is missing, unsigned or tampered,
    bound to another project or snapshot, or its manifestSha256 is not `expected_hash`."""
    path = snapshot_dir(project_id, snapshot_id) / "snapshot.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SnapshotError("snapshot_missing", "The snapshot files are gone.")
    except (OSError, ValueError):
        raise SnapshotError("snapshot_unreadable", "The snapshot manifest cannot be read.")
    if not isinstance(payload, dict):
        raise SnapshotError("snapshot_unreadable")
    sig = payload.pop("sig", None)
    key = _key()
    if key is not None:
        good = hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()
        if not isinstance(sig, str) or not hmac.compare_digest(sig, good):
            raise SnapshotError("snapshot_tampered", "The snapshot manifest does not verify.")
    if payload.get("projectId") != project_id or payload.get("snapshotId") != snapshot_id:
        raise SnapshotError("snapshot_tampered", "The snapshot belongs to another project.")
    files = payload.get("files")
    if not isinstance(files, list) or not all(isinstance(f, dict) and isinstance(f.get("path"), str)
                                              and isinstance(f.get("sha256"), str) for f in files):
        raise SnapshotError("snapshot_unreadable", "The snapshot manifest has no valid file list.")
    # The file list itself must hash to the recorded value: with a weak key there is no signature,
    # and the database's manifestSha256 is then the only root of trust.
    if manifest_hash(files) != payload.get("manifestSha256"):
        raise SnapshotError("snapshot_tampered", "The snapshot's file list does not match its hash.")
    if expected_hash and payload.get("manifestSha256") != expected_hash:
        raise SnapshotError("snapshot_mismatch", "The snapshot does not match the one this session pinned.")
    return payload


def verify_max_bytes() -> int:
    return _int_env("WHITE_BOX_VERIFY_MAX_MB", 64) * 1024 * 1024


VERIFY_SAMPLE = 400


def verify_files(project_id: str, snapshot_id: str, manifest: dict) -> None:
    """The files under src/ are exactly the manifest's: the same paths and sizes, no link, and the
    recorded sha256 for every file (or for a random sample of VERIFY_SAMPLE files when the snapshot
    is larger than WHITE_BOX_VERIFY_MAX_MB, so a run never hashes hundreds of megabytes).
    Raises SnapshotError("snapshot_tampered") on any difference."""
    import random

    src = src_dir(project_id, snapshot_id)
    expected = {f["path"]: f for f in manifest.get("files") or []}
    seen: dict[str, int] = {}
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                raise SnapshotError("snapshot_tampered", "The snapshot holds a link it was never given.")
            if stat.S_ISREG(st.st_mode):
                seen[os.path.relpath(full, src).replace(os.sep, "/")] = st.st_size
    if set(seen) != set(expected):
        raise SnapshotError("snapshot_tampered", "Files were added to or removed from the snapshot.")
    if any(seen[p] != int(expected[p].get("size", -1)) for p in seen):
        raise SnapshotError("snapshot_tampered", "A file of the snapshot changed size.")
    paths = sorted(seen)
    if sum(seen.values()) > verify_max_bytes() and len(paths) > VERIFY_SAMPLE:
        paths = random.SystemRandom().sample(paths, VERIFY_SAMPLE)
    for rel in paths:
        h = hashlib.sha256()
        with open(src / rel, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        if h.hexdigest() != expected[rel]["sha256"]:
            raise SnapshotError("snapshot_tampered", "A file of the snapshot changed.")


# --------------------------------------------------------------------------- sealing

#: Files written beside src/ after the manifest (index, brief): fingerprinted in derived.json.
DERIVED_FILES = ("index.json", "brief.json", "brief.md", "brief_block.txt")


def seal_src(project_id: str, snapshot_id: str) -> None:
    """Make the copied code read-only (files 0444, folders 0555). The agent writes the store with a
    permissive umask (sandboxes share project folders), so without this any local process could edit
    a snapshot; a change is still caught at the next run (verify_files)."""
    src = src_dir(project_id, snapshot_id)
    for dirpath, dirnames, filenames in os.walk(src, topdown=False, followlinks=False):
        for name in filenames:
            full = os.path.join(dirpath, name)
            if not os.path.islink(full):
                os.chmod(full, 0o444)
        os.chmod(dirpath, 0o555)


def _sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_derived(project_id: str, snapshot_id: str) -> None:
    """Fingerprint the derived files present now (index, brief) in derived.json, signed like the
    manifest, and make them read-only. Called by every writer of those files."""
    root = snapshot_dir(project_id, snapshot_id)
    files = {name: _sha_file(root / name) for name in DERIVED_FILES if (root / name).is_file()}
    record = {"projectId": project_id, "snapshotId": snapshot_id, "files": files}
    key = _key()
    payload = dict(record)
    if key is not None:
        payload["sig"] = hmac.new(key, _canonical(record), hashlib.sha256).hexdigest()
    path = root / "derived.json"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    for name in files:
        os.chmod(root / name, 0o444)


def verify_derived(project_id: str, snapshot_id: str) -> None:
    """The index and brief are the ones their writers fingerprinted. A snapshot made before
    derived.json existed has none and is accepted as it is. Raises SnapshotError otherwise."""
    root = snapshot_dir(project_id, snapshot_id)
    path = root / "derived.json"
    if not path.is_file():
        return
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SnapshotError("snapshot_tampered", "The snapshot's index or brief fingerprint cannot be read.")
    sig = payload.pop("sig", None)
    key = _key()
    if key is not None:
        good = hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()
        if not isinstance(sig, str) or not hmac.compare_digest(sig, good):
            raise SnapshotError("snapshot_tampered", "The snapshot's index or brief fingerprint does not verify.")
    if payload.get("projectId") != project_id or payload.get("snapshotId") != snapshot_id:
        raise SnapshotError("snapshot_tampered", "The snapshot's index or brief belongs to another snapshot.")
    files = payload.get("files") or {}
    for name in DERIVED_FILES:
        present = (root / name).is_file()
        if present != (name in files) or (present and _sha_file(root / name) != files[name]):
            raise SnapshotError("snapshot_tampered", "The snapshot's index or brief changed.")


# --------------------------------------------------------------------------- json helpers

def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def delete_snapshot(project_id: str, snapshot_id: str) -> bool:
    d = snapshot_dir(project_id, snapshot_id)
    if not d.exists():
        return False
    shutil.rmtree(d, ignore_errors=True)
    return True


def delete_project(project_id: str) -> bool:
    d = project_dir(project_id)
    if not d.exists():
        return False
    shutil.rmtree(d, ignore_errors=True)
    return True


@dataclass(frozen=True)
class SnapshotRef:
    project_id: str
    snapshot_id: str

    @property
    def root(self) -> Path:
        return snapshot_dir(self.project_id, self.snapshot_id)

    @property
    def src(self) -> Path:
        return self.root / "src"
