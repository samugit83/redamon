"""Where the logs live under the logs root, and the only safe ways to reach them.

The root is the `./logs` host folder, mounted at /redamon-logs in both the
orchestrator and the agent. The agent writes under the same root, and this
process runs as root with the Docker socket, so a path under it is never
resolved by name: it is opened one component at a time from the root with
O_NOFOLLOW (`open_dir_nofollow`), and a leaf is opened relative to its folder's
descriptor. A link planted anywhere on the way is refused rather than followed.

Everything this package creates belongs to the root's own owner (the host user
on Linux, container root under rootless Docker), so the person can open and
delete the files without sudo.
"""
from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import re
import secrets
import stat
import threading
import weakref
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

import sandbox_contract as sc

logger = logging.getLogger(__name__)

LOGS_MOUNT = "/redamon-logs"
# None when compose does not mount the folder: the archive then stays off and
# every scan runs exactly as before.
LOGS_ROOT: Optional[str] = LOGS_MOUNT if os.path.isdir(LOGS_MOUNT) else None

SCAN_GROUPS = ("recon", "partial_recon", "gvm", "github_hunt", "trufflehog",
               "supply_chain", "ai_attack")
GROUPS = SCAN_GROUPS + ("agent", "triage", "codefix")
#: Without those a Core plugin adds below.
CORE_GROUPS = GROUPS
_PLUGIN_GROUP_RE = re.compile(r"[a-z][a-z0-9_]{1,39}")


def register_scan_group(group: str) -> None:
    """Add a Core plugin's group, before the archive starts. Read both tuples from this module:
    a copy imported by value misses it."""
    global SCAN_GROUPS, GROUPS
    if group in GROUPS:
        raise ValueError(f"the log group {group} exists")
    SCAN_GROUPS += (group,)
    GROUPS += (group,)


PID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
STEM_RE = re.compile(r"^[A-Za-z0-9_-]{1,160}$")
# The agent's PerSessionRoutingHandler._SAFE, so both writers name a part alike.
_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9_-]")

STAMP_FORMAT = "%Y%m%dT%H%M%SZ"
DIR_MODE = 0o755
FILE_MODE = 0o644

# A scan entry's Verbose/Debug detail: `<stem>.detail/`, bound into the scan
# container at DETAIL_MOUNT (LOGS_MANAGEMENT §5.2).
DETAIL_SUFFIX = ".detail"
DETAIL_MOUNT = "/app/run-logs"
DETAIL_LEVELS = ("verbose", "debug")
DEFAULT_DETAIL_MAX_FILE_MB = 32
DEFAULT_DETAIL_MAX_RUN_MB = 512
# The scans enforce the run cap themselves and stop after a marker, so a folder
# slightly over it is still one they capped; past this margin it is refused.
DETAIL_OVERSIZE_MARGIN = 8 * 1024 * 1024
# Folders a detail folder may nest; deeper is never redacted nor served.
DETAIL_MAX_DEPTH = 16
# A name a scan container chose (a detail file, an AI attack artifact) is served
# only when it is this: a backslash path that a Windows unzip would follow, or a
# hidden or control-character name, never reaches a zip.
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,254}$")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class UnsafePath(OSError):
    """A path component under the logs root that is a link or not a folder."""

    def __init__(self, what):
        super().__init__(errno.ELOOP, f"unsafe path component: {what}")


def safe_part(value, max_len: int = 64) -> str:
    """One filename part: every character outside [A-Za-z0-9_-] becomes `_`."""
    return _UNSAFE_CHARS.sub("_", str(value))[:max_len]


def valid_pid(project_id) -> bool:
    """The logs pattern and the orchestrator's own project-id rule (no leading
    `_` or `-`, no Windows device name), so an id this process would refuse
    elsewhere never names a folder here."""
    return (isinstance(project_id, str) and PID_RE.fullmatch(project_id) is not None
            and sc.valid_project_id(project_id))


def valid_group(group) -> bool:
    return isinstance(group, str) and group in GROUPS


def valid_plugin_group(group) -> bool:
    """A Core plugin's group, also of one that is no longer installed."""
    return isinstance(group, str) and _PLUGIN_GROUP_RE.fullmatch(group) is not None and group not in CORE_GROUPS


def valid_stem(stem) -> bool:
    return isinstance(stem, str) and STEM_RE.fullmatch(stem) is not None


def safe_name(name) -> bool:
    """A file or folder name a scan container made that may be redacted and served."""
    return isinstance(name, str) and _SAFE_NAME.fullmatch(name) is not None


def utc_stamp(at: Optional[datetime] = None) -> str:
    """The compact UTC time a filename starts with, so names sort by time."""
    return (at or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime(STAMP_FORMAT)


def iso_utc(at: Optional[datetime] = None) -> str:
    """ISO 8601 UTC with `Z`, whole seconds: the meta's time format."""
    return (at or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _env_mb(name: str, default: int) -> int:
    """A positive whole number of MB from the environment; blank or invalid is the default."""
    raw = (os.environ.get(name) or "").strip()
    try:
        mb = int(raw) if raw else default
    except ValueError:
        mb = default
    return mb if mb > 0 else default


def detail_max_file_mb() -> int:
    """LOGS_DETAIL_MAX_FILE_MB: the cap a scan puts on one detail file."""
    return _env_mb("LOGS_DETAIL_MAX_FILE_MB", DEFAULT_DETAIL_MAX_FILE_MB)


def detail_max_run_mb() -> int:
    """LOGS_DETAIL_MAX_RUN_MB: the cap a scan puts on its whole detail folder."""
    return _env_mb("LOGS_DETAIL_MAX_RUN_MB", DEFAULT_DETAIL_MAX_RUN_MB)


def detail_oversize_bytes() -> int:
    """A detail folder above this is never redacted nor served."""
    return detail_max_run_mb() * 1024 * 1024 + DETAIL_OVERSIZE_MARGIN


# --- Ownership -----------------------------------------------------------------

_chown_refusal_logged = False


def _note_chown_refusal(target, err: OSError) -> None:
    global _chown_refusal_logged
    if not _chown_refusal_logged:
        _chown_refusal_logged = True
        logger.warning(f"[logs] could not give {target} to the logs folder's owner ({err}); "
                       f"files stay owned by this container's user. Logged once.")


def chown_to_root_owner(target, *, root: Optional[str] = None) -> None:
    """Give a file or folder (a path, or a descriptor) to the logs root's owner.

    The root's own owner is right on every platform; a uid written from the host
    would map to a subuid under rootless Docker. A path is never followed. A
    refusal (Docker Desktop's file sharing, a non-root process) is logged once
    and never raises."""
    root = root or LOGS_ROOT
    if root is None:
        return
    try:
        st = os.stat(root)
        if isinstance(target, int):
            os.fchown(target, st.st_uid, st.st_gid)
        else:
            os.chown(target, st.st_uid, st.st_gid, follow_symlinks=False)
    except OSError as e:
        _note_chown_refusal(target, e)


def repair_root_owner(root: str, reference: str = "/app/recon") -> int:
    """Give a root-owned logs folder, and everything under it, to the owner of
    `reference` (the checkout, through the orchestrator's own /app/recon mount).

    For a stack started with plain `docker compose up`, which creates a missing
    bind source as root. Nothing happens when the root already has an owner other
    than root, or when the reference is root's too (rootless Docker, where
    container root is the host user). The walk holds a descriptor per folder and
    never follows a link, because the agent writes under the same root while
    this runs as root. Returns how many entries changed owner; never raises."""
    try:
        st = os.stat(root)
        ref = os.stat(reference)
    except OSError as e:
        logger.warning(f"[logs] ownership repair skipped: {e}")
        return 0
    if st.st_uid != 0 or ref.st_uid == 0:
        return 0
    uid, gid = ref.st_uid, ref.st_gid
    changed = 0
    try:
        os.chown(root, uid, gid, follow_symlinks=False)
        changed += 1
        for _top, dirs, files, dir_fd in os.fwalk(root, follow_symlinks=False):
            for name in dirs + files:
                try:
                    os.chown(name, uid, gid, dir_fd=dir_fd, follow_symlinks=False)
                    changed += 1
                except OSError:
                    pass
    except OSError as e:
        logger.warning(f"[logs] ownership repair stopped early: {e}")
    logger.info(f"[logs] gave {changed} entries of the root-owned logs folder to uid {uid}")
    return changed


# --- The descriptor walk ---------------------------------------------------------

def open_dir_nofollow(base, parts: Iterable[str], create: bool = False,
                      leaf_mode: int = DIR_MODE, tighten: bool = False, *,
                      error: Callable[[object], BaseException] = UnsafePath,
                      on_create: Optional[Callable[[int], None]] = None) -> int:
    """A descriptor of ``base/parts...`` (``base`` a path, or a folder
    descriptor), opened one component at a time, never following a link,
    making a missing component when ``create``: the last one ``leaf_mode``, one
    above it 0755, set through the descriptor so the umask cannot narrow them.
    ``on_create`` gets the descriptor of each folder it made. ``tighten`` also
    narrows an existing last folder of this process's own to ``leaf_mode``. A
    link or a non-folder anywhere raises ``error``. The caller closes the fd."""
    parts = tuple(parts)
    try:
        fd = os.dup(base) if isinstance(base, int) else os.open(base, _DIR_FLAGS)
    except OSError as e:
        raise error(str(base)) from e
    try:
        for index, name in enumerate(parts):
            made = False
            if create:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                    made = True
                except FileExistsError:
                    pass
            try:
                child = os.open(name, _DIR_FLAGS, dir_fd=fd)
            except OSError as e:
                raise error(name) from e
            os.close(fd)
            fd = child
            if made:
                os.fchmod(fd, leaf_mode if index == len(parts) - 1 else 0o755)
                if on_create is not None:
                    on_create(fd)
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise error(base)
        if (tighten and parts and st.st_uid == os.geteuid()
                and stat.S_IMODE(st.st_mode) & ~leaf_mode):
            os.fchmod(fd, stat.S_IMODE(st.st_mode) & leaf_mode)
    except BaseException:
        os.close(fd)
        raise
    return fd


def exact_name(dir_fd: int, name: str) -> bool:
    """`name` itself, byte for byte, is in the folder's listing. On a
    case-insensitive disk (Docker Desktop on macOS) an open of `session_x` also
    reaches `SESSION_X`, which route_key keeps distinct: a name derived from a
    route key or a stem is only ever opened, made or deleted after this check
    (CONTRACTS §1). On a case-sensitive disk it never fails for a name that exists."""
    try:
        return name in os.listdir(dir_fd)
    except OSError:
        return False


def open_dir_exact(base, parts: Iterable[str]) -> int:
    """open_dir_nofollow, each component first checked with exact_name: a
    component only a case variant matches is missing (FileNotFoundError)."""
    fd = open_dir_nofollow(base, ())
    try:
        for name in parts:
            if not exact_name(fd, name):
                raise FileNotFoundError(errno.ENOENT, f"no folder named exactly {name!r}")
            child = open_dir_nofollow(fd, (name,))
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def entry_dir_parts(project_id: str, group: str) -> tuple:
    """The components of a group's folder below the root."""
    return ("projects", project_id, group)


def open_entry_dir(root: str, project_id: str, group: str, create: bool = False) -> int:
    """The descriptor of `projects/<pid>/<group>/`, made (0755, given to the
    root's owner) when `create`. Raises OSError (UnsafePath included)."""
    return open_dir_nofollow(
        root, entry_dir_parts(project_id, group), create, leaf_mode=DIR_MODE,
        on_create=lambda fd: chown_to_root_owner(fd, root=root))


_detail_fallback_logged = False


def make_detail_dir(root: str, project_id: str, group: str, stem: str, *,
                    owner_uid: Optional[int] = None) -> None:
    """Make a scan entry's empty `<stem>.detail/`, 0755, given to the root's
    owner. A scan that runs as a non-root user with every capability dropped
    (TruffleHog) cannot write a folder of the host user's, so `owner_uid` gives
    the folder to that uid instead; if the disk refuses the chown, the folder is
    opened to everyone (as that scan's job folder already is) rather than left
    unwritable. The sweeper gives it back to the root's owner once the scan has
    ended, whether it then redacts the folder or not.

    The name must be new: a folder already there was made by someone else (the
    agent writes under the same root) and is never bound. Raises OSError."""
    global _detail_fallback_logged
    group_fd = open_entry_dir(root, project_id, group, create=True)
    try:
        name = f"{stem}{DETAIL_SUFFIX}"
        os.mkdir(name, 0o700, dir_fd=group_fd)
        fd = os.open(name, _DIR_FLAGS, dir_fd=group_fd)
        try:
            os.fchmod(fd, DIR_MODE)
            if owner_uid is None:
                chown_to_root_owner(fd, root=root)
                return
            try:
                os.fchown(fd, owner_uid, owner_uid)
            except OSError as e:
                os.fchmod(fd, 0o777)
                if not _detail_fallback_logged:
                    _detail_fallback_logged = True
                    logger.warning(f"[logs] could not give a detail folder to uid {owner_uid} ({e}); "
                                   f"it is world-writable until the sweeper redacts it. Logged once.")
        finally:
            os.close(fd)
    finally:
        os.close(group_fd)


def read_json_nofollow(dir_fd: int, name: str, max_bytes: int = 1024 * 1024) -> Optional[dict]:
    """A JSON object file in a folder, or None when it is missing, not a regular
    file, too big, or not a JSON object: a bad meta reads as unknown."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=dir_fd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks, left = [], max_bytes + 1
        while left > 0:
            chunk = os.read(fd, min(left, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        data = json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    return data if isinstance(data, dict) else None


def write_json_atomic(dir_fd: int, name: str, data: dict, *, root: Optional[str] = None) -> None:
    """Write `name` in a folder as a temp file then rename it over, so a reader
    or a crash never sees half a document. The temp name starts with a dot,
    which no stem can, so a listing never mistakes it for an entry. Raises
    OSError; a failed write leaves no temp file."""
    payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    tmp = f".{name}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 FILE_MODE, dir_fd=dir_fd)
    try:
        try:
            os.fchmod(fd, FILE_MODE)
            chown_to_root_owner(fd, root=root)
            view = memoryview(payload)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except OSError:
            pass
        raise


# --- One lock per entry ----------------------------------------------------------

class _EntryLock:
    """A plain lock that a weak registry can drop once nobody holds it."""

    __slots__ = ("_lock", "__weakref__")

    def __init__(self):
        self._lock = threading.Lock()

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        return self._lock.acquire(blocking, timeout)

    def release(self) -> None:
        self._lock.release()

    def locked(self) -> bool:
        return self._lock.locked()

    def __enter__(self):
        self._lock.acquire()
        return self

    def __exit__(self, *exc):
        self._lock.release()
        return False


_entry_locks: "weakref.WeakValueDictionary[tuple, _EntryLock]" = weakref.WeakValueDictionary()
_entry_locks_guard = threading.Lock()


def entry_lock(project_id: str, group: str, stem: str) -> _EntryLock:
    """The one lock of an entry, shared by the archiver's poll, its
    finalize_sync, the file service's delete and the sweeper, so none of them
    writes, compresses or deletes an entry another is in the middle of. The same
    object for the same entry while anyone holds it."""
    key = (project_id, group, stem)
    with _entry_locks_guard:
        lock = _entry_locks.get(key)
        if lock is None:
            lock = _EntryLock()
            _entry_locks[key] = lock
        return lock


# --- Route keys (CONTRACTS §1) -----------------------------------------------------

_ROUTE_KEY_SAFE = re.compile(r"[A-Za-z0-9_-]{1,120}")
ROUTE_KEY_PREFIX = "h--"


def route_key(raw: str) -> str:
    """The folder (or stem part) an agent route id is written under: a chat
    session id, a Triage logId, a CodeFix session id. The agent, this process and
    the webapp apply exactly this rule. It is injective, so two ids never share a
    folder: a safe id is itself, anything else (a safe id with the hash prefix
    included) is the prefix and 40 hex of its SHA-256. Never reversed: whoever
    holds the raw id computes the key."""
    if _ROUTE_KEY_SAFE.fullmatch(raw) and not raw.startswith(ROUTE_KEY_PREFIX):
        return raw
    return ROUTE_KEY_PREFIX + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


# --- One lock per project ------------------------------------------------------------

_project_locks: "weakref.WeakValueDictionary[str, _EntryLock]" = weakref.WeakValueDictionary()
_project_guard = threading.Lock()
_deleting: dict = {}
_deleted: "OrderedDict[str, None]" = OrderedDict()
_DELETED_MEMORY = 4096


def project_lock(project_id: str) -> _EntryLock:
    """The lock of a whole project folder. Whoever removes the folder (the file
    service's project delete, the sweeper's gone-project step) holds it, and so
    does whatever works in it for long or makes files in it (the sweeper's
    per-project steps), so a removal never meets a gzip's temp file
    or a folder made again behind it. Taken before any entry lock, never after
    one; not reentrant."""
    with _project_guard:
        lock = _project_locks.get(project_id)
        if lock is None:
            lock = _EntryLock()
            _project_locks[project_id] = lock
        return lock


@contextmanager
def deleting_project(project_id: str):
    """Mark a project as being deleted, taken BEFORE its project_lock: a long step
    holding the lock (a gzip) sees project_deleting() at its next chunk and lets
    go, so the delete does not wait for it. From then on the project counts as
    deleted for this process's life (project_gone), so the sweeper's orphan step,
    which listed the project's chat folders before the delete, leaves alone
    whatever is made there again afterwards."""
    with _project_guard:
        _deleting[project_id] = _deleting.get(project_id, 0) + 1
    try:
        yield
    finally:
        with _project_guard:
            left = _deleting.pop(project_id) - 1
            if left:
                _deleting[project_id] = left
            _deleted[project_id] = None
            _deleted.move_to_end(project_id)
            while len(_deleted) > _DELETED_MEMORY:
                _deleted.popitem(last=False)


def project_deleting(project_id: str) -> bool:
    with _project_guard:
        return project_id in _deleting


def project_gone(project_id: str) -> bool:
    """Being deleted now, or deleted earlier in this process's life."""
    with _project_guard:
        return project_id in _deleting or project_id in _deleted
