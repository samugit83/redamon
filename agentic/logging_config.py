"""
RedAmon Agent Logging Configuration

Console output, plus one rotating file per run under the logs root (mounted at
/redamon-logs): a chat session's projects/<pid>/agent/<key>/, a Triage run's
projects/<pid>/triage/<ts>_<key>.log, a CodeFix session's
projects/<pid>/codefix/<ts>_<key>.log (each <key> is route_key of the session id or
log id), and system/agent/ for records that belong to no run. Which file a record
lands in is the current_log_route ContextVar (agent_context), set where each run
starts; its size is current_log_policy.
"""
import errno
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import sys
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Callable, Optional

from agent_context import (
    LOG_STREAMS,
    LogPolicy,
    current_log_policy,
    current_log_route,
    log_policy_from_settings,
)
from log_redaction import REDACTION_VERSION
from project_settings import DEFAULT_AGENT_SETTINGS, get_setting

# =============================================================================
# I5 — secret redaction filter
# =============================================================================
# Scrub known token shapes from EVERY log record before any handler writes, so a
# future exception (SDK error, clone URL, header dump) carrying a secret cannot
# land in a log file in cleartext.
# The patterns live in log_redaction, whose byte-identical copy the orchestrator
# runs; callers keep importing these names from here.
from log_redaction import (  # noqa: F401
    _REDACT_PATTERNS,
    _REDACTED,
    _redact_text,
    redact_text,
)


def _format_exc_info(exc_info) -> str:
    import traceback
    return "".join(traceback.format_exception(*exc_info)).rstrip("\n")


class RedactingFilter(logging.Filter):
    """Rewrite token-shaped substrings in the formatted message + args to
    ``[REDACTED]``. Attached to every handler this module creates."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = _redact_text(record.msg)
            if record.args:
                if isinstance(record.args, dict):
                    record.args = {k: _redact_text(v) if isinstance(v, str) else v
                                   for k, v in record.args.items()}
                else:
                    record.args = tuple(_redact_text(a) if isinstance(a, str) else a
                                        for a in record.args)
            # `logger.exception(...)` puts the provider's own message and the
            # frames in exc_info, which the formatter appends AFTER msg/args.
            # Redacting only the message left the traceback in cleartext, which
            # is exactly where an SDK puts the key it was called with.
            if record.exc_info:
                record.exc_text = _redact_text(
                    record.exc_text or _format_exc_info(record.exc_info)
                )
                record.exc_info = None
            if getattr(record, "stack_info", None):
                record.stack_info = _redact_text(record.stack_info)
        except Exception:
            # Redaction must never break logging.
            pass
        return True


_REDACTING_FILTER = RedactingFilter()


# =============================================================================
# LOGGING SETTINGS
# =============================================================================

# The logs root, shared with the orchestrator (which lists, serves and deletes what is
# written here). docker-compose.yml mounts ./logs at this path.
LOG_ROOT = Path(os.environ.get("REDAMON_LOGS_DIR", "/redamon-logs"))

# /app/logs: the flat layout of every release before the logs root, kept for a stack
# whose compose file has no ./logs mount yet. The MCP presets' data lives here too.
LOG_DIR = Path(__file__).parent / "logs"
LOG_FILE_NAME = "agent.log"

# What a record outside every run's context gets, and a run whose settings never
# loaded: never get_setting, whose answer there is the last project any task loaded.
DEFAULT_LOG_POLICY = log_policy_from_settings(DEFAULT_AGENT_SETTINGS)

# A route closed by /agent-session/stop sends its late records to system/agent/ this
# long, instead of recreating the folder a conversation delete removes next.
TOMBSTONE_SECONDS = 600

# Per-route state kept in memory (a Triage or CodeFix entry's timestamp, the streams an
# agent meta lists). An evicted Triage route that logs again starts a new file.
_ROUTE_STATE_CAP = 4096

# Log levels
FILE_LOG_LEVEL = logging.DEBUG
CONSOLE_LOG_LEVEL = logging.INFO

# Log format
LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Detailed format for file (includes more context)
FILE_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)-25s | %(funcName)-20s | %(message)s"

# The one filter of filename parts, kept as PerSessionRoutingHandler._SAFE (the
# orchestrator's layout copies it); a route key never goes through it (route_key below).
_SAFE = re.compile(r"[^A-Za-z0-9_-]")
_PROJECT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ROUTE_KEY = re.compile(r"[A-Za-z0-9_-]{1,120}")

# The CodeFix and Triage logs an older image wrote inside the container (not mounted,
# lost at every recreate), copied once to system/agent/legacy/ at startup.
LEGACY_MODULE_LOG_DIRS = (
    ("cypherfix_codefix", Path(__file__).parent / "cypherfix_codefix" / "logs"),
    ("cypherfix_triage", Path(__file__).parent / "cypherfix_triage" / "logs"),
)
LEGACY_COPY_MARKER = ".cypherfix-logs-copied-v1"

# Every folder and file under the root is opened one component at a time, never through
# a link: whoever plants one (a link, a FIFO) gets the record diverted, never written
# where the link points.
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# O_NONBLOCK: a FIFO planted in a file's place refuses the open (ENXIO) instead of
# blocking the logging thread until someone reads it.
_FILE_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_REFUSED_ERRNOS = {errno.ELOOP, errno.ENOTDIR, errno.ENXIO}

_logger = logging.getLogger(__name__)


def route_key(raw: str) -> str:
    """The folder or stem part of a route key (CONTRACTS.md §1): the id itself when it
    is already a safe name, else a hash of it. Injective, so two ids never share a log
    (a lossy filter made `session.abc` and `session_abc` one folder). The orchestrator
    and the webapp apply the same rule to the raw id from the database."""
    if _ROUTE_KEY.fullmatch(raw) and not raw.startswith("h--"):
        return raw
    return "h--" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _logs_root_usable(root: Path) -> bool:
    try:
        return root.is_dir() and os.access(root, os.W_OK | os.X_OK)
    except OSError:
        return False


class _RouteRefused(OSError):
    """A route's file cannot be written where it belongs: a link or another non-file in
    its path ("link"), or an entry that vanished after it was first written ("vanished").
    The route's records go to the system file instead."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _own_fd(fd: int, mode: int, root: Path, refused: Callable[[str], None]) -> None:
    """Give what a writer created to the owner of the logs root, so the person who owns
    ./logs can open and delete it without sudo. By descriptor, so a link never redirects
    it. A refusal (Docker Desktop's file sharing, rootless Docker) is reported, never
    raised."""
    try:
        os.fchmod(fd, mode)
    except OSError:
        pass
    try:
        st = os.stat(root)
        os.fchown(fd, st.st_uid, st.st_gid)
    except OSError as exc:
        refused(f"Could not give the agent's log files to the owner of {root} "
                f"({exc.__class__.__name__}); they stay owned by the agent's user")


def _exact_name_at(dir_fd: int, name: str) -> bool:
    """Whether the folder lists `name` with exactly this spelling. On a case-insensitive
    disk (Docker Desktop on macOS) an open of `session_x` succeeds on `SESSION_X`, which
    route_key keeps apart: another person's folder (CONTRACTS.md §1)."""
    try:
        return name in os.listdir(dir_fd)
    except OSError:
        return False


def _open_folder(root: Path, folders: tuple, create: bool, own: Callable[[int], None],
                 exact_last: bool = False) -> int:
    """A descriptor of root/<folders>, each component opened without following a link
    and, when `create`, made (0755, owned) when missing. A link or a file in a folder's
    place raises _RouteRefused("link"); a missing folder, when not `create`,
    _RouteRefused("vanished"). With `exact_last` (a name made from a route key), a last
    folder that already existed must be listed with its exact spelling, else
    _RouteRefused("case")."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index, part in enumerate(folders):
            made = False
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                    made = True
                except FileExistsError:
                    pass
            try:
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError as exc:
                if create:
                    raise
                raise _RouteRefused("vanished") from exc
            except OSError as exc:
                if exc.errno in _REFUSED_ERRNOS:
                    raise _RouteRefused("link") from exc
                raise
            if exact_last and not made and index == len(folders) - 1 and not _exact_name_at(fd, part):
                os.close(child)
                raise _RouteRefused("case")
            os.close(fd)
            fd = child
            if made:
                own(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_file(dir_fd: int, name: str, create: bool, exact: bool = False):
    """(descriptor, created) of a regular file in an open folder, never through a link.
    With `exact` (a name made from a route key), a file that already existed must be
    listed with its exact spelling, else _RouteRefused("case")."""
    for _attempt in range(2):
        if create:
            try:
                return os.open(name, _FILE_FLAGS | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=dir_fd), True
            except FileExistsError:
                pass
        try:
            fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
        except FileNotFoundError as exc:
            if create:
                continue        # removed between the two opens: create it
            raise _RouteRefused("vanished") from exc
        except OSError as exc:
            if exc.errno in _REFUSED_ERRNOS:
                raise _RouteRefused("link") from exc
            raise
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise _RouteRefused("link")
        if exact and not _exact_name_at(dir_fd, name):
            os.close(fd)
            raise _RouteRefused("case")
        return fd, False
    raise FileNotFoundError(name)


def _exists_at(dir_fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _presence_at(dir_fd: int, name: str) -> str:
    """"absent", "exact", or "other": a name of another spelling answers for it (a
    case-insensitive disk)."""
    if not _exists_at(dir_fd, name):
        return "absent"
    return "exact" if _exact_name_at(dir_fd, name) else "other"


def _remove_at(dir_fd: int, name: str) -> None:
    try:
        os.remove(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass


def _read_json_at(dir_fd: int, name: str) -> Optional[dict]:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(os.dup(fd), encoding="utf-8") as fh:
            value = json.load(fh)
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    return value if isinstance(value, dict) else None


# =============================================================================
# Per-run file routing
# =============================================================================
class _RouteBook:
    """What the prose and the events routing handlers share about each route: where
    its files go, its entry's timestamp, its meta, and the closed or diverted routes.

    `layout` is "projects" (the logs root) or "flat" (/app/logs, the layout of an older
    stack: agent.<key>.log, triage.<key>.log, codefix.<key>.log, no meta).
    """

    def __init__(self, root: Path, layout: str = "projects", prose_routed: bool = True):
        self.root = Path(root)
        self.layout = layout
        # False when LOG_PER_SESSION is off: no Triage or CodeFix log exists, so
        # update_route_meta writes none of their metas. The events stream still routes
        # to the session folders, whose meta the events handler writes.
        self.prose_routed = prose_routed
        self._lock = threading.RLock()
        self._states: "OrderedDict[tuple, dict]" = OrderedDict()
        self._tombstones: dict = {}
        self._diverted: "OrderedDict[tuple, str]" = OrderedDict()
        self._handlers: list = []
        self._notices: list = []
        self._noticed: set = set()

    # --- routes ---------------------------------------------------------------
    def valid(self, route) -> bool:
        if not (isinstance(route, tuple) and len(route) == 3
                and all(isinstance(part, str) and part for part in route)):
            return False
        project_id, stream, _key = route
        if stream not in LOG_STREAMS:
            return False
        return self.layout == "flat" or bool(_PROJECT_ID.match(project_id))

    def _state(self, route) -> dict:
        with self._lock:
            state = self._states.get(route)
            if state is None:
                # log_written / meta_written: that file of the entry existed once; a
                # Triage or CodeFix file that disappears after that is never made again.
                state = {"stamp": None, "streams": set(), "log_written": False, "meta_written": False}
                self._states[route] = state
                while len(self._states) > _ROUTE_STATE_CAP:
                    self._states.popitem(last=False)
            else:
                self._states.move_to_end(route)
            return state

    def stamp(self, route) -> str:
        """The timestamp in a Triage or CodeFix entry's name: fixed by the route's first
        record (or meta update) and reused by every later one."""
        with self._lock:
            state = self._state(route)
            if state["stamp"] is None:
                state["stamp"] = _utc_stamp()
            return state["stamp"]

    def tombstoned(self, route) -> bool:
        if not self._tombstones:
            return False
        with self._lock:
            until = self._tombstones.get(route)
            if until is None:
                return False
            if until > time.monotonic():
                return True
            del self._tombstones[route]
            return False

    def tombstone(self, route) -> None:
        with self._lock:
            now = time.monotonic()
            for old in [r for r, until in self._tombstones.items() if until <= now]:
                del self._tombstones[old]
            self._tombstones[route] = now + TOMBSTONE_SECONDS

    def diverted(self, route) -> bool:
        return bool(self._diverted) and route in self._diverted

    def divert(self, route, reason: str) -> None:
        with self._lock:
            self._diverted[route] = reason
            while len(self._diverted) > _ROUTE_STATE_CAP:
                self._diverted.popitem(last=False)
        if reason == "link":
            self.notice_once(f"link:{route}",
                             f"A link or another non-file sits in the path of the {route[1]} log "
                             f"{route_key(route[2])} of project {route[0]}: its records go to "
                             f"system/agent/ instead")
        elif reason == "case":
            self.notice_once(f"case:{route}",
                             f"The {route[1]} log {route_key(route[2])} of project {route[0]} "
                             f"opens a folder or file listed under another spelling (a "
                             f"case-insensitive disk): its records go to system/agent/ instead")

    def exact_names(self, route) -> tuple:
        """(the last folder, the file) of a route's paths whose names come from its key,
        and so must be listed with their exact spelling."""
        if route is None:
            return False, False
        if self.layout == "flat" or route[1] != "agent":
            return False, True
        return True, False

    def begin(self, route) -> None:
        """A new run of the route: a closed or diverted route logs to its own place
        again, and a Triage or CodeFix entry deleted since its last run starts anew."""
        with self._lock:
            self._tombstones.pop(route, None)
            self._diverted.pop(route, None)
            state = self._states.get(route)
            if (state is None or not (state["log_written"] or state["meta_written"]) or route[1] == "agent"
                    or self.layout != "projects" or not self.valid(route)):
                return
            if not self._entry_exists(route):
                del self._states[route]

    def may_create(self, route) -> bool:
        if route is None or self.layout != "projects" or route[1] == "agent":
            return True
        return not self._state(route)["log_written"]

    def system_parts(self, kind: str) -> tuple:
        name = "agent.events.jsonl" if kind == "events" else LOG_FILE_NAME
        return ("system", "agent", name) if self.layout == "projects" else (name,)

    def _entry(self, route) -> dict:
        project_id, stream, key = route
        name = route_key(key)
        if stream == "agent":
            return {"folder": ("projects", project_id, "agent", name), "meta": "meta.json",
                    "id": f"agent/{name}", "files": {"prose": "session.log", "events": "events.jsonl"}}
        stem = f"{self.stamp(route)}_{name}"
        # A Triage or CodeFix entry is one log: its events (triage_run) stay in the
        # system events file, as they did before the logs root.
        return {"folder": ("projects", project_id, stream), "meta": f"{stem}.meta.json",
                "id": f"{stream}/{stem}", "files": {"prose": f"{stem}.log"}}

    def _entry_exists(self, route) -> bool:
        entry = self._entry(route)
        try:
            fd = self.open_folder(entry["folder"], create=False)
        except OSError:
            return False
        try:
            return (_presence_at(fd, entry["meta"]) == "exact"
                    or _presence_at(fd, entry["files"]["prose"]) == "exact")
        finally:
            os.close(fd)

    def target(self, route, kind: str):
        """(path parts under the root, the route or None) for a record of `kind`
        ("prose" or "events")."""
        if (route is None or not self.valid(route) or self.tombstoned(route)
                or self.diverted(route)):
            return self.system_parts(kind), None
        if self.layout == "flat":
            _project_id, stream, key = route
            name = route_key(key)
            if kind == "events":
                if stream != "agent":
                    return self.system_parts(kind), None
                return (f"agent.{name}.events.jsonl",), route
            return (f"{stream}.{name}.log",), route
        entry = self._entry(route)
        name = entry["files"].get(kind)
        if name is None:
            return self.system_parts(kind), None
        return entry["folder"] + (name,), route

    # --- folders, ownership, notices ----------------------------------------
    def own_fd(self, fd: int, mode: int) -> None:
        _own_fd(fd, mode, self.root, lambda text: self.notice_once("chown", text))

    def open_folder(self, folders: tuple, create: bool = True, exact_last: bool = False) -> int:
        return _open_folder(self.root, folders, create, lambda fd: self.own_fd(fd, 0o755), exact_last)

    def notice_once(self, key: str, text: str) -> None:
        with self._lock:
            if key in self._noticed:
                return
            self._noticed.add(key)
            self._notices.append(text)

    def flush_notices(self) -> None:
        """Log the pending notices. Called outside every handler's own cache lock: the
        warning goes back through the routing handlers."""
        if not self._notices:
            return
        with self._lock:
            pending, self._notices = self._notices, []
        for text in pending:
            _logger.warning(text)

    # --- meta ----------------------------------------------------------------
    def _base_meta(self, route, entry: dict, level: str) -> dict:
        project_id, stream, key = route
        meta = {"schema": 1, "id": entry["id"], "project_id": project_id, "group": stream}
        if stream == "agent":
            meta.update(session_id=key, started_at=_utc_iso(), streams=[], migrated=False)
        else:
            meta["kind"] = stream
            meta["log_id" if stream == "triage" else "codefix_session_id"] = key
            meta.update(level=level, status="running", started_at=_utc_iso(), finished_at=None,
                        redaction=REDACTION_VERSION)
        return meta

    def _write_meta(self, dir_fd: int, name: str, meta: dict) -> None:
        tmp = f".{name}.{os.urandom(6).hex()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o644, dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(meta, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                # Owned before it takes the meta's name, so a reader never sees it root-owned.
                self.own_fd(fh.fileno(), 0o644)
            # A rename replaces a link in the meta's place; it never writes through it.
            os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            _remove_at(dir_fd, tmp)
            raise

    def opened(self, route, kind: str, level: str) -> None:
        """A routed file is open: it may not be made again once gone (Triage, CodeFix),
        and its meta is written when missing."""
        if kind == "prose":
            self._state(route)["log_written"] = True
        self.ensure_meta(route, kind, level)

    def ensure_meta(self, route, kind: str, level: str) -> None:
        """Write the route's meta when it is missing; add `kind`'s file to an agent
        meta's streams the first time this process writes it."""
        if self.layout != "projects":
            return
        with self._lock:
            entry = self._entry(route)
            stream_name = entry["files"].get(kind)
            state = self._state(route)
            exact_folder, exact_file = self.exact_names(route)
            fd = self.open_folder(entry["folder"], create=True, exact_last=exact_folder)
            try:
                presence = _presence_at(fd, entry["meta"])
                if presence == "other" and exact_file:
                    # Another entry's meta answers for this stem: never written over.
                    raise _RouteRefused("case")
                missing = presence == "absent"
                meta = None if missing else _read_json_at(fd, entry["meta"])
                if meta is None:
                    if missing and state["meta_written"] and route[1] != "agent":
                        return
                    meta = self._base_meta(route, entry, level)
                    # A meta written again (its folder was deleted under a running session)
                    # lists only what this process writes from now on.
                    state["streams"] = set()
                    if route[1] == "agent" and stream_name:
                        meta["streams"] = [stream_name]
                    self._write_meta(fd, entry["meta"], meta)
                elif route[1] == "agent" and stream_name and stream_name not in state["streams"]:
                    streams = [s for s in meta.get("streams") or [] if isinstance(s, str)]
                    if stream_name not in streams:
                        meta["streams"] = streams + [stream_name]
                        self._write_meta(fd, entry["meta"], meta)
                if stream_name:
                    state["streams"].add(stream_name)
                state["meta_written"] = True
            finally:
                os.close(fd)

    def update_meta(self, route, fields: dict, level: str) -> bool:
        if self.layout != "projects" or not self.prose_routed:
            return False
        if not self.valid(route) or self.tombstoned(route) or self.diverted(route):
            return False
        with self._lock:
            state = self._state(route)
            entry = self._entry(route)
            exact_folder, exact_file = self.exact_names(route)
            try:
                fd = self.open_folder(entry["folder"], create=not state["meta_written"],
                                      exact_last=exact_folder)
            except _RouteRefused as refused:
                if refused.reason == "case":
                    self.divert(route, "case")
                return False
            try:
                presence = _presence_at(fd, entry["meta"])
                if presence == "other" and exact_file:
                    self.divert(route, "case")
                    return False
                missing = presence == "absent"
                meta = None if missing else _read_json_at(fd, entry["meta"])
                if meta is None:
                    if missing and state["meta_written"]:
                        # Deleted after it was first written (a teardown, a delete):
                        # a late update never brings the entry back.
                        return False
                    meta = self._base_meta(route, entry, level)
                meta.update(fields)
                self._write_meta(fd, entry["meta"], meta)
                state["meta_written"] = True
                return True
            finally:
                os.close(fd)

    # --- handlers ------------------------------------------------------------
    def register(self, handler) -> None:
        with self._lock:
            self._handlers.append(handler)

    def close(self, route, tombstone: bool) -> None:
        if tombstone:
            self.tombstone(route)
        with self._lock:
            handlers = list(self._handlers)
        for handler in handlers:
            handler.close_route(route)


class WatchedRotatingFileHandler(RotatingFileHandler):
    """A RotatingFileHandler that reopens its file when it was deleted or replaced
    underneath (WatchedFileHandler's check: one lstat per record), so a log the
    orchestrator, the sweeper or a person removed is written again instead of to an
    unlinked inode.

    Its folder comes from `open_folder(create)` and every open, rename and removal is
    relative to that descriptor, so no link in the path is followed. `may_create` says
    whether a missing file may be made (an entry deleted after its first write may not);
    `exact_name`: the file's name comes from a route key, so an existing file must be
    listed with that exact spelling (checked once per open, not per record); `own(fd)`
    gets a created file; `opened(created)` hears each open; `failed(exc, record)` hears
    a write that raised, instead of logging's traceback on stderr."""

    def __init__(self, filename: str, max_bytes: int, backups: int,
                 open_folder: Callable[[bool], int],
                 may_create: Optional[Callable[[], bool]] = None,
                 own: Optional[Callable[[int], None]] = None,
                 opened: Optional[Callable[[bool], None]] = None,
                 failed: Optional[Callable[[BaseException, logging.LogRecord], None]] = None,
                 exact_name: bool = False):
        self._dev = self._ino = -1
        self._exact_name = exact_name
        self._open_folder = open_folder
        self._may_create = may_create
        self._own = own
        self._opened = opened
        self._failed = failed
        self._rotated = False
        super().__init__(filename=filename, maxBytes=max_bytes, backupCount=backups,
                         encoding="utf-8", delay=True)
        self._name = os.path.basename(self.baseFilename)

    def handleError(self, record):
        if self._failed is None:
            return super().handleError(record)
        self._failed(sys.exc_info()[1], record)

    def _open(self):
        # The file this handler rotated away is made again; any other missing file only
        # when the route still allows it.
        create = self._rotated or self._may_create is None or self._may_create()
        dir_fd = self._open_folder(create)
        try:
            fd, created = _open_file(dir_fd, self._name, create, exact=self._exact_name)
        finally:
            os.close(dir_fd)
        self._rotated = False
        try:
            if created and self._own is not None:
                self._own(fd)
            st = os.fstat(fd)
            self._dev, self._ino = st.st_dev, st.st_ino
            stream = os.fdopen(fd, self.mode, encoding=self.encoding, errors=self.errors)
        except BaseException:
            os.close(fd)
            raise
        if self._opened is not None:
            try:
                self._opened(created)
            except BaseException:
                stream.close()
                raise
        return stream

    def _reopen_if_needed(self) -> None:
        if self.stream is None:
            return
        try:
            st = os.lstat(self.baseFilename)
            if (st.st_dev, st.st_ino) == (self._dev, self._ino):
                return
        except FileNotFoundError:
            pass
        except OSError:
            return
        try:
            self.stream.close()
        except Exception:
            pass
        # Opened again (folders and meta included) by the emit that follows.
        self.stream = None

    def doRollover(self):
        if self.stream:
            self.stream.close()
            self.stream = None
        dir_fd = self._open_folder(True)
        try:
            name = self._name
            if self.backupCount <= 0:
                # RotatingFileHandler with no backups reopens the same file and lets it
                # grow past maxBytes; "keep 0 backups" means start the file again.
                _remove_at(dir_fd, name)
            else:
                for i in range(self.backupCount - 1, 0, -1):
                    src, dst = f"{name}.{i}", f"{name}.{i + 1}"
                    if _exists_at(dir_fd, src):
                        _remove_at(dir_fd, dst)
                        os.rename(src, dst, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                _remove_at(dir_fd, f"{name}.1")
                if _exists_at(dir_fd, name):
                    os.rename(name, f"{name}.1", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        self._rotated = True

    def emit(self, record):
        self._reopen_if_needed()
        super().emit(record)


class PerSessionRoutingHandler(logging.Handler):
    """Fans records out to one WatchedRotatingFileHandler per route, by the
    current_log_route ContextVar; records with no route go to the system file.

    Inner handlers are created lazily, each with the max_bytes / backups of the policy
    in force where its first record was logged, and cached with LRU eviction so the
    open file descriptors stay bounded on a long-lived server. `kind` is "prose" (the
    readable log) or "events" (session_events' JSON lines).
    """

    _SAFE = _SAFE

    def __init__(self, book: _RouteBook, kind: str, formatter, max_open: int = 64):
        super().__init__(level=FILE_LOG_LEVEL)
        self._book = book
        self._kind = kind
        self._formatter = formatter
        self._max_open = max(2, max_open)
        self._system = book.system_parts(kind)
        self._handlers: "OrderedDict[tuple, WatchedRotatingFileHandler]" = OrderedDict()
        self._routes: dict = {}
        self._lock = threading.Lock()
        book.register(self)

    def _get_handler(self, parts: tuple, route, policy: LogPolicy) -> WatchedRotatingFileHandler:
        with self._lock:
            handler = self._handlers.get(parts)
            if handler is not None:
                self._handlers.move_to_end(parts)
                return handler
            book, kind = self._book, self._kind

            def opened(created: bool) -> None:
                if route is not None:
                    book.opened(route, kind, policy.level)

            exact_folder, exact_file = book.exact_names(route)
            handler = WatchedRotatingFileHandler(
                str(book.root.joinpath(*parts)), policy.max_bytes, policy.backups,
                open_folder=lambda create: book.open_folder(parts[:-1], create, exact_folder),
                may_create=lambda: book.may_create(route),
                own=lambda fd: book.own_fd(fd, 0o644),
                opened=opened,
                failed=lambda exc, record: self._failed(exc, record, route),
                exact_name=exact_file,
            )
            handler.setLevel(FILE_LOG_LEVEL)
            handler.setFormatter(self._formatter)
            handler.addFilter(_REDACTING_FILTER)  # I5 — redact per-run files too
            self._handlers[parts] = handler
            self._routes[parts] = route
            # Evict least-recently-used handlers beyond the cap; never the system file.
            while len(self._handlers) > self._max_open:
                old_parts = next(iter(self._handlers))
                if old_parts == self._system:
                    self._handlers.move_to_end(old_parts)
                    continue
                old_handler = self._handlers.pop(old_parts)
                self._routes.pop(old_parts, None)
                try:
                    old_handler.close()
                except Exception:
                    pass
            return handler

    def emit(self, record: logging.LogRecord) -> None:
        try:
            route = current_log_route.get()
        except Exception:
            route = None
        routed = None
        try:
            parts, routed = self._book.target(route, self._kind)
            # The system file is every run's: one run's policy never sizes it.
            policy = (current_log_policy.get() or DEFAULT_LOG_POLICY) if routed else DEFAULT_LOG_POLICY
            self._get_handler(parts, routed, policy).handle(record)
        except Exception as exc:
            self._failed(exc, record, routed)
        self._book.flush_notices()

    def _failed(self, exc: Optional[BaseException], record=None, route=None) -> None:
        if isinstance(exc, _RouteRefused) and route is not None:
            # Only this handler's own cache is touched: closing another handler's here
            # would take its lock inside this one's.
            self._book.divert(route, exc.reason)
            self._drop(route)
            if record is not None:
                try:
                    self._get_handler(self._system, None, DEFAULT_LOG_POLICY).handle(record)
                except Exception:
                    pass
            return
        # Said once per kind of failure (a logs root removed under the mount would
        # otherwise print a traceback for every record); the console still has it.
        name = exc.__class__.__name__ if exc is not None else "Error"
        self._book.notice_once(f"write:{self._kind}:{name}",
                               f"Could not write an agent log file under {self._book.root} "
                               f"({name}); its records reach the console only")

    def _drop(self, route) -> None:
        with self._lock:
            parts_of = [parts for parts, r in self._routes.items() if r == route]
            closing = [self._handlers.pop(parts) for parts in parts_of if parts in self._handlers]
            for parts in parts_of:
                self._routes.pop(parts, None)
        for handler in closing:
            try:
                handler.close()
            except Exception:
                pass

    def close_route(self, route) -> None:
        """Close the cached handlers of one route. Under the handler's own lock, which
        every emit holds, so no record is half way into a file being closed."""
        self.acquire()
        try:
            self._drop(route)
        finally:
            self.release()

    def flush(self) -> None:
        with self._lock:
            handlers = list(self._handlers.values())
        for handler in handlers:
            try:
                handler.flush()
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            for handler in self._handlers.values():
                try:
                    handler.close()
                except Exception:
                    pass
            self._handlers.clear()
            self._routes.clear()
        super().close()


# The routing state of the handlers setup_logging installed; None before it ran (unit
# tests, scripts), and every function below is then a no-op.
_BOOK: Optional[_RouteBook] = None


def _route(project_id, stream, key):
    return (str(project_id or ""), str(stream or ""), str(key or ""))


def bind_route(project_id: str, stream: str, key: str, policy: Optional[LogPolicy] = None,
               new_run: bool = True):
    """Send this task's records (and its child tasks') to the route's file. An empty part
    binds nothing (records go to the system file). `new_run` (a chat turn, a Triage or
    CodeFix run starting) also reopens a route /agent-session/stop closed or a write
    diverted; a caller that only reads the session's state passes False. Never raises."""
    route = _route(project_id, stream, key)
    bound = route if all(route) else None
    try:
        current_log_route.set(bound)
        if policy is not None:
            current_log_policy.set(policy)
        book = _BOOK
        if book is not None and bound is not None and new_run:
            book.begin(bound)
    except Exception:
        pass
    return bound


def close_route(project_id: str, stream: str, key: str) -> None:
    """Close the route's open files and send its late records to system/agent/ for ten
    minutes, so they never recreate the folder a conversation delete removes after its
    stop. A new run of the route (bind_route) ends that early. Never raises."""
    book = _BOOK
    if book is None:
        return
    try:
        book.close(_route(project_id, stream, key), tombstone=True)
    except Exception:
        pass
    book.flush_notices()


def release_route(project_id: str, stream: str, key: str) -> None:
    """Close the route's open files at the end of its run, without diverting later
    records: one more record opens its file again. Never raises."""
    book = _BOOK
    if book is None:
        return
    try:
        book.close(_route(project_id, stream, key), tombstone=False)
    except Exception:
        pass
    book.flush_notices()


def update_route_meta(project_id: str, stream: str, key: str, **fields) -> bool:
    """Merge `fields` into the route's meta, rewritten atomically (written whole first
    when the entry is new). Display data only: the webapp's database decides who reads
    a log. False when nothing was written: no logs root, a closed or diverted route, or
    an entry deleted since it was first written, which an update never brings back.
    Never raises."""
    book = _BOOK
    if book is None:
        return False
    try:
        policy = current_log_policy.get() or DEFAULT_LOG_POLICY
        return book.update_meta(_route(project_id, stream, key), fields, policy.level)
    except Exception:
        _logger.debug("log meta update failed", exc_info=True)
        return False
    finally:
        book.flush_notices()


def finish_route(project_id: str, stream: str, key: str, status: str, **fields) -> None:
    """The end of a Triage or CodeFix run: `status` and `finished_at` in its meta, then
    its file closed (release_route). Best effort, never raises."""
    update_route_meta(project_id, stream, key, status=status, finished_at=_utc_iso(), **fields)
    release_route(project_id, stream, key)


def copy_legacy_module_logs(root: Optional[Path] = None, sources=LEGACY_MODULE_LOG_DIRS) -> int:
    """Copy the CodeFix and Triage logs an older image wrote inside the container to
    <root>/system/agent/legacy/ (named <module>.<file>, never overwriting), once: a
    marker file makes every later start a no-op. Returns how many files were copied.
    Never raises, never fails startup."""
    root = LOG_ROOT if root is None else Path(root)
    try:
        if not _logs_root_usable(root):
            return 0

        def refused(text: str) -> None:
            _logger.warning(text)

        def own(fd: int, mode: int) -> None:
            _own_fd(fd, mode, root, refused)

        legacy_fd = _open_folder(root, ("system", "agent", "legacy"), True, lambda fd: own(fd, 0o755))
    except Exception as exc:
        _logger.warning(f"Could not copy the older CodeFix/Triage logs ({exc.__class__.__name__}); startup goes on")
        return 0
    try:
        if _exists_at(legacy_fd, LEGACY_COPY_MARKER):
            return 0
        copied = 0
        for module, folder in sources:
            folder = Path(folder)
            if not folder.is_dir():
                continue
            for src in sorted(folder.glob("*.log*")):
                dest = f"{module}.{src.name}"
                try:
                    fin = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                except OSError:
                    continue            # a link, or gone
                try:
                    if not stat.S_ISREG(os.fstat(fin).st_mode):
                        continue
                    try:
                        out, _created = _open_file(legacy_fd, dest, create=True)
                    except _RouteRefused:
                        continue
                    if not _created:
                        os.close(out)
                        continue        # never overwrite
                    try:
                        with os.fdopen(os.dup(fin), "rb") as rf, os.fdopen(out, "wb") as wf:
                            shutil.copyfileobj(rf, wf)
                            wf.flush()
                            own(wf.fileno(), 0o644)
                    except BaseException:
                        # A half copy would block the retry the missing marker promises.
                        _remove_at(legacy_fd, dest)
                        raise
                    copied += 1
                finally:
                    os.close(fin)
        marker, _created = _open_file(legacy_fd, LEGACY_COPY_MARKER, create=True)
        with os.fdopen(marker, "w", encoding="utf-8") as fh:
            fh.write(f"{_utc_iso()} {copied}\n")
            fh.flush()
            own(fh.fileno(), 0o644)
        if copied:
            _logger.info(f"Copied {copied} CodeFix/Triage log file(s) of an older image to "
                         f"{root / 'system' / 'agent' / 'legacy'}")
        return copied
    except Exception as exc:
        _logger.warning(f"Could not copy the older CodeFix/Triage logs ({exc.__class__.__name__}); startup goes on")
        return 0
    finally:
        os.close(legacy_fd)


def setup_logging(
    log_level: int = logging.INFO,
    log_to_console: bool = True,
    log_to_file: bool = True,
) -> None:
    """
    Configure logging for the RedAmon agent.

    Args:
        log_level: Minimum log level for console output
        log_to_console: Whether to output logs to console
        log_to_file: Whether to output logs to file with rotation
    """
    global _BOOK

    # A compose file without the ./logs mount (an older checkout) leaves no logs root:
    # keep the flat layout under /app/logs rather than lose the agent's logs.
    use_root = _logs_root_usable(LOG_ROOT)
    files_dir = LOG_ROOT if use_root else LOG_DIR
    if log_to_file and not use_root:
        LOG_DIR.mkdir(parents=True, exist_ok=True)

    # Get root logger for agentic module
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)  # Capture all levels, handlers will filter

    # Clear existing handlers to avoid duplicates. Close first so a re-init does
    # not leak the per-session routing handler's cached file descriptors.
    for _old in list(root_logger.handlers):
        try:
            _old.close()
        except Exception:
            pass
    root_logger.handlers.clear()

    # Console handler
    if log_to_console:
        console_handler = logging.StreamHandler()
        console_handler.setLevel(log_level)
        console_formatter = logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT)
        console_handler.setFormatter(console_formatter)
        console_handler.addFilter(_REDACTING_FILTER)  # I5
        root_logger.addHandler(console_handler)

    # One file per run when per-session routing is on (CodeFix and Triage included:
    # their loggers propagate here); one shared system file when it is off.
    book = None
    per_session = bool(get_setting('LOG_PER_SESSION', True))
    if log_to_file:
        book = _RouteBook(files_dir, "projects" if use_root else "flat", prose_routed=per_session)
        file_formatter = logging.Formatter(FILE_LOG_FORMAT, datefmt=LOG_DATE_FORMAT)
        if per_session:
            # The routed inner handlers each redact; the router itself just fans out.
            root_logger.addHandler(PerSessionRoutingHandler(book, "prose", file_formatter))
        else:
            parts = book.system_parts("prose")
            file_handler = WatchedRotatingFileHandler(
                str(files_dir.joinpath(*parts)), DEFAULT_LOG_POLICY.max_bytes, DEFAULT_LOG_POLICY.backups,
                open_folder=lambda create: book.open_folder(parts[:-1], create),
                own=lambda fd: book.own_fd(fd, 0o644),
            )
            file_handler.setLevel(FILE_LOG_LEVEL)
            file_handler.setFormatter(file_formatter)
            file_handler.addFilter(_REDACTING_FILTER)  # I5
            root_logger.addHandler(file_handler)

    # Reduce noise from third-party libraries
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    # The model SDKs run on the httpx2 fork (see llm_url_guard), whose loggers
    # are named apart from httpx's and would otherwise log every request at DEBUG.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    logging.getLogger("httpcore2").setLevel(logging.WARNING)
    logging.getLogger("openai").setLevel(logging.WARNING)
    logging.getLogger("anthropic").setLevel(logging.WARNING)
    logging.getLogger("langchain").setLevel(logging.INFO)
    logging.getLogger("langgraph").setLevel(logging.INFO)
    logging.getLogger("neo4j").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    # MCP client logs are very verbose - suppress them
    logging.getLogger("mcp").setLevel(logging.WARNING)
    logging.getLogger("mcp.client").setLevel(logging.WARNING)
    logging.getLogger("mcp.client.sse").setLevel(logging.WARNING)
    # websocket_api emits one DEBUG line per message sent + per ping/pong; at
    # DEBUG that floods the per-session file with thousands of housekeeping lines.
    logging.getLogger("websocket_api").setLevel(logging.INFO)

    # Structured per-session event stream (events.jsonl in the session's folder). The
    # 'session_events' logger is ALWAYS isolated from root (propagate=False) so
    # that log_event() — which callers invoke unconditionally — can never leak
    # JSON into the prose log or console, even when the stream is disabled. When
    # enabled it routes to per-session .jsonl files; when disabled it gets a
    # NullHandler so records are silently dropped (no lastResort to stderr).
    events_logger = logging.getLogger("session_events")
    events_logger.setLevel(logging.INFO)
    events_logger.propagate = False
    for _old in list(events_logger.handlers):  # close before clear: no FD leak on re-init
        try:
            _old.close()
        except Exception:
            pass
    events_logger.handlers.clear()
    if book is not None and get_setting('LOG_EVENT_STREAM', True):
        events_logger.addHandler(PerSessionRoutingHandler(
            book, "events", logging.Formatter("%(message)s"),  # message is already JSON
        ))
    else:
        events_logger.addHandler(logging.NullHandler())

    _BOOK = book

    logger = logging.getLogger(__name__)
    if book is None:
        logger.info("Logging configured - console only")
        return
    if not use_root:
        logger.warning(
            f"The logs root {LOG_ROOT} is not a writable folder (a docker-compose.yml without "
            f"its ./logs mount?): agent logs keep the flat layout under {LOG_DIR}")
    logger.info(f"Logging configured - root: {files_dir} ({book.layout} layout)")
    logger.info(f"Default max file size: {DEFAULT_LOG_POLICY.max_bytes / 1024 / 1024:.1f} MB, "
                f"backup count: {DEFAULT_LOG_POLICY.backups}")


def get_logger(name: str) -> logging.Logger:
    """
    Get a logger with the given name.

    Args:
        name: Logger name (typically __name__)

    Returns:
        Configured logger instance
    """
    return logging.getLogger(name)
