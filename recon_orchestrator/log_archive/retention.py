"""The hourly sweeper: detail redaction, retention, compression, gone projects,
orphan sessions and the instance quota (LOGS_MANAGEMENT §10).

One asyncio loop, every SWEEP_INTERVAL_S, and each sweep on the sweeper's OWN
single-thread executor: on the archiver's, gzipping a 256 MB log would stall the
capture of every running scan.

Scans write their Verbose/Debug detail raw (`<stem>.detail/`), and the file
service serves it only once its meta says `detail: redacted`. So the detail step
also runs every DETAIL_INTERVAL_S between sweeps while anything waits for it (a
scan still writing detail, or a finished one not redacted yet): each finished
entry's files are rewritten through the redaction module, a temp file then a
rename, walked by descriptor; a link, FIFO or other non-regular file in the
folder is deleted, never followed. A folder larger than LOGS_DETAIL_MAX_RUN_MB
(plus a margin) is marked `oversize` and left as it is, unserved.

The sweeper never deletes on missing information. When the project policies
cannot be fetched (PolicyUnavailable) the whole sweep is skipped; when the
webapp's lookup does not answer, the gone-project and orphan steps are. An entry
the archiver tracks is never compressed or deleted, whatever its meta says, and
every deletion takes the entry's lock, so neither the poll nor a delete of the
file service is ever half way through an entry the sweeper removes.

The clocks (CONTRACTS §3): a scan entry ages from its meta's `finished_at`
(its files' newest mtime without one); an agent folder and a Triage or CodeFix
entry from their files' newest mtime, but never earlier than a `migrated_at`
in their meta, so migrated logs get a full retention period after the upgrade;
`unassigned/agent/<sid>/` from `moved_at`.
"""
from __future__ import annotations

import asyncio
import gzip
import io
import json
import logging
import math
import os
import re
import secrets
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Callable, Iterator, Optional

from . import layout, policy, service, webapp
from .redaction import redact_text

logger = logging.getLogger(__name__)

SWEEP_INTERVAL_S = 3600.0
DETAIL_INTERVAL_S = 60.0
# The first sweep waits for the startup to settle and the webapp to come up.
FIRST_SWEEP_DELAY_S = 300.0
DAY_S = 86400.0
COMPRESS_MIN_BYTES = 1024 * 1024
COMPRESS_AFTER_S = 600.0
COMPRESS_LEVEL = 6
GONE_PROJECT_AFTER_S = DAY_S
ORPHAN_AFTER_S = 7 * DAY_S
UNASSIGNED_KEEP_S = 30 * DAY_S
DEFAULT_QUOTA_GB = 20.0
QUOTA_TARGET = 0.9
# An agent entry untouched this long counts as finished for the quota: the
# orchestrator cannot see whether a chat still writes it.
QUIET_S = 600.0
STALE_TMP_S = 3600.0

_GZ_TMP = re.compile(r"^\.[A-Za-z0-9_-]{1,160}\.log\.gz\.[0-9a-f]{8}\.tmp$")
# The lock key of an unassigned folder: no project id is empty.
_UNASSIGNED = ""

# A detail folder with more entries than this, or nested deeper than
# layout.DETAIL_MAX_DEPTH, is refused like an oversize one: no byte cap bounds
# the cost of walking and rewriting it.
MAX_DETAIL_FILES = 50000
# A redaction that failed this many times in a row is retried hourly, not every minute.
MAX_DETAIL_ATTEMPTS = 3
# Detail is redacted a line at a time, so memory stays bounded: a run longer
# than this without a newline is cut, at its last blank when it has one.
MAX_REDACT_LINE = 4 * 1024 * 1024
REDACT_READ = 1024 * 1024
# A .json file up to this size is redacted value by value as one document.
MAX_JSON_DOC = 4 * 1024 * 1024
JSON_LINES_SUFFIXES = (".jsonl", ".ndjson")
_MARKER = "[REDACTED]"
# Docker's list of live runs is asked at most once per detail step; this marks
# a step that has not asked yet.
_UNLISTED = object()


def quota_bytes() -> int:
    """LOGS_QUOTA_GB in bytes (default 20 GB); 0 means no quota."""
    raw = (os.environ.get("LOGS_QUOTA_GB") or "").strip()
    try:
        gb = float(raw) if raw else DEFAULT_QUOTA_GB
    except ValueError:
        gb = DEFAULT_QUOTA_GB
    if not math.isfinite(gb) or gb < 0:
        gb = DEFAULT_QUOTA_GB
    return int(gb * 1024 ** 3)


def parse_iso(value) -> Optional[float]:
    """An ISO 8601 time of a meta as epoch seconds, None when absent or unreadable."""
    if not isinstance(value, str) or not value:
        return None
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return at.timestamp()


def entry_clock(f: service.Found, meta: Optional[dict]) -> float:
    """When an entry started to age (CONTRACTS §3)."""
    meta = meta or {}
    if f.scan:
        finished = parse_iso(meta.get("finished_at"))
        return finished if finished is not None else f.newest
    migrated = parse_iso(meta.get("migrated_at"))
    return f.newest if migrated is None else max(f.newest, migrated)


def session_of(f: service.Found, meta: Optional[dict]) -> Optional[str]:
    """The raw session id of an agent folder, or None when it cannot be known.
    The meta's is display data, trusted only when it maps to this very folder
    (route_key); a folder that is a safe id maps to itself and is its own id; a
    hashed folder without a trusted meta names no session to ask about."""
    raw = (meta or {}).get("session_id")
    if isinstance(raw, str) and raw:
        try:
            if layout.route_key(raw) == f.stem:
                return raw
        except UnicodeEncodeError:
            pass
    return f.stem if layout.route_key(f.stem) == f.stem else None


# --- Redacting one detail file -----------------------------------------------------------

def redact_bytes(data: bytes) -> bytes:
    """Text redaction that keeps every byte it does not replace, UTF-8 or not."""
    return redact_text(data.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape")


def _redact_string(value: str, key) -> str:
    """A JSON string, redacted alone and, when that finds nothing, as
    `<key>: <value>`: under a "Cookie" key a bare `a=1` has no shape of its own."""
    red = redact_text(value)
    if red != value or not isinstance(key, str) or not key:
        return red
    prefix = f"{key}: "
    joined = redact_text(prefix + value)
    if joined == prefix + value:
        return value
    return joined[len(prefix):] if joined.startswith(prefix) else _MARKER


def redact_json_value(value, key=None):
    """A parsed JSON value with every string redacted, keys included."""
    if isinstance(value, str):
        return _redact_string(value, key)
    if isinstance(value, list):
        return [redact_json_value(v, key) for v in value]
    if isinstance(value, dict):
        return {redact_text(k): redact_json_value(v, k) for k, v in value.items()}
    return value


def redact_json_line(line: bytes) -> bytes:
    """One line of a JSON-lines file, redacted value by value so it stays valid
    JSON (a token shape at the end of a string would take the closing quote with
    it on the raw text). A line that is not JSON is redacted as text."""
    body = line.rstrip(b"\r\n")
    try:
        obj = json.loads(body.decode("utf-8"))
        red = redact_json_value(obj)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return redact_bytes(line)
    if red == obj:
        return line
    return json.dumps(red).encode("ascii") + line[len(body):]


def _redact_json_document(data: bytes) -> Optional[bytes]:
    try:
        obj = json.loads(data.decode("utf-8"))
        red = redact_json_value(obj)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if red == obj:
        return data
    indent = 2 if b"\n" in data.strip() else None
    return json.dumps(red, indent=indent).encode("ascii") + (b"\n" if data.endswith(b"\n") else b"")


def _cut_point(window: bytes) -> int:
    blank = max(window.rfind(b" "), window.rfind(b"\t"), window.rfind(b"\r"))
    return blank + 1 if blank >= len(window) // 2 else len(window)


def _lines(read: Callable[[int], bytes], check: Callable[[], None]) -> Iterator[bytes]:
    """The lines `read` gives, each with its newline, holding at most
    MAX_REDACT_LINE + REDACT_READ bytes at once."""
    pending = b""
    while True:
        check()
        chunk = read(REDACT_READ)
        if not chunk:
            break
        pending += chunk
        start = 0
        while (nl := pending.find(b"\n", start)) >= 0:
            yield pending[start:nl + 1]
            start = nl + 1
        pending = pending[start:]
        while len(pending) > MAX_REDACT_LINE:
            cut = _cut_point(pending[:MAX_REDACT_LINE])
            yield pending[:cut]
            pending = pending[cut:]
    if pending:
        yield pending


def _read_up_to(fd: int, n: int) -> bytes:
    chunks, left = [], n
    while left > 0:
        chunk = os.read(fd, min(left, REDACT_READ))
        if not chunk:
            break
        chunks.append(chunk)
        left -= len(chunk)
    return b"".join(chunks)


def redact_stream(src_fd: int, sink, name: str, size: int,
                  check: Callable[[], None] = lambda: None) -> None:
    """Write the redacted text of an open detail file to `sink`. JSON lines
    (`.jsonl`) and a `.json` document up to MAX_JSON_DOC are redacted value by
    value; anything else, and a line that is not JSON, as text."""
    read = lambda n: os.read(src_fd, n)  # noqa: E731
    lower = name.lower()
    if lower.endswith(".json") and size <= MAX_JSON_DOC:
        data = _read_up_to(src_fd, MAX_JSON_DOC + 1)
        doc = _redact_json_document(data) if len(data) <= MAX_JSON_DOC else None
        if doc is not None:
            sink.write(doc)
            return
        head = io.BytesIO(data)
        read = lambda n: head.read(n) or os.read(src_fd, n)  # noqa: E731
    as_json = lower.endswith(JSON_LINES_SUFFIXES)
    for line in _lines(read, check):
        sink.write(redact_json_line(line) if as_json else redact_bytes(line))


def detail_over_limits(detail_fd: int) -> bool:
    """What the redaction would keep (safe names, folders nested at most
    DETAIL_MAX_DEPTH) holds more than the run cap (plus margin) in regular files,
    or the walk meets more than MAX_DETAIL_FILES entries. Walked by descriptor,
    never following a link; stops as soon as a limit is passed."""
    limit, total, count = layout.detail_oversize_bytes(), 0, 0
    stack = [(os.dup(detail_fd), 0)]
    try:
        while stack:
            fd, depth = stack.pop()
            try:
                for name in os.listdir(fd):
                    st = service.lstat_at(fd, name)
                    if st is None:
                        continue
                    count += 1
                    if not layout.safe_name(name):
                        pass
                    elif stat.S_ISREG(st.st_mode):
                        total += st.st_size
                    elif stat.S_ISDIR(st.st_mode) and depth < layout.DETAIL_MAX_DEPTH:
                        child = service.open_dir(fd, (name,))
                        if child is not None:
                            stack.append((child, depth + 1))
                    if total > limit or count > MAX_DETAIL_FILES:
                        return True
            finally:
                os.close(fd)
    finally:
        for fd, _depth in stack:
            os.close(fd)
    return False


def _detail_stems(group_fd: int) -> list:
    """The stems of the detail folders in a scan group's folder (links left out)."""
    try:
        names = os.listdir(group_fd)
    except OSError:
        return []
    out = []
    for name in sorted(names):
        if name.startswith(".") or not name.endswith(layout.DETAIL_SUFFIX):
            continue
        stem = name[:-len(layout.DETAIL_SUFFIX)]
        st = service.lstat_at(group_fd, name)
        if layout.valid_stem(stem) and st is not None and stat.S_ISDIR(st.st_mode):
            out.append(stem)
    return out


def _wants_redaction(meta: Optional[dict], recheck_oversize: bool) -> bool:
    """A finished entry whose detail is raw; an oversize one too on the hourly
    sweep, in case the cap was raised since."""
    if not isinstance(meta, dict) or meta.get("status") == "running":
        return False
    return meta.get("detail") == "raw" or (recheck_oversize and meta.get("detail") == "oversize")


class _Stopped(Exception):
    """The orchestrator is shutting down: the sweep ends where it is."""


class _ProjectDeleting(Exception):
    """The project's folder is being removed: its step lets go of the project lock."""


class Sweeper:
    def __init__(self, root: str, *, interval: float = SWEEP_INTERVAL_S,
                 first_delay: float = FIRST_SWEEP_DELAY_S,
                 detail_interval: float = DETAIL_INTERVAL_S,
                 lookup: Optional[Callable[..., Optional[dict]]] = None,
                 clock: Callable[[], float] = time.time):
        self.root = root
        self.interval = interval
        self.first_delay = first_delay
        self.detail_interval = detail_interval
        self._lookup = lookup or webapp.lookup
        self._clock = clock
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="log-sweeper")
        self._task: Optional[asyncio.Task] = None
        self._stopping = threading.Event()
        # How many detail folders the last look left waiting, and the failed
        # attempts of each entry whose redaction keeps failing.
        self._detail_waiting = 0
        self._detail_failures: dict = {}
        self._step_live = _UNLISTED

    def _check(self, project_id: Optional[str] = None) -> None:
        if self._stopping.is_set():
            raise _Stopped()
        if project_id is not None and layout.project_deleting(project_id):
            raise _ProjectDeleting()

    # --- One sweep -------------------------------------------------------------------

    def sweep(self) -> dict:
        """Every step once. Blocking: runs on `executor`. Never raises."""
        summary = {"skipped": None, "detail_redacted": 0, "detail_oversize": 0,
                   "detail_waiting": 0, "stray_details": 0, "expired": 0, "compressed": 0,
                   "gone_projects": 0, "orphans_moved": 0, "unassigned_removed": 0,
                   "quota_deleted": 0}
        try:
            root_fd = service.open_root(self.root)
        except service.Unavailable:
            logger.warning(f"[logs] sweep skipped: the logs root {self.root} cannot be opened")
            summary["skipped"] = "root"
            return summary
        try:
            self._sweep(root_fd, summary)
        except _Stopped:
            summary["skipped"] = summary["skipped"] or "stopping"
        except Exception as e:  # noqa: BLE001 - one bad sweep must not end the loop
            logger.warning(f"[logs] sweep failed: {type(e).__name__}: {e}")
        finally:
            os.close(root_fd)
        return summary

    def _sweep(self, root_fd: int, summary: dict) -> None:
        # First, and whatever the webapp answers: it needs no policy and deletes nothing.
        try:
            self._redact_details(root_fd, summary, recheck_oversize=True)
        except _Stopped:
            raise
        except Exception as e:  # noqa: BLE001 - retention still runs
            logger.warning(f"[logs] detail redaction failed: {type(e).__name__}: {e}")
        self._check()
        now = self._clock()
        projects_fd = service.open_dir(root_fd, ("projects",))
        try:
            pids = self._project_ids(projects_fd)
            try:
                policies = policy.policies_for(pids, strict=True)
            except policy.PolicyUnavailable as e:
                logger.warning(f"[logs] sweep skipped: the project log policies are unavailable ({e}); "
                               f"nothing is deleted on missing information")
                summary["skipped"] = "policy"
                return
            orphans = []
            for pid in pids:
                self._check()
                orphans += self._sweep_project(projects_fd, pid, policies[pid], now, summary)
            self._check()
            if pids:
                answer = self._lookup(session_ids=[sid for _p, _f, sid in orphans], project_ids=pids)
                if answer is None:
                    logger.warning("[logs] the webapp lookup did not answer: gone projects and orphan "
                                   "chat logs are left for the next sweep")
                else:
                    gone = self._remove_gone(projects_fd, pids, answer["projects"], now, summary)
                    known = answer["sessions"]
                    for pid, folder, sid in orphans:
                        self._check()
                        if pid not in gone and sid not in known:
                            if self._move_orphan(root_fd, projects_fd, pid, folder, now):
                                summary["orphans_moved"] += 1
        finally:
            if projects_fd is not None:
                os.close(projects_fd)
        self._check()
        summary["unassigned_removed"] = self._empty_unassigned(root_fd, now)
        self._check()
        summary["quota_deleted"] = self._enforce_quota(root_fd, now)

    @staticmethod
    def _project_ids(projects_fd: Optional[int]) -> list:
        if projects_fd is None:
            return []
        try:
            names = os.listdir(projects_fd)
        except OSError:
            return []
        out = []
        for name in sorted(names):
            st = service.lstat_at(projects_fd, name)
            if layout.valid_pid(name) and st is not None and stat.S_ISDIR(st.st_mode):
                out.append(name)
        return out

    # --- Retention and compression -----------------------------------------------------

    def _sweep_project(self, projects_fd: int, pid: str, groups: dict, now: float,
                       summary: dict) -> list:
        """Retention then compression for each group of a project, under the
        project's lock; a delete of the project ends it at the next entry or gzip
        chunk. Returns the agent folders old enough to be orphans whose session
        id is known: (pid, folder, session id)."""
        orphans = []
        with layout.project_lock(pid):
            try:
                self._check(pid)
                project_fd = service.open_dir(projects_fd, (pid,))
                if project_fd is None:
                    return orphans
                try:
                    for group in layout.GROUPS:
                        group_fd = service.open_dir(project_fd, (group,))
                        if group_fd is None:
                            continue
                        try:
                            self._sweep_group(group_fd, pid, group, groups, now, summary, orphans)
                        finally:
                            os.close(group_fd)
                finally:
                    os.close(project_fd)
            except _ProjectDeleting:
                pass
        return orphans

    def _sweep_group(self, group_fd: int, pid: str, group: str, groups: dict, now: float,
                     summary: dict, orphans: list) -> None:
        days = groups.get(group, policy.DEFAULT_GROUP_POLICY).retention_days
        if group in layout.SCAN_GROUPS:
            self._drop_stale_tmp(group_fd, now)
        for stem, f in sorted(service.scan_group(group_fd, group).items()):
            self._check(pid)
            if service.is_tracked(pid, group, stem):
                continue
            if f.scan and f.detail and not (f.log or f.gz or f.meta):
                # Made for a spawn that then failed: its scan never ran.
                if now - f.newest > STALE_TMP_S and self._delete(group_fd, pid, group, stem) is not None:
                    summary["stray_details"] += 1
                continue
            meta = service.read_meta(group_fd, f)
            clock = entry_clock(f, meta)
            if days > 0 and now - clock > days * DAY_S:
                if self._delete(group_fd, pid, group, stem) is not None:
                    summary["expired"] += 1
                continue
            if f.scan and f.log and now - clock >= COMPRESS_AFTER_S:
                if self._compress(group_fd, pid, group, stem):
                    summary["compressed"] += 1
            elif group == "agent" and now - clock > ORPHAN_AFTER_S:
                sid = session_of(f, meta)
                if sid is not None and webapp.askable(sid):
                    orphans.append((pid, stem, sid))

    def _delete(self, group_fd: int, pid: str, group: str, stem: str) -> Optional[int]:
        """Delete an entry under its lock; the bytes freed (0 for an empty one),
        None when it was tracked, gone or could not be removed."""
        with layout.entry_lock(pid, group, stem):
            if service.is_tracked(pid, group, stem):
                return None
            f = service.find_entry(group_fd, group, stem)
            if f is None:
                return None
            try:
                service.remove_entry(group_fd, f)
            except OSError as e:
                logger.warning(f"[logs] could not delete {pid}/{f.entry_id}: {e}")
                return None
            return f.bytes

    def _drop_stale_tmp(self, group_fd: int, now: float) -> None:
        """A gzip a crash cut short leaves its temp file; the next sweep removes it."""
        try:
            names = os.listdir(group_fd)
        except OSError:
            return
        for name in names:
            if _GZ_TMP.fullmatch(name):
                st = service.lstat_at(group_fd, name)
                if st is not None and now - st.st_mtime > STALE_TMP_S:
                    try:
                        os.unlink(name, dir_fd=group_fd)
                    except OSError:
                        pass

    def _compress(self, group_fd: int, pid: str, group: str, stem: str) -> bool:
        """`<stem>.log` → `<stem>.log.gz` (a temp file, then renamed), and
        `compressed: true` in its meta. Only finished scan entries over
        COMPRESS_MIN_BYTES; agent, Triage and CodeFix files are never touched, the
        agent may still hold them open."""
        log_name, gz_name = f"{stem}.log", f"{stem}.log.gz"
        with layout.entry_lock(pid, group, stem):
            if service.is_tracked(pid, group, stem):
                return False
            src = service.open_file(group_fd, log_name)
            if src is None:
                return False
            tmp = f".{gz_name}.{secrets.token_hex(4)}.tmp"
            try:
                st = os.fstat(src)
                if st.st_size <= COMPRESS_MIN_BYTES:
                    return False
                out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                              layout.FILE_MODE, dir_fd=group_fd)
                try:
                    with os.fdopen(out, "wb", closefd=False) as raw, \
                            gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=COMPRESS_LEVEL,
                                          mtime=int(st.st_mtime)) as gz:
                        while True:
                            self._check(pid)
                            chunk = os.read(src, service.CHUNK)
                            if not chunk:
                                break
                            gz.write(chunk)
                    os.fchmod(out, layout.FILE_MODE)
                    layout.chown_to_root_owner(out, root=self.root)
                    # The gzip keeps the log's age for any clock that reads mtimes.
                    os.utime(out, ns=(st.st_atime_ns, st.st_mtime_ns))
                    os.fsync(out)
                finally:
                    os.close(out)
                os.replace(tmp, gz_name, src_dir_fd=group_fd, dst_dir_fd=group_fd)
                os.unlink(log_name, dir_fd=group_fd)
            except BaseException as e:
                try:
                    os.unlink(tmp, dir_fd=group_fd)
                except OSError:
                    pass
                if isinstance(e, OSError):
                    logger.warning(f"[logs] could not compress {pid}/{group}/{stem}: {e}")
                    return False
                raise
            finally:
                os.close(src)
            meta = layout.read_json_nofollow(group_fd, f"{stem}.meta.json")
            if meta is not None:
                meta["compressed"] = True
                try:
                    layout.write_json_atomic(group_fd, f"{stem}.meta.json", meta, root=self.root)
                except OSError as e:
                    logger.warning(f"[logs] could not mark {pid}/{group}/{stem} compressed: {e}")
            return True

    # --- Detail redaction ------------------------------------------------------------------

    def detail_due(self) -> bool:
        """Something waits for the detail step: an entry the last look left
        unredacted, a running scan writing detail that will need it, or a scan
        with detail that ended since the last look (however short it was)."""
        return self._detail_waiting > 0 or service.detail_running() or service.take_detail_ended()

    def _live_runs(self) -> Optional[dict]:
        """The live runs, asked of Docker once per step and only when an entry is
        about to be redacted."""
        if self._step_live is _UNLISTED:
            self._step_live = service.live_runs()
        return self._step_live

    def redact_details(self) -> dict:
        """The detail step on its own, between sweeps. Blocking: runs on
        `executor`. Never raises."""
        summary = {"detail_redacted": 0, "detail_oversize": 0, "detail_waiting": 0}
        try:
            root_fd = service.open_root(self.root)
        except service.Unavailable:
            return summary
        try:
            self._redact_details(root_fd, summary, recheck_oversize=False)
        except _Stopped:
            pass
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[logs] detail redaction failed: {type(e).__name__}: {e}")
        finally:
            os.close(root_fd)
        return summary

    def _redact_details(self, root_fd: int, summary: dict, *, recheck_oversize: bool) -> None:
        """Redact the raw detail of every finished scan entry, and count what is
        left waiting: a tracked entry writing detail, an entry of a run Docker
        still lists as live, or one whose redaction failed."""
        waiting = 0
        self._step_live = _UNLISTED
        projects_fd = service.open_dir(root_fd, ("projects",))
        if projects_fd is not None:
            try:
                for pid in self._project_ids(projects_fd):
                    self._check()
                    waiting += self._redact_project(projects_fd, pid, summary, recheck_oversize)
            finally:
                os.close(projects_fd)
        self._detail_waiting = summary["detail_waiting"] = waiting

    def _redact_project(self, projects_fd: int, pid: str, summary: dict, recheck_oversize: bool) -> int:
        waiting, todo = 0, []
        for group in layout.SCAN_GROUPS:
            group_fd = service.open_dir(projects_fd, (pid, group))
            if group_fd is None:
                continue
            try:
                for stem in _detail_stems(group_fd):
                    if service.is_tracked(pid, group, stem):
                        waiting += 1
                    elif _wants_redaction(layout.read_json_nofollow(group_fd, f"{stem}.meta.json"),
                                          recheck_oversize):
                        todo.append((group, stem))
            finally:
                os.close(group_fd)
        if not todo:
            return waiting
        with layout.project_lock(pid):
            try:
                for group, stem in todo:
                    self._check(pid)
                    group_fd = service.open_dir(projects_fd, (pid, group))
                    if group_fd is None:
                        continue
                    try:
                        if not self._redact_entry(group_fd, pid, group, stem, summary, recheck_oversize):
                            waiting += 1
                    finally:
                        os.close(group_fd)
            except _ProjectDeleting:
                pass
        return waiting

    def _redact_entry(self, group_fd: int, pid: str, group: str, stem: str, summary: dict,
                      recheck_oversize: bool) -> bool:
        """Redact one entry's detail under its lock, then mark the meta
        `redacted`; or mark it `oversize` and leave its files as they are. False
        while it must be tried again: a tracked entry, a run Docker still lists
        as live (an untracked scan may still be writing: one adoption skipped, or
        whose writer failed) or cannot be asked about, a failed attempt."""
        key = (pid, group, stem)
        meta_name = f"{stem}.meta.json"
        with layout.entry_lock(pid, group, stem):
            if service.is_tracked(pid, group, stem):
                return False
            meta = layout.read_json_nofollow(group_fd, meta_name)
            if not _wants_redaction(meta, recheck_oversize):
                return True
            live = self._live_runs()
            # Every stem ends with its run's id (archiver.make_stem).
            if live is None or stem.rsplit("_", 1)[-1] in live.get(pid, ()):
                return False
            detail_fd = service.open_dir(group_fd, (f"{stem}{layout.DETAIL_SUFFIX}",))
            if detail_fd is None:
                return True
            try:
                try:
                    if detail_over_limits(detail_fd):
                        self._give_back(detail_fd)
                        if meta.get("detail") != "oversize":
                            meta["detail"] = "oversize"
                            layout.write_json_atomic(group_fd, meta_name, meta, root=self.root)
                            summary["detail_oversize"] += 1
                            logger.warning(f"[logs] the detail folder of {pid}/{group}/{stem} is over "
                                           f"LOGS_DETAIL_MAX_RUN_MB: kept as it is, never redacted nor "
                                           f"served (raise the cap or delete the entry)")
                        return True
                    try:
                        self._redact_tree(detail_fd, pid, 0)
                    except OSError:
                        self._give_back(detail_fd)
                        raise
                finally:
                    os.close(detail_fd)
                meta["detail"] = "redacted"
                layout.write_json_atomic(group_fd, meta_name, meta, root=self.root)
            except OSError as e:
                attempts = self._detail_failures.get(key, 0) + 1
                self._detail_failures[key] = attempts
                logger.warning(f"[logs] could not redact the detail of {pid}/{group}/{stem} "
                               f"(attempt {attempts}): {e}")
                return attempts >= MAX_DETAIL_ATTEMPTS
        self._detail_failures.pop(key, None)
        summary["detail_redacted"] += 1
        return True

    def _redact_tree(self, dir_fd: int, pid: str, depth: int) -> None:
        """Rewrite every regular file under a detail folder through the
        redaction module; delete everything else: a link, a FIFO, a socket, a
        device, a name outside the safe characters (a temp file a crash left
        included), a folder nested past DETAIL_MAX_DEPTH. Each folder is given
        back to the root's owner, 0755: a non-root scan's folder was its own."""
        for name in sorted(os.listdir(dir_fd)):
            self._check(pid)
            st = service.lstat_at(dir_fd, name)
            if st is None:
                continue
            is_dir = stat.S_ISDIR(st.st_mode)
            if is_dir and layout.safe_name(name) and depth < layout.DETAIL_MAX_DEPTH:
                child = service.open_dir(dir_fd, (name,))
                if child is None:
                    # Swapped for a link since the lstat.
                    os.unlink(name, dir_fd=dir_fd)
                    continue
                try:
                    self._redact_tree(child, pid, depth + 1)
                finally:
                    os.close(child)
            elif is_dir:
                service.remove_tree(dir_fd, name)
            elif stat.S_ISREG(st.st_mode) and layout.safe_name(name):
                self._redact_file(dir_fd, name, pid)
            else:
                os.unlink(name, dir_fd=dir_fd)
        os.fchmod(dir_fd, layout.DIR_MODE)
        layout.chown_to_root_owner(dir_fd, root=self.root)

    def _give_back(self, detail_fd: int) -> None:
        """Give a detail folder and the folders under it back to the root's
        owner, 0755, when it is not redacted (oversize, or a failed attempt): a
        non-root scan's folder is its own, or open to everyone, until then. Its
        files are left as they are. Never raises."""
        stack = [(os.dup(detail_fd), 0)]
        try:
            while stack:
                fd, depth = stack.pop()
                try:
                    os.fchmod(fd, layout.DIR_MODE)
                    layout.chown_to_root_owner(fd, root=self.root)
                    if depth < layout.DETAIL_MAX_DEPTH:
                        for name in os.listdir(fd):
                            st = service.lstat_at(fd, name)
                            if st is not None and stat.S_ISDIR(st.st_mode):
                                child = service.open_dir(fd, (name,))
                                if child is not None:
                                    stack.append((child, depth + 1))
                except OSError as e:
                    logger.warning(f"[logs] could not give a detail folder back to the logs "
                                   f"folder's owner: {e}")
                finally:
                    os.close(fd)
        finally:
            for fd, _depth in stack:
                os.close(fd)

    def _redact_file(self, dir_fd: int, name: str, pid: str) -> None:
        """One file through redact_stream into a temp file, renamed over it; the
        original's times are kept. Opened without following a link and without
        blocking on a FIFO; anything that is not a regular file once open is
        deleted instead."""
        try:
            src = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                          dir_fd=dir_fd)
        except FileNotFoundError:
            return
        except OSError:
            st = service.lstat_at(dir_fd, name)
            if st is not None and not stat.S_ISREG(st.st_mode):
                os.unlink(name, dir_fd=dir_fd)
                return
            raise
        try:
            st = os.fstat(src)
            if not stat.S_ISREG(st.st_mode):
                os.unlink(name, dir_fd=dir_fd)
                return
            tmp = f".{name[:100]}.{secrets.token_hex(4)}.redact.tmp"
            out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                          layout.FILE_MODE, dir_fd=dir_fd)
            try:
                try:
                    os.fchmod(out, layout.FILE_MODE)
                    layout.chown_to_root_owner(out, root=self.root)
                    with os.fdopen(out, "wb", closefd=False) as sink:
                        redact_stream(src, sink, name, st.st_size, lambda: self._check(pid))
                    os.utime(out, ns=(st.st_atime_ns, st.st_mtime_ns))
                    os.fsync(out)
                finally:
                    os.close(out)
                os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dir_fd)
                except OSError:
                    pass
                raise
        finally:
            os.close(src)

    # --- Gone projects, orphans, unassigned ------------------------------------------------

    def _remove_gone(self, projects_fd: int, pids: list, exists: dict, now: float,
                     summary: dict) -> set:
        """Remove the folder of each project the webapp says no longer exists
        (only an explicit `false`), once nothing in it was written for
        GONE_PROJECT_AFTER_S and no scan of it is tracked. Under the project's
        lock, so the file service's delete never runs over it, and marked as
        deleted, so the orphan step leaves it alone afterwards. Returns those ids."""
        gone = set()
        for pid in pids:
            self._check()
            if exists.get(pid) is not False:
                continue
            gone.add(pid)
            with layout.project_lock(pid):
                if service.tracked_ids(pid):
                    continue
                newest = service.walk_stats(projects_fd, pid)[1]
                if now - newest <= GONE_PROJECT_AFTER_S:
                    continue
                try:
                    with layout.deleting_project(pid):
                        removed = service.remove_tree(projects_fd, pid, retry_not_empty=True)
                    if removed:
                        summary["gone_projects"] += 1
                        logger.info(f"[logs] removed the logs of project {pid}, which no longer exists")
                except OSError as e:
                    logger.warning(f"[logs] could not remove the logs of the gone project {pid}: {e}")
        return gone

    def _move_orphan(self, root_fd: int, projects_fd: int, pid: str, folder: str, now: float) -> bool:
        """Move an agent folder whose session has no conversation to
        unassigned/agent/, and write `moved_at` into its meta.json."""
        with layout.project_lock(pid):
            if layout.project_gone(pid):
                return False
            return self._move_orphan_locked(root_fd, projects_fd, pid, folder, now)

    def _move_orphan_locked(self, root_fd: int, projects_fd: int, pid: str, folder: str,
                            now: float) -> bool:
        agent_fd = service.open_dir(projects_fd, (pid, "agent"))
        if agent_fd is None:
            return False
        try:
            with layout.entry_lock(pid, "agent", folder):
                st = service.lstat_at(agent_fd, folder)
                if st is None or not stat.S_ISDIR(st.st_mode):
                    return False
                try:
                    dest_fd = layout.open_dir_nofollow(
                        root_fd, ("unassigned", "agent"), create=True,
                        on_create=lambda fd: layout.chown_to_root_owner(fd, root=self.root))
                except OSError as e:
                    logger.warning(f"[logs] cannot open unassigned/agent: {e}")
                    return False
                try:
                    name = folder
                    if service.lstat_at(dest_fd, name) is not None:
                        name = f"{folder[:142]}_{layout.utc_stamp(datetime.fromtimestamp(now, timezone.utc))}"
                        if service.lstat_at(dest_fd, name) is not None:
                            return False
                    os.rename(folder, name, src_dir_fd=agent_fd, dst_dir_fd=dest_fd)
                    self._stamp_moved(dest_fd, name, pid, now)
                    return True
                except OSError as e:
                    logger.warning(f"[logs] could not move the orphan chat log {pid}/agent/{folder}: {e}")
                    return False
                finally:
                    os.close(dest_fd)
        finally:
            os.close(agent_fd)

    def _stamp_moved(self, dest_fd: int, name: str, pid: str, now: float) -> None:
        folder_fd = service.open_dir(dest_fd, (name,))
        if folder_fd is None:
            return
        try:
            meta = layout.read_json_nofollow(folder_fd, service.AGENT_META) or {
                "schema": 1, "id": f"agent/{name}", "project_id": pid, "group": "agent",
                "session_id": name, "streams": [], "migrated": False}
            meta["moved_at"] = layout.iso_utc(datetime.fromtimestamp(now, timezone.utc))
            layout.write_json_atomic(folder_fd, service.AGENT_META, meta, root=self.root)
        finally:
            os.close(folder_fd)

    def _empty_unassigned(self, root_fd: int, now: float) -> int:
        """Remove each unassigned/agent/<sid>/ older than UNASSIGNED_KEEP_S
        counted from its `moved_at` (its files' newest mtime without one)."""
        removed = 0
        ua_fd = service.open_dir(root_fd, ("unassigned", "agent"))
        if ua_fd is None:
            return 0
        try:
            for name, clock, _size in self._unassigned(ua_fd):
                self._check()
                if now - clock <= UNASSIGNED_KEEP_S:
                    continue
                with layout.entry_lock(_UNASSIGNED, "agent", name):
                    try:
                        if service.remove_tree(ua_fd, name):
                            removed += 1
                    except OSError as e:
                        logger.warning(f"[logs] could not remove unassigned/agent/{name}: {e}")
        finally:
            os.close(ua_fd)
        return removed

    @staticmethod
    def _unassigned(ua_fd: int) -> list:
        """(folder, clock, bytes) of each unassigned session folder."""
        out = []
        try:
            names = sorted(os.listdir(ua_fd))
        except OSError:
            return out
        for name in names:
            st = service.lstat_at(ua_fd, name)
            if not layout.valid_stem(name) or st is None or not stat.S_ISDIR(st.st_mode):
                continue
            size, newest = service.walk_stats(ua_fd, name)
            folder_fd = service.open_dir(ua_fd, (name,))
            meta = None
            if folder_fd is not None:
                try:
                    meta = layout.read_json_nofollow(folder_fd, service.AGENT_META)
                finally:
                    os.close(folder_fd)
            moved = parse_iso((meta or {}).get("moved_at"))
            out.append((name, newest if moved is None else moved, size))
        return out

    # --- The quota ------------------------------------------------------------------------

    def _enforce_quota(self, root_fd: int, now: float) -> int:
        """Over LOGS_QUOTA_GB, delete finished entries until usage is under
        QUOTA_TARGET of it: each step the oldest entry of the project using the
        most space, so one project's Debug runs cannot evict another's logs.
        unassigned/ counts as one more project; system/ is never evicted."""
        quota = quota_bytes()
        if quota <= 0:
            return 0
        total, per_project = service.tree_bytes(root_fd)
        if total <= quota:
            return 0
        target = int(quota * QUOTA_TARGET)
        usage = dict(per_project)
        candidates = self._quota_candidates(root_fd, list(per_project), now)
        ua = candidates.get(_UNASSIGNED)
        if ua:
            usage[_UNASSIGNED] = sum(c[3] for c in ua)
        before, deleted, freed = total, 0, 0
        while total > target:
            self._check()
            live = [p for p, items in candidates.items() if items]
            if not live:
                break
            pid = max(live, key=lambda p: (usage.get(p, 0), p))
            _clock, group, stem, _size = candidates[pid].pop(0)
            gone = self._quota_delete(root_fd, pid, group, stem)
            if gone:
                deleted += 1
                freed += gone
                total -= gone
                usage[pid] = usage.get(pid, 0) - gone
        if deleted or total > target:
            logger.warning(f"[logs] logs use {before} bytes, over the quota of {quota} bytes "
                           f"(LOGS_QUOTA_GB): deleted {deleted} finished entries ({freed} bytes), "
                           f"{total} bytes left" + ("" if total <= target else
                                                     "; nothing finished is left to delete"))
        return deleted

    def _quota_candidates(self, root_fd: int, pids: list, now: float) -> dict:
        """{project id: [(clock, group, stem, bytes)] oldest first}; unassigned
        folders under the empty key."""
        out: dict = {}
        projects_fd = service.open_dir(root_fd, ("projects",))
        if projects_fd is not None:
            try:
                for pid in pids:
                    items = []
                    project_fd = service.open_dir(projects_fd, (pid,))
                    if project_fd is None:
                        continue
                    try:
                        for group in layout.GROUPS:
                            group_fd = service.open_dir(project_fd, (group,))
                            if group_fd is None:
                                continue
                            try:
                                for stem, f in service.scan_group(group_fd, group).items():
                                    if f.scan and service.is_tracked(pid, group, stem):
                                        continue
                                    if not f.scan and now - f.newest < QUIET_S:
                                        continue
                                    clock = entry_clock(f, service.read_meta(group_fd, f))
                                    items.append((clock, group, stem, f.bytes))
                            finally:
                                os.close(group_fd)
                    finally:
                        os.close(project_fd)
                    out[pid] = sorted(items)
            finally:
                os.close(projects_fd)
        ua_fd = service.open_dir(root_fd, ("unassigned", "agent"))
        if ua_fd is not None:
            try:
                out[_UNASSIGNED] = sorted((clock, "agent", name, size)
                                          for name, clock, size in self._unassigned(ua_fd))
            finally:
                os.close(ua_fd)
        return out

    def _quota_delete(self, root_fd: int, pid: str, group: str, stem: str) -> int:
        if pid == _UNASSIGNED:
            ua_fd = service.open_dir(root_fd, ("unassigned", "agent"))
            if ua_fd is None:
                return 0
            try:
                with layout.entry_lock(_UNASSIGNED, "agent", stem):
                    size = service.walk_stats(ua_fd, stem)[0]
                    try:
                        return size if service.remove_tree(ua_fd, stem) else 0
                    except OSError as e:
                        logger.warning(f"[logs] could not delete unassigned/agent/{stem}: {e}")
                        return 0
            finally:
                os.close(ua_fd)
        with layout.project_lock(pid):
            if layout.project_deleting(pid):
                return 0
            group_fd = service.open_dir(root_fd, ("projects", pid, group))
            if group_fd is None:
                return 0
            try:
                return self._delete(group_fd, pid, group, stem) or 0
            finally:
                os.close(group_fd)

    # --- The loop ---------------------------------------------------------------------------

    async def _run(self) -> None:
        """A sweep every `interval`; between sweeps, the detail step every
        `detail_interval` while something waits for it."""
        loop = asyncio.get_running_loop()
        await asyncio.sleep(self.first_delay)
        next_sweep = time.monotonic()
        while True:
            try:
                if time.monotonic() >= next_sweep:
                    summary = await loop.run_in_executor(self.executor, self.sweep)
                    logger.info(f"[logs] sweep done: {summary}")
                    next_sweep = time.monotonic() + self.interval
                elif self.detail_due():
                    summary = await loop.run_in_executor(self.executor, self.redact_details)
                    if summary["detail_redacted"] or summary["detail_oversize"]:
                        logger.info(f"[logs] detail step done: {summary}")
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - the loop must outlive one bad sweep
                logger.warning(f"[logs] sweep failed: {type(e).__name__}: {e}")
            await asyncio.sleep(max(0.0, min(self.detail_interval, next_sweep - time.monotonic())))

    def start(self) -> asyncio.Task:
        if self._task is None or self._task.done():
            self._task = asyncio.get_running_loop().create_task(self._run())
        return self._task

    async def stop(self) -> None:
        """End the loop; a sweep under way stops at its next entry."""
        self._stopping.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        self.executor.shutdown(wait=False)


def start(root: Optional[str], **kwargs) -> Optional[Sweeper]:
    """Start the hourly sweeper over a mounted root; None without one."""
    if root is None:
        return None
    sweeper = Sweeper(root, **kwargs)
    sweeper.start()
    return sweeper
