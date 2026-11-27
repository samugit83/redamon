"""One scan entry on disk: `<stem>.log` and its `<stem>.meta.json`.

Every line is ANSI-stripped and redacted before it reaches the disk, and keeps
its Docker timestamp in front: the log file, not the meta, is what a restarted
orchestrator resumes from. The file is capped (LOGS_MAX_FILE_MB); past the cap a
marker line is written and nothing more.

A writer never raises into a scan. Any OSError (a full or read-only disk, a
missing root, a link planted on the way) turns the entry `unavailable`, records
the errno in the meta once when it still can, and logs a warning at most once a
minute across all writers. An unavailable entry writes nothing more.

Not thread-safe on its own: the archiver calls it under the entry's lock.
"""
from __future__ import annotations

import errno
import logging
import os
import re
import stat
import time
from datetime import datetime
from typing import Iterable, Optional

from . import layout
from .redaction import REDACTION_VERSION, redact_text

logger = logging.getLogger(__name__)

SCHEMA = 1
DEFAULT_MAX_FILE_MB = 256
META_INTERVAL_S = 30.0
# What resume() hands back from the end of a log to place the cursor: far more
# than the lines sharing one nanosecond stamp could ever fill.
RESUME_TAIL_BYTES = 1024 * 1024
_WARN_INTERVAL_S = 60.0
_last_warning = float("-inf")


def max_file_mb() -> int:
    """LOGS_MAX_FILE_MB, where blank or invalid means the default."""
    raw = (os.environ.get("LOGS_MAX_FILE_MB") or "").strip()
    try:
        mb = int(raw) if raw else DEFAULT_MAX_FILE_MB
    except ValueError:
        mb = DEFAULT_MAX_FILE_MB
    return mb if mb > 0 else DEFAULT_MAX_FILE_MB


def _ansi_escape():
    # The live drawer's pattern, so the archive strips exactly what the drawer
    # strips. Imported here: container_manager imports this package.
    from container_manager import ANSI_ESCAPE
    return ANSI_ESCAPE


def _warn(message: str) -> None:
    global _last_warning
    now = time.monotonic()
    if now - _last_warning >= _WARN_INTERVAL_S:
        _last_warning = now
        logger.warning(message)


def _errno_name(err: OSError) -> str:
    return errno.errorcode.get(err.errno, "") if err.errno else type(err).__name__


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


class LogWriter:
    def __init__(self, root: str, project_id: str, group: str, stem: str, *,
                 meta: Optional[dict] = None, max_mb: Optional[int] = None,
                 clock=time.monotonic):
        self.root = root
        self.project_id = project_id
        self.group = group
        self.stem = stem
        self.max_mb = max_mb if max_mb is not None else max_file_mb()
        self.max_bytes = self.max_mb * 1024 * 1024
        self._clock = clock
        self._fd: Optional[int] = None
        self._opened = False
        self._unavailable = False
        self._last_meta_write: Optional[float] = None
        base = {
            "kind": group, "run_id": None, "log_id": None, "container": None,
            "actor_user_id": None, "level": "normal", "status": "running",
            "exit_code": None, "oom_killed": None, "started_at": layout.iso_utc(),
            "finished_at": None, "bytes": 0, "lines": 0, "truncated": False,
            "compressed": False, "detail": "none", "artifacts": [],
        }
        base.update(meta or {})
        base.update({"schema": SCHEMA, "id": f"{group}/{stem}", "project_id": project_id,
                     "group": group, "redaction": REDACTION_VERSION})
        self._meta = base

    @property
    def log_name(self) -> str:
        return f"{self.stem}.log"

    @property
    def meta_name(self) -> str:
        return f"{self.stem}.meta.json"

    @property
    def status(self) -> str:
        return self._meta["status"]

    @property
    def bytes(self) -> int:
        return self._meta["bytes"]

    @property
    def lines(self) -> int:
        return self._meta["lines"]

    @property
    def truncated(self) -> bool:
        return bool(self._meta["truncated"])

    @property
    def unavailable(self) -> bool:
        return self._unavailable

    def meta(self) -> dict:
        return dict(self._meta)

    # --- Opening ----------------------------------------------------------------

    def _dir(self) -> int:
        return layout.open_entry_dir(self.root, self.project_id, self.group, create=True)

    def open(self) -> bool:
        """Make the folders and write the opening meta, once. False when the
        entry is unavailable."""
        if self._opened or self._unavailable:
            return not self._unavailable
        try:
            self._write_meta_now()
        except OSError as e:
            self._fail(e)
            return False
        self._opened = True
        return True

    def _open_log(self, create: bool = True) -> int:
        if self._fd is not None:
            return self._fd
        dir_fd = self._dir()
        try:
            # O_NONBLOCK: a FIFO planted under the name must not hang this thread.
            flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            made = False
            fd = None
            if create:
                try:
                    fd = os.open(self.log_name, flags | os.O_CREAT | os.O_EXCL,
                                 layout.FILE_MODE, dir_fd=dir_fd)
                    made = True
                except FileExistsError:
                    pass
            if fd is None:
                fd = os.open(self.log_name, flags, dir_fd=dir_fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise layout.UnsafePath(self.log_name)
            if made:
                os.fchmod(fd, layout.FILE_MODE)
                layout.chown_to_root_owner(fd, root=self.root)
        finally:
            os.close(dir_fd)
        self._fd = fd
        return fd

    # --- Writing ----------------------------------------------------------------

    def append(self, entries: Iterable[tuple]) -> int:
        """Append (stamp, text) pairs, a stamp of None for a line that arrived
        without one. Returns how many lines reached the file."""
        if self._unavailable or self.truncated:
            return 0
        if not self.open():
            return 0
        ansi = _ansi_escape()
        chunks, size, count, cut = [], 0, 0, False
        for stamp, text in entries:
            clean = redact_text(ansi.sub("", text))
            line = (f"{stamp} {clean}" if clean else stamp) if stamp else clean
            data = (line + "\n").encode("utf-8", "replace")
            if self.bytes + size + len(data) > self.max_bytes:
                cut = True
                break
            chunks.append(data)
            size += len(data)
            count += 1
        if cut:
            chunks.append(f"[log truncated at {self.max_mb} MB]\n".encode("ascii"))
        if not chunks:
            return 0
        try:
            _write_all(self._open_log(), b"".join(chunks))
        except OSError as e:
            self._fail(e)
            return 0
        self._meta["bytes"] += sum(len(c) for c in chunks)
        self._meta["lines"] += count
        if cut:
            self._meta["truncated"] = True
            self.write_meta(force=True)
        return count

    def write_meta(self, force: bool = False, **fields) -> None:
        """Rewrite the meta when it is due (every META_INTERVAL_S) or forced."""
        self._meta.update(fields)
        if self._unavailable:
            return
        now = self._clock()
        if not force and self._last_meta_write is not None \
                and now - self._last_meta_write < META_INTERVAL_S:
            return
        try:
            self._write_meta_now()
        except OSError as e:
            self._fail(e)

    def _write_meta_now(self) -> None:
        dir_fd = self._dir()
        try:
            layout.write_json_atomic(dir_fd, self.meta_name, self._meta, root=self.root)
        finally:
            os.close(dir_fd)
        self._last_meta_write = self._clock()

    def mark_unavailable(self, reason: str) -> None:
        """Stop writing this entry for a reason that is no OSError (a log driver
        the daemon cannot read back)."""
        self._fail(None, reason)

    def _fail(self, err: Optional[OSError], reason: Optional[str] = None) -> None:
        if self._unavailable:
            return
        self._unavailable = True
        self.close()
        self._meta["status"] = "unavailable"
        self._meta["error"] = reason or _errno_name(err)
        _warn(f"[logs] cannot write {self.project_id}/{self.group}/{self.stem} "
              f"({reason or err}); the scan goes on without its saved log")
        try:
            self._write_meta_now()
        except OSError:
            pass

    def finalize(self, status: str, *, exit_code=None, oom_killed=None,
                 finished_at: Optional[datetime] = None, artifacts=None) -> None:
        """Record how the run ended and close the file. An unavailable entry keeps
        `unavailable` (its log is incomplete) but still gets the rest, if the disk
        takes it now."""
        fields = {"exit_code": exit_code, "oom_killed": oom_killed,
                  "finished_at": layout.iso_utc(finished_at)}
        if artifacts is not None:
            fields["artifacts"] = list(artifacts)
        self._meta.update(fields)
        if self._unavailable:
            try:
                self._write_meta_now()
            except OSError:
                pass
            return
        self._meta["status"] = status
        try:
            # An entry whose container printed nothing still gets its (empty) log.
            self._open_log()
            self._write_meta_now()
        except OSError as e:
            self._fail(e)
        finally:
            self.close()

    def close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    # --- Resuming ----------------------------------------------------------------

    def resume(self) -> list:
        """Reopen an existing entry after an orchestrator restart and return the
        decoded lines of the file's tail, oldest first, for the archiver to
        place its cursor.

        A line a crash cut short is truncated away, so the next read writes it
        once, whole. The line count is the meta's plus the lines written after
        that meta was saved (at most META_INTERVAL_S of output), so a large log
        is never read whole before the orchestrator serves; only a missing or
        inconsistent meta costs a full count. Raises OSError when the entry
        cannot be reopened."""
        dir_fd = self._dir()
        try:
            try:
                fd = os.open(self.log_name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
                             | os.O_CLOEXEC, dir_fd=dir_fd)
            except FileNotFoundError:
                self._meta.update({"bytes": 0, "lines": 0, "status": "running"})
                self._opened = True
                return []
        finally:
            os.close(dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise layout.UnsafePath(self.log_name)
            size = _end_of_last_line(fd, st.st_size)
            if size != st.st_size:
                os.ftruncate(fd, size)
            start = max(0, size - RESUME_TAIL_BYTES)
            tail = _read_range(fd, start, size)
            known_bytes, known_lines = self._meta.get("bytes"), self._meta.get("lines")
            if _is_count(known_bytes) and _is_count(known_lines) and known_bytes <= size:
                counted_from, lines = known_bytes, known_lines
            else:
                counted_from, lines = 0, 0
            lines += _count_newlines(fd, counted_from, size)
        finally:
            os.close(fd)
        raw_lines = tail.split(b"\n")
        raw_lines.pop()  # after the last newline: empty
        if start > 0 and raw_lines:
            raw_lines.pop(0)  # began before the tail window
        truncated = bool(self._meta.get("truncated"))
        if raw_lines and _MARKER_RE.fullmatch(raw_lines[-1]):
            truncated = True
            # Counted only when it lies past what the meta already accounted for
            # (a crash between writing the marker and saving the meta).
            if size - len(raw_lines[-1]) - 1 >= counted_from:
                lines -= 1
        self._meta.update({"bytes": size, "lines": max(0, lines), "status": "running",
                           "truncated": truncated})
        self._opened = True
        return [raw.decode("utf-8", "replace") for raw in raw_lines]


_MARKER_RE = re.compile(rb"\[log truncated at \d+ MB\]")


def _is_count(value) -> bool:
    return type(value) is int and value >= 0


def _read_range(fd: int, start: int, end: int) -> bytes:
    os.lseek(fd, start, os.SEEK_SET)
    chunks, left = [], end - start
    while left > 0:
        chunk = os.read(fd, min(left, 1024 * 1024))
        if not chunk:
            break
        chunks.append(chunk)
        left -= len(chunk)
    return b"".join(chunks)


def _count_newlines(fd: int, start: int, end: int) -> int:
    os.lseek(fd, start, os.SEEK_SET)
    count, left = 0, end - start
    while left > 0:
        chunk = os.read(fd, min(left, 1024 * 1024))
        if not chunk:
            break
        count += chunk.count(b"\n")
        left -= len(chunk)
    return count


def _end_of_last_line(fd: int, size: int) -> int:
    """The offset just past the file's last newline, or 0 when it has none."""
    pos = size
    while pos > 0:
        start = max(0, pos - 64 * 1024)
        block = _read_range(fd, start, pos)
        index = block.rfind(b"\n")
        if index != -1:
            return start + index + 1
        pos = start
    return 0
