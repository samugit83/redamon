"""The log file service: list, read, download, zip, delete and measure what the
archive and the agent wrote under the logs root (LOGS_MANAGEMENT §6).

Only this module turns a log id into a file. A caller names an entry by its
project, group and stem, each checked against its pattern, never by a path. The
path is then opened one component at a time from the root without following a
link (`layout.open_dir_nofollow`), and each leaf with O_NOFOLLOW relative to its
folder's descriptor. The agent writes under the same root and this process runs
as root with the Docker socket, so a link planted anywhere on the way is a 404,
never a redirection.

What an entry is, per group:
  scan groups      <stem>.log or <stem>.log.gz, <stem>.meta.json, <stem>.detail/
  agent            the folder <stem>/ (session.log, its rotations, events.jsonl, meta.json)
  triage, codefix  <stem>.log, its rotations <stem>.log.N, <stem>.meta.json

The meta is display data only: the webapp decides who may read an entry. A
missing or unreadable meta is `null`, never an error.

Everything here blocks (walks, reads, decompression, zipping, deletion), so the
routes run it in Starlette's threadpool, never on the event loop.
"""
from __future__ import annotations

import errno
import gzip
import io
import os
import re
import shutil
import stat
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Optional

from . import archiver as archiver_mod
from . import layout

MAX_IDS = 500
MAX_TAIL_LINES = 5000
# The most text one content call returns, for `limit` and `tail` alike: the
# last 5000 lines of a Debug log can be far too big to hold.
MAX_LIMIT = 2 * 1024 * 1024
CHUNK = 256 * 1024
# A stored .gz decompresses to at most this much: the writer caps a log far
# below it, and a planted gzip bomb must not hold a thread for long.
MAX_GZ_BYTES = 2 * 1024 * 1024 * 1024
# How far back a read looks for the end of a running entry's last whole line.
MAX_LINE_SCAN = 8 * 1024 * 1024

AGENT_GROUPS = ("agent", "triage", "codefix")
SESSION_LOG = "session.log"
AGENT_META = "meta.json"
# `oversize`: larger than LOGS_DETAIL_MAX_RUN_MB allows, so the sweeper neither
# redacted it nor lets it be served.
DETAIL_STATES = ("none", "raw", "redacted", "oversize")

_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_ROTATED = re.compile(r"^(?P<stem>[A-Za-z0-9_-]{1,160})\.log(?:\.(?P<n>[1-9][0-9]{0,5}))?$")


class LogServiceError(Exception):
    status = 500
    code = "error"


class InvalidId(LogServiceError):
    status = 400
    code = "invalid_id"


class NotFound(LogServiceError):
    status = 404
    code = "not_found"


class InUse(LogServiceError):
    status = 409
    code = "log_in_use"


class Unavailable(LogServiceError):
    status = 503
    code = "logs_unavailable"


# --- The root, ids and folders ---------------------------------------------------------

def logs_root() -> str:
    """The mounted logs root, read at call time, or Unavailable."""
    root = layout.LOGS_ROOT
    if root is None:
        raise Unavailable()
    return root


def open_root(root: Optional[str] = None) -> int:
    try:
        return os.open(root or logs_root(), _DIR_FLAGS)
    except OSError as e:
        raise Unavailable() from e


def check_pid(project_id) -> str:
    if not layout.valid_pid(project_id):
        raise InvalidId()
    return project_id


def check_entry(group, stem) -> tuple:
    if not layout.valid_group(group) or not layout.valid_stem(stem):
        raise InvalidId()
    return group, stem


def parse_id(entry_id) -> tuple:
    """`<group>/<stem>` as (group, stem), or InvalidId."""
    if not isinstance(entry_id, str) or entry_id.count("/") != 1:
        raise InvalidId()
    return check_entry(*entry_id.split("/"))


def open_dir(base, parts) -> Optional[int]:
    """A folder's descriptor, or None when it is missing, a link or not a folder.
    For names taken from a listing; a name a caller gave goes through open_exact."""
    try:
        return layout.open_dir_nofollow(base, parts)
    except OSError:
        return None


def open_exact(base, parts) -> Optional[int]:
    """open_dir for a path built from a request: each component must be in its
    parent's listing as written, so on a case-insensitive disk `session_x` never
    opens another person's `SESSION_X` (CONTRACTS §1)."""
    try:
        return layout.open_dir_exact(base, parts)
    except OSError:
        return None


def _listing(dir_fd: int) -> set:
    try:
        return set(os.listdir(dir_fd))
    except OSError:
        return set()


def lstat_at(dir_fd: int, name: str) -> Optional[os.stat_result]:
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return None


def open_file(dir_fd: int, name: str) -> Optional[int]:
    """A regular file's descriptor, or None when it is missing, a link or anything else."""
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


def walk_stats(parent_fd: int, name: str) -> tuple:
    """(bytes, newest mtime) of the regular files under a folder; an empty folder
    gives its own mtime. Never follows a link; (0, 0.0) when it is missing."""
    st = lstat_at(parent_fd, name)
    if st is None or not stat.S_ISDIR(st.st_mode):
        return 0, 0.0
    total, newest = 0, None
    for _top, _dirs, files, dir_fd in os.fwalk(name, dir_fd=parent_fd, follow_symlinks=False):
        for leaf in files:
            fst = lstat_at(dir_fd, leaf)
            if fst is not None and stat.S_ISREG(fst.st_mode):
                total += fst.st_size
                newest = fst.st_mtime if newest is None else max(newest, fst.st_mtime)
    return total, st.st_mtime if newest is None else newest


# --- What a group folder holds ---------------------------------------------------------

@dataclass
class Found:
    """One entry of a group folder, as the disk shows it (no content read)."""
    group: str
    stem: str
    files: list = field(default_factory=list)   # names in the group folder (agent: the folder)
    bytes: int = 0
    newest: float = 0.0                          # the newest mtime of its files
    log: bool = False        # <stem>.log (agent: session.log)
    gz: bool = False         # <stem>.log.gz
    meta: bool = False
    detail: bool = False     # <stem>.detail/
    detail_bytes: int = 0

    @property
    def entry_id(self) -> str:
        return f"{self.group}/{self.stem}"

    @property
    def scan(self) -> bool:
        return self.group in layout.SCAN_GROUPS


def _role(group: str, name: str) -> Optional[tuple]:
    """(stem, role) of a name in a scan, triage or codefix folder, or None."""
    if name.endswith(".meta.json"):
        return name[:-len(".meta.json")], "meta"
    if group in layout.SCAN_GROUPS:
        for suffix, role in ((".log.gz", "gz"), (".log", "log"), (".detail", "detail")):
            if name.endswith(suffix):
                return name[:-len(suffix)], role
        return None
    m = _ROTATED.fullmatch(name)
    if m is None:
        return None
    return m.group("stem"), "log" if m.group("n") is None else "part"


def _agent_found(group_fd: int, name: str) -> Optional[Found]:
    st = lstat_at(group_fd, name)
    if st is None or not stat.S_ISDIR(st.st_mode) or not layout.valid_stem(name):
        return None
    size, newest = walk_stats(group_fd, name)
    f = Found("agent", name, [name], size, newest)
    folder_fd = open_dir(group_fd, (name,))
    if folder_fd is not None:
        try:
            f.meta = _is_reg(folder_fd, AGENT_META)
            f.log = _is_reg(folder_fd, SESSION_LOG)
        finally:
            os.close(folder_fd)
    return f


def _is_reg(dir_fd: int, name: str) -> bool:
    st = lstat_at(dir_fd, name)
    return st is not None and stat.S_ISREG(st.st_mode)


def _add(found: dict, group: str, group_fd: int, name: str, stem_wanted: Optional[str] = None) -> None:
    parsed = _role(group, name)
    if parsed is None or not layout.valid_stem(parsed[0]):
        return
    stem, role = parsed
    if stem_wanted is not None and stem != stem_wanted:
        return
    st = lstat_at(group_fd, name)
    if st is None:
        return
    if role == "detail":
        if not stat.S_ISDIR(st.st_mode):
            return
        size, newest = walk_stats(group_fd, name)
    elif stat.S_ISREG(st.st_mode):
        size, newest = st.st_size, st.st_mtime
    else:
        return
    f = found.setdefault(stem, Found(group, stem))
    f.files.append(name)
    f.bytes += size
    f.newest = max(f.newest, newest)
    if role == "detail":
        f.detail_bytes = size
    if role != "part":
        setattr(f, role, True)


def scan_group(group_fd: int, group: str) -> dict:
    """{stem: Found} for a group folder. Links, dot files (temp files) and names
    no stem matches are left out."""
    found: dict = {}
    try:
        names = os.listdir(group_fd)
    except OSError:
        return found
    for name in names:
        if name.startswith("."):
            continue
        if group == "agent":
            f = _agent_found(group_fd, name)
            if f is not None:
                found[name] = f
        else:
            _add(found, group, group_fd, name)
    return found


def find_entry(group_fd: int, group: str, stem: str) -> Optional[Found]:
    """One entry of a group folder, or None. Built from the folder's listing, so
    only names spelt exactly like the stem count (CONTRACTS §1)."""
    names = _listing(group_fd)
    if group == "agent":
        return _agent_found(group_fd, stem) if stem in names else None
    found: dict = {}
    for name in names:
        _add(found, group, group_fd, name, stem)
    return found.get(stem)


def read_meta(group_fd: int, f: Found) -> Optional[dict]:
    if not f.meta:
        return None
    if f.group != "agent":
        return layout.read_json_nofollow(group_fd, f"{f.stem}.meta.json")
    folder_fd = open_dir(group_fd, (f.stem,))
    if folder_fd is None:
        return None
    try:
        return layout.read_json_nofollow(folder_fd, AGENT_META)
    finally:
        os.close(folder_fd)


def is_tracked(project_id: str, group: str, stem: str) -> bool:
    """A scan entry a live container still writes (the archiver's memory decides,
    never the meta)."""
    arch = archiver_mod.current()
    return group in layout.SCAN_GROUPS and arch is not None and arch.is_tracked(project_id, group, stem)


def tracked_ids(project_id: Optional[str] = None) -> set:
    arch = archiver_mod.current()
    return arch.tracked_ids(project_id) if arch is not None else set()


def detail_running() -> bool:
    """A live scan container writes a detail folder."""
    arch = archiver_mod.current()
    return arch is not None and arch.detail_running()


def take_detail_ended() -> bool:
    """An entry with detail ended since the last call (read once)."""
    arch = archiver_mod.current()
    return arch is not None and arch.take_detail_ended()


def live_runs() -> Optional[dict]:
    """{project id: run ids} Docker lists as live, or None when it cannot be
    asked, or when no archive (and so no Docker client) runs."""
    arch = archiver_mod.current()
    return arch.live_runs() if arch is not None else None


# --- List and usage -------------------------------------------------------------------

def detail_state(meta: Optional[dict], f: Found) -> str:
    value = (meta or {}).get("detail")
    if value == "redacted" and f.detail_bytes > layout.detail_oversize_bytes():
        # Redacted under a larger cap, or a meta edited on the host: still refused.
        return "oversize"
    if value in DETAIL_STATES:
        return value
    # A detail folder no meta vouches for counts as not redacted.
    return "raw" if f.detail else "none"


def _entry(f: Found, meta: Optional[dict], in_use: bool) -> dict:
    return {
        "id": f.entry_id, "group": f.group, "stem": f.stem, "bytes": f.bytes,
        "in_use": in_use,
        "compressed": f.scan and f.gz and not f.log,
        "detail": detail_state(meta, f) if f.scan else "none",
        "meta": meta,
    }


def list_project(project_id: str) -> dict:
    """Every entry of a project, all ten groups, and its usage in bytes. No file
    content is read but the metas. `available` says whether new scan logs are
    being saved (the archive runs)."""
    check_pid(project_id)
    root_fd = open_root()
    entries, usage_bytes = [], 0
    try:
        projects_fd = open_exact(root_fd, ("projects",))
        project_fd = open_exact(projects_fd, (project_id,)) if projects_fd is not None else None
        try:
            if project_fd is not None:
                usage_bytes = walk_stats(projects_fd, project_id)[0]
                tracked = tracked_ids(project_id)
                for group in layout.GROUPS:
                    group_fd = open_exact(project_fd, (group,))
                    if group_fd is None:
                        continue
                    try:
                        found = scan_group(group_fd, group)
                        for stem in sorted(found, reverse=True):
                            f = found[stem]
                            entries.append(_entry(f, read_meta(group_fd, f),
                                                  f.scan and f.entry_id in tracked))
                    finally:
                        os.close(group_fd)
        finally:
            for fd in (project_fd, projects_fd):
                if fd is not None:
                    os.close(fd)
    finally:
        os.close(root_fd)
    return {"project_id": project_id, "available": archiver_mod.current() is not None,
            "usage_bytes": usage_bytes, "entries": entries}


def tree_bytes(root_fd: int) -> tuple:
    """(the whole root's bytes, {project id: bytes})."""
    total = 0
    for _top, _dirs, files, dir_fd in os.fwalk(".", dir_fd=root_fd, follow_symlinks=False):
        for leaf in files:
            st = lstat_at(dir_fd, leaf)
            if st is not None and stat.S_ISREG(st.st_mode):
                total += st.st_size
    projects = {}
    projects_fd = open_dir(root_fd, ("projects",))
    if projects_fd is not None:
        try:
            for name in sorted(os.listdir(projects_fd)):
                if layout.valid_pid(name):
                    st = lstat_at(projects_fd, name)
                    if st is not None and stat.S_ISDIR(st.st_mode):
                        projects[name] = walk_stats(projects_fd, name)[0]
        finally:
            os.close(projects_fd)
    return total, projects


def usage(quota_bytes: int) -> dict:
    """The whole root's bytes (projects, system, unassigned), each project's, and the quota."""
    root_fd = open_root()
    try:
        total, projects = tree_bytes(root_fd)
    finally:
        os.close(root_fd)
    return {"total_bytes": total, "quota_bytes": quota_bytes, "projects": projects}


# --- Reading one entry's text ----------------------------------------------------------

@dataclass
class _Opened:
    fd: int
    compressed: bool
    size: int
    # Served only up to its last whole line: something may still be writing it.
    complete_only: bool


def _log_candidates(group: str, stem: str) -> list:
    if group == "agent":
        return [(SESSION_LOG, False)]
    if group in layout.SCAN_GROUPS:
        return [(f"{stem}.log", False), (f"{stem}.log.gz", True)]
    return [(f"{stem}.log", False)]


def _open_log(project_id: str, group: str, stem: str) -> Optional[_Opened]:
    """The entry's text log; None for an entry that exists without one yet (a
    scan whose first line is not written). NotFound when there is no entry."""
    root_fd = open_root()
    try:
        parts = ("projects", project_id, group) + ((stem,) if group == "agent" else ())
        dir_fd = open_exact(root_fd, parts)
    finally:
        os.close(root_fd)
    if dir_fd is None:
        raise NotFound()
    try:
        # Only names spelt exactly so: a case variant is another entry.
        names = _listing(dir_fd)
        for name, compressed in _log_candidates(group, stem):
            if name not in names or lstat_at(dir_fd, name) is None:
                continue
            fd = open_file(dir_fd, name)
            if fd is None:
                # A link or a non-file under the log's name is refused, not skipped.
                raise NotFound()
            running = is_tracked(project_id, group, stem) or group in AGENT_GROUPS
            return _Opened(fd, compressed, os.fstat(fd).st_size, running and not compressed)
        meta_name = f"{stem}.meta.json"
        if group == "agent" or (meta_name in names and _is_reg(dir_fd, meta_name)):
            return None
        raise NotFound()
    finally:
        os.close(dir_fd)


def _last_line_end(read_at: Callable[[int, int], bytes], size: int) -> int:
    """The offset just past the last newline before `size` (0 when none). Looks
    back at most MAX_LINE_SCAN; past that the whole size counts as complete."""
    pos, floor = size, max(0, size - MAX_LINE_SCAN)
    while pos > floor:
        n = min(CHUNK, pos - floor)
        pos -= n
        i = read_at(n, pos).rfind(b"\n")
        if i >= 0:
            return pos + i + 1
    return 0 if floor == 0 else size


def _tail_start(read_at: Callable[[int, int], bytes], end: int, lines: int) -> int:
    """Where the last `lines` lines before `end` start, never more than MAX_LIMIT
    back: past that the answer starts at the window's first whole line."""
    if end <= 0:
        return 0
    floor = max(0, end - MAX_LIMIT)
    # The newline that ends the last line does not start another one.
    skip_last = read_at(1, end - 1) == b"\n"
    pos, seen, leftmost = end, 0, None
    while pos > floor:
        n = min(CHUNK, pos - floor)
        pos -= n
        block = read_at(n, pos)
        hi = len(block) - 1 if skip_last and pos + n == end else len(block)
        while True:
            i = block.rfind(b"\n", 0, hi)
            if i < 0:
                break
            seen += 1
            leftmost = pos + i
            if seen == lines:
                return pos + i + 1
            hi = i
    if floor == 0:
        return 0
    if read_at(1, floor - 1) == b"\n":
        return floor
    return leftmost + 1 if leftmost is not None else floor


def _cut_at_line(data: bytes) -> bytes:
    """A range that stops short of the end ends at its last whole line, when it has one."""
    i = data.rfind(b"\n")
    return data[:i + 1] if i >= 0 else data


def _pread_all(fd: int, n: int, pos: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = os.pread(fd, n - len(out), pos + len(out))
        if not chunk:
            break
        out += chunk
    return bytes(out)


def _gz_chunks(fd: int) -> Iterator[bytes]:
    """The decompressed text in chunks, up to MAX_GZ_BYTES; a corrupt or cut
    file ends where it stops making sense."""
    produced = 0
    with gzip.GzipFile(fileobj=io.FileIO(os.dup(fd), "rb", closefd=True), mode="rb") as gz:
        while produced < MAX_GZ_BYTES:
            try:
                chunk = gz.read(min(CHUNK, MAX_GZ_BYTES - produced))
            except (OSError, EOFError, zlib.error):
                return
            if not chunk:
                return
            produced += len(chunk)
            yield chunk


def read_content(project_id: str, group: str, stem: str, *, offset: Optional[int] = None,
                 limit: Optional[int] = None, tail: Optional[int] = None) -> tuple:
    """(text, next offset) of an entry's log. `tail` (capped at MAX_TAIL_LINES)
    gives its last lines; otherwise `offset`/`limit` (capped at MAX_LIMIT) a byte
    range of the decompressed text. A running entry is served up to its last
    whole line, and a range that stops short of the end ends at a whole line.
    The next offset is where the text served ends."""
    check_pid(project_id)
    check_entry(group, stem)
    opened = _open_log(project_id, group, stem)
    if opened is None:
        return b"", 0
    try:
        if tail is not None:
            lines = max(1, min(int(tail), MAX_TAIL_LINES))
            return _gz_tail(opened.fd, lines) if opened.compressed else _plain_tail(opened, lines)
        start = max(0, int(offset or 0))
        want = MAX_LIMIT if limit is None else max(1, min(int(limit), MAX_LIMIT))
        return _gz_range(opened.fd, start, want) if opened.compressed \
            else _plain_range(opened, start, want)
    finally:
        os.close(opened.fd)


def _plain_end(opened: _Opened) -> int:
    if not opened.complete_only:
        return opened.size
    return _last_line_end(lambda n, pos: os.pread(opened.fd, n, pos), opened.size)


def _plain_tail(opened: _Opened, lines: int) -> tuple:
    end = _plain_end(opened)
    start = _tail_start(lambda n, pos: os.pread(opened.fd, n, pos), end, lines)
    return _pread_all(opened.fd, end - start, start), end


def _plain_range(opened: _Opened, start: int, want: int) -> tuple:
    end = _plain_end(opened)
    if start >= end:
        return b"", start
    data = _pread_all(opened.fd, min(want, end - start), start)
    if start + len(data) < end:
        data = _cut_at_line(data)
    return data, start + len(data)


def _gz_tail(fd: int, lines: int) -> tuple:
    keep = MAX_LIMIT + CHUNK
    buf, total = bytearray(), 0
    for chunk in _gz_chunks(fd):
        buf += chunk
        total += len(chunk)
        if len(buf) > 2 * keep:
            del buf[:len(buf) - keep]
    base = total - len(buf)
    start = _tail_start(lambda n, pos: bytes(buf[pos - base:pos - base + n]), total, lines)
    return bytes(buf[start - base:]), total


def _gz_range(fd: int, start: int, want: int) -> tuple:
    pos, out = 0, bytearray()
    for chunk in _gz_chunks(fd):
        if pos + len(chunk) > start:
            out += chunk[max(0, start - pos):]
        pos += len(chunk)
        if len(out) > want:
            break
    data = _cut_at_line(bytes(out[:want])) if len(out) > want else bytes(out)
    return data, start + len(data)


# --- Downloads and zips ----------------------------------------------------------------

class FileChunks:
    """A file's first `size` bytes in chunks. The descriptor is closed at the
    end, by close(), or when the object is dropped unread: a generator never
    started would never run its `finally`, and a client may leave before the
    first byte."""

    def __init__(self, fd: int, size: int):
        self._fd: Optional[int] = fd
        self._left = size

    def __iter__(self):
        return self

    def __next__(self) -> bytes:
        if self._fd is not None and self._left > 0:
            chunk = os.read(self._fd, min(CHUNK, self._left))
            if chunk:
                self._left -= len(chunk)
                return chunk
        self.close()
        raise StopIteration

    def close(self) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            os.close(fd)

    def __del__(self):
        self.close()


def open_download(project_id: str, group: str, stem: str) -> tuple:
    """(filename, media type, size, chunks) of the stored log: `.log` or `.log.gz`
    (agent: session.log), cut at the size it has when opened."""
    check_pid(project_id)
    check_entry(group, stem)
    opened = _open_log(project_id, group, stem)
    if opened is None:
        raise NotFound()
    if opened.compressed:
        filename, media = f"{stem}.log.gz", "application/gzip"
    else:
        filename, media = f"{stem}.log", "text/plain; charset=utf-8"
    return filename, media, opened.size, FileChunks(opened.fd, opened.size)


class _ZipSink:
    """What zipfile writes to: an unseekable stream the generator drains after
    each chunk, so a zip never sits whole in memory or on disk."""

    def __init__(self):
        self._chunks: list = []

    def write(self, data) -> int:
        self._chunks.append(bytes(data))
        return len(data)

    def flush(self) -> None:
        pass

    def take(self) -> bytes:
        data = b"".join(self._chunks)
        self._chunks.clear()
        return data


_ZIP_EPOCH = 315532800  # 1980-01-01, the earliest date a zip member can carry


def _zip_info(name: str, mtime: float, compress: bool) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=time.gmtime(max(mtime, _ZIP_EPOCH))[:6])
    info.compress_type = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    info.external_attr = (stat.S_IFREG | layout.FILE_MODE) << 16
    return info


def _zip_file(zf: zipfile.ZipFile, sink: _ZipSink, name: str, fd: int) -> Iterator[bytes]:
    """One member from an open file, cut at the size it has now: a running
    entry's log keeps growing while the zip is written."""
    try:
        st = os.fstat(fd)
        info = _zip_info(name, st.st_mtime, not name.endswith(".gz"))
        # Tells zipfile up front whether the member needs zip64 sizes.
        info.file_size = st.st_size
        with zf.open(info, "w") as out:
            left = st.st_size
            while left > 0:
                chunk = os.read(fd, min(CHUNK, left))
                if not chunk:
                    break
                left -= len(chunk)
                out.write(chunk)
                data = sink.take()
                if data:
                    yield data
    finally:
        os.close(fd)
    yield sink.take()


def _zip_tree(zf, sink, parent_fd: int, folder: str, prefix: str) -> Iterator[bytes]:
    """Every regular file under a folder, as members under `prefix`. A scan
    container chose these names, so one outside the safe characters
    (layout.safe_name), anything under such a folder, and anything nested past
    DETAIL_MAX_DEPTH folders is left out."""
    for top, dirs, files, dir_fd in os.fwalk(folder, dir_fd=parent_fd, follow_symlinks=False):
        rel = os.path.relpath(top, folder)
        depth = 0 if rel == "." else rel.count("/") + 1
        dirs[:] = sorted(d for d in dirs if layout.safe_name(d)) if depth < layout.DETAIL_MAX_DEPTH else []
        for leaf in sorted(files):
            if not layout.safe_name(leaf):
                continue
            fd = open_file(dir_fd, leaf)
            if fd is not None:
                member = leaf if rel == "." else f"{rel}/{leaf}"
                yield from _zip_file(zf, sink, f"{prefix}{member}", fd)


def detail_note(state: str) -> str:
    if state == "running":
        return ("This entry's detail folder is not included: its scan is still running. A "
                "detail folder is served once its scan has ended and the folder has been "
                "redacted. Download the entry again then.\n")
    if state == "oversize":
        return ("This entry's detail folder is not included: it is larger than "
                "LOGS_DETAIL_MAX_RUN_MB allows (detail: 'oversize'), so it was neither redacted "
                "nor served. Raise LOGS_DETAIL_MAX_RUN_MB and the next hourly sweep redacts it, "
                "or delete the entry.\n")
    return (f"This entry's detail folder is not included: its meta says detail is {state!r}, "
            f"and a detail folder is served only once it has been redacted "
            f"(detail: 'redacted'). Download the entry again after the next sweep.\n")


def artifact_paths(meta: Optional[dict], stem: str) -> list:
    """The artifacts an AI attack entry's meta lists, as path parts, kept only
    when they name a garak report or hit log inside the entry's own run folder:
    the meta is display data anyone with host access can edit, and the stem ends
    with the run's id (archiver.make_stem)."""
    run_id = stem.rsplit("_", 1)[-1]
    out = []
    for rel in (meta or {}).get("artifacts") or []:
        if not isinstance(rel, str) or len(rel) > 1024 or not rel.endswith(archiver_mod.ARTIFACT_SUFFIXES):
            continue
        parts = rel.split("/")
        if len(parts) < 2 or parts[0] != run_id or not all(layout.safe_name(p) for p in parts):
            continue
        out.append(parts)
        if len(out) >= archiver_mod.MAX_ARTIFACTS:
            break
    return out


def _zip_artifacts(zf, sink, meta, stem: str, prefix: str) -> Iterator[bytes]:
    """The artifacts read in place under the scanner's output root with the
    descriptor walk (the scan container writes there); a link or a missing file
    is left out."""
    for parts in artifact_paths(meta, stem):
        dir_fd = open_exact(archiver_mod.AI_ATTACK_OUTPUT_ROOT, parts[:-1])
        if dir_fd is None:
            continue
        try:
            fd = open_file(dir_fd, parts[-1]) if layout.exact_name(dir_fd, parts[-1]) else None
        finally:
            os.close(dir_fd)
        if fd is not None:
            yield from _zip_file(zf, sink, f"{prefix}{stem}.artifacts/{'/'.join(parts)}", fd)


def _zip_entry(zf, sink, root_fd: int, project_id: str, group: str, stem: str,
               prefix: str) -> Iterator[bytes]:
    group_fd = open_exact(root_fd, ("projects", project_id, group))
    if group_fd is None:
        return
    try:
        f = find_entry(group_fd, group, stem)
        if f is None:
            return
        if group == "agent":
            yield from _zip_tree(zf, sink, group_fd, stem, f"{prefix}{stem}/")
            return
        meta = read_meta(group_fd, f)
        for name in sorted(n for n in f.files if not n.endswith(".detail")):
            fd = open_file(group_fd, name)
            if fd is not None:
                yield from _zip_file(zf, sink, f"{prefix}{name}", fd)
        if not f.scan:
            return
        state = detail_state(meta, f)
        if is_tracked(project_id, group, stem):
            # Its scan may still write into the folder, whatever the meta says.
            state = "running"
        if f.detail and state == "redacted":
            yield from _zip_tree(zf, sink, group_fd, f"{stem}.detail", f"{prefix}{stem}.detail/")
        elif f.detail or state in ("raw", "oversize"):
            zf.writestr(_zip_info(f"{prefix}{stem}.detail.txt", time.time(), True), detail_note(state))
            yield sink.take()
        if group == "ai_attack":
            yield from _zip_artifacts(zf, sink, meta, stem, prefix)
    finally:
        os.close(group_fd)


def plan_zip(project_id: str, ids: Iterable) -> list:
    """The (group, stem) of each id, in order and once each, after checking that
    every one exists: one bad id fails the whole request before any byte is sent."""
    check_pid(project_id)
    wanted = list(dict.fromkeys(parse_id(i) for i in ids))
    root_fd = open_root()
    groups: dict = {}
    try:
        for group, stem in wanted:
            if group not in groups:
                groups[group] = open_exact(root_fd, ("projects", project_id, group))
            if groups[group] is None or find_entry(groups[group], group, stem) is None:
                raise NotFound()
    finally:
        for fd in groups.values():
            if fd is not None:
                os.close(fd)
        os.close(root_fd)
    return wanted


def stream_zip(project_id: str, entries: list, *, prefixed: bool = True) -> Iterator[bytes]:
    """One zip of the planned entries, written as it is read. Each member is cut
    at the size its file had when the member started. With `prefixed` each
    entry sits under its group's folder (a zip of many); a bundle of one entry
    is flat. An entry deleted after the plan is left out."""
    sink = _ZipSink()
    root_fd = open_root()
    try:
        with zipfile.ZipFile(sink, "w", allowZip64=True) as zf:
            for group, stem in entries:
                prefix = f"{group}/" if prefixed else ""
                yield from _zip_entry(zf, sink, root_fd, project_id, group, stem, prefix)
        yield sink.take()
    finally:
        os.close(root_fd)


def open_bundle(project_id: str, group: str, stem: str) -> tuple:
    """(filename, chunks) of one entry's zip: its files, its redacted detail and its artifacts."""
    check_pid(project_id)
    check_entry(group, stem)
    entries = plan_zip(project_id, [f"{group}/{stem}"])
    return f"{group}_{stem}.zip", stream_zip(project_id, entries, prefixed=False)


# --- Deleting --------------------------------------------------------------------------

def remove_tree(parent_fd: int, name: str, *, retry_not_empty: bool = False) -> bool:
    """Remove a folder without following a link anywhere in it (`shutil.rmtree`
    on a descriptor); a link or a file in its place is unlinked itself, never
    followed. False when nothing was there. Raises OSError.

    With `retry_not_empty`, a folder that gained a file during the walk gets one
    more pass: a whole project's folder is still written by writers that take no
    project lock (a late agent record, a scan spawned meanwhile)."""
    st = lstat_at(parent_fd, name)
    if st is None:
        return False
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(name, dir_fd=parent_fd)
        return True
    try:
        shutil.rmtree(name, dir_fd=parent_fd)
    except OSError as e:
        if not retry_not_empty or e.errno != errno.ENOTEMPTY:
            raise
        try:
            shutil.rmtree(name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
    return True


def remove_entry(group_fd: int, f: Found) -> bool:
    """Delete every file of an entry; its detail folder goes with it. The caller
    holds the entry's lock. Raises OSError."""
    removed = False
    for name in f.files:
        if f.group == "agent" or name.endswith(".detail"):
            removed = remove_tree(group_fd, name) or removed
        else:
            try:
                os.unlink(name, dir_fd=group_fd)
                removed = True
            except FileNotFoundError:
                pass
    return removed


def delete_entries(project_id: str, ids: list) -> dict:
    """Delete each id under its entry lock. Refusals, per id: `log_in_use` (a
    scan entry a live container still writes), `not_found`, `invalid_id`, and
    `io_error` (the disk refused its removal; part of it may be gone). One id
    never fails the call."""
    check_pid(project_id)
    root_fd = open_root()
    deleted, refused = [], []
    try:
        for raw in dict.fromkeys(ids):
            try:
                group, stem = parse_id(raw)
            except InvalidId:
                refused.append({"id": raw, "reason": "invalid_id"})
                continue
            entry_id = f"{group}/{stem}"
            with layout.entry_lock(project_id, group, stem):
                if is_tracked(project_id, group, stem):
                    refused.append({"id": entry_id, "reason": "log_in_use"})
                    continue
                group_fd = open_exact(root_fd, ("projects", project_id, group))
                try:
                    f = find_entry(group_fd, group, stem) if group_fd is not None else None
                    if f is not None and remove_entry(group_fd, f):
                        deleted.append(entry_id)
                    else:
                        refused.append({"id": entry_id, "reason": "not_found"})
                except OSError:
                    refused.append({"id": entry_id, "reason": "io_error"})
                finally:
                    if group_fd is not None:
                        os.close(group_fd)
    finally:
        os.close(root_fd)
    return {"deleted": deleted, "refused": refused}


def delete_agent_session(project_id: str, session_id) -> dict:
    """Remove one chat session's folder, named from its RAW session id by
    `layout.route_key` exactly as the agent names it, never used as a path. An
    empty id is InvalidId. A folder only a case variant of the key matches is
    another session's and stays (CONTRACTS §1)."""
    check_pid(project_id)
    if not isinstance(session_id, str) or not session_id:
        raise InvalidId()
    folder = layout.route_key(session_id)
    root_fd = open_root()
    try:
        agent_fd = open_exact(root_fd, ("projects", project_id, "agent"))
    finally:
        os.close(root_fd)
    if agent_fd is None:
        return {"success": True, "removed": False}
    try:
        with layout.entry_lock(project_id, "agent", folder):
            st = lstat_at(agent_fd, folder) if layout.exact_name(agent_fd, folder) else None
            if st is None or not stat.S_ISDIR(st.st_mode):
                return {"success": True, "removed": False}
            try:
                shutil.rmtree(folder, dir_fd=agent_fd)
            except OSError as e:
                raise Unavailable() from e
            return {"success": True, "removed": True}
    finally:
        os.close(agent_fd)


def delete_plugin_group(project_id: str, group: str) -> dict:
    """Remove the whole folder of a Core plugin's group from one project. A group of
    the core is InvalidId; one a live container still writes to is refused."""
    check_pid(project_id)
    if not layout.valid_plugin_group(group):
        raise InvalidId()
    with layout.project_lock(project_id):
        if any(entry_id.partition("/")[0] == group for entry_id in tracked_ids(project_id)):
            raise InUse()
        root_fd = open_root()
        try:
            project_fd = open_exact(root_fd, ("projects", project_id))
        finally:
            os.close(root_fd)
        if project_fd is None:
            return {"success": True, "removed": False}
        try:
            if not layout.exact_name(project_fd, group):
                return {"success": True, "removed": False}
            return {"success": True, "removed": remove_tree(project_fd, group)}
        except OSError as e:
            raise Unavailable() from e
        finally:
            os.close(project_fd)


def delete_project(project_id: str) -> dict:
    """Stop the archive writing the project's entries, then remove its whole
    tree, holding the project's lock: the mark set first makes a sweep step
    working in the project (a gzip) let go at its next chunk, and the sweeper's
    orphan step leaves the project alone afterwards (layout.project_gone)."""
    check_pid(project_id)
    with layout.deleting_project(project_id), layout.project_lock(project_id):
        arch = archiver_mod.current()
        if arch is not None:
            arch.untrack_project(project_id)
        root_fd = open_root()
        try:
            projects_fd = open_exact(root_fd, ("projects",))
        finally:
            os.close(root_fd)
        if projects_fd is None:
            return {"success": True, "removed": False, "bytes": 0}
        try:
            if not layout.exact_name(projects_fd, project_id):
                return {"success": True, "removed": False, "bytes": 0}
            size = walk_stats(projects_fd, project_id)[0]
            try:
                removed = remove_tree(projects_fd, project_id, retry_not_empty=True)
            except OSError as e:
                raise Unavailable() from e
            return {"success": True, "removed": removed, "bytes": size if removed else 0}
        finally:
            os.close(projects_fd)
