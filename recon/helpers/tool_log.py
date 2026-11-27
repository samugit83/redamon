"""The per-run detail of each recon tool run, for the Logs tab at Verbose and Debug.

The orchestrator binds the run's detail folder at ``REDAMON_DETAIL_DIR`` and sets
``REDAMON_LOG_LEVEL`` only when the project asks for verbose or debug logs. At
normal, with the variable unset, or with no folder, ``record`` does nothing.

- verbose: one JSON line per tool run in ``tools.jsonl``.
- debug: the same line, plus ``<seq>_<tool>.out`` with the full stdout and stderr
  and a copy of each output file the tool wrote. Every file is capped at
  ``LOGS_DETAIL_MAX_FILE_MB`` and the whole folder at ``LOGS_DETAIL_MAX_RUN_MB``;
  past a cap a marker is written and that writing stops.

Nothing here prints. Recon stdout is the live drawer, open at plain recon:read,
and a tool's command line and raw output are not for that audience. The detail
is written raw and the orchestrator redacts it after the run, before it is ever
served. The argv is masked here, by structure, because no pattern can know the
name of a header an auth profile injects (recon/helpers/auth_profile.py).
"""

from __future__ import annotations

import json
import os
import re
import stat
import threading
from typing import Optional, Sequence, Union

REDACTED = "[REDACTED]"

_LEVEL_ENV = "REDAMON_LOG_LEVEL"
_DIR_ENV = "REDAMON_DETAIL_DIR"
_FILE_CAP_ENV = "LOGS_DETAIL_MAX_FILE_MB"
_RUN_CAP_ENV = "LOGS_DETAIL_MAX_RUN_MB"
_DEFAULT_FILE_CAP_MB = 32
_DEFAULT_RUN_CAP_MB = 512
_MIB = 1024 * 1024
_STDERR_TAIL_BYTES = 4096
_CHUNK = 1024 * 1024
_JSONL = "tools.jsonl"

_HEADER_FLAGS = frozenset({"-H", "--header", "-header", "--headers"})
# hakrawler takes its headers as `-h "A: 1;;B: 2"`. Elsewhere -h is help and takes
# no value, so the next argument is masked only when it reads as a header.
_LOOSE_HEADER_FLAGS = frozenset({"-h"})
_CREDENTIAL_FLAGS = frozenset({"-key", "--api-key", "-token", "--token", "--registry-token",
                               "--service-account", "-auth"})
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# arjun joins several headers with a newline, hakrawler with ";;".
_HEADER_SEPARATORS = re.compile(r"(\r?\n|;;)")
_URL_USERINFO = re.compile(r"(://[^/\s:@]*:)[^@/\s]*@")
_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")

_FILE_FLAGS = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_SOURCE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


# =============================================================================
# Argv masking
# =============================================================================

def _mask_header(value: str) -> str:
    """`Name: value` becomes `Name: [REDACTED]`; anything else, all of it."""
    stripped = value.strip()
    if stripped.startswith("{"):
        # graphql-cop takes each header as a JSON object.
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            return json.dumps({str(k): REDACTED for k in obj})
    out = []
    for part in _HEADER_SEPARATORS.split(value):
        if not part or _HEADER_SEPARATORS.fullmatch(part):
            out.append(part)
            continue
        name, sep, _ = part.partition(":")
        name = name.strip()
        out.append(f"{name}: {REDACTED}" if sep and _HEADER_NAME.fullmatch(name) else REDACTED)
    return "".join(out)


def mask_argv(argv: Sequence) -> list:
    """The argv with every header value and credential-flag argument masked.

    A header keeps its name (`-H "X-Api-Key: [REDACTED]"`), so the detail still
    says which headers a tool sent. Covers `-H value`, `-H=value`, `-H'Name: v'`,
    the long forms, and a password in a URL's userinfo.
    """
    out = []
    pending = None
    for raw in argv:
        arg = str(raw)
        if pending == "header":
            pending = None
            out.append(_mask_header(arg))
            continue
        if pending == "credential":
            pending = None
            out.append(REDACTED)
            continue
        if pending == "loose":
            pending = None
            if ":" in arg:
                out.append(_mask_header(arg))
                continue
        if arg in _HEADER_FLAGS:
            pending = "header"
        elif arg in _CREDENTIAL_FLAGS:
            pending = "credential"
        elif arg in _LOOSE_HEADER_FLAGS:
            pending = "loose"
        else:
            flag, eq, value = arg.partition("=")
            if eq and flag in _HEADER_FLAGS:
                arg = f"{flag}={_mask_header(value)}"
            elif eq and flag in _CREDENTIAL_FLAGS:
                arg = f"{flag}={REDACTED}"
            elif eq and flag in _LOOSE_HEADER_FLAGS and ":" in value:
                arg = f"{flag}={_mask_header(value)}"
            elif arg.startswith("-H") and not arg.startswith("-H=") and ":" in arg:
                arg = "-H" + _mask_header(arg[2:])
            else:
                arg = _URL_USERINFO.sub(rf"\g<1>{REDACTED}@", arg)
        out.append(arg)
    return out


# =============================================================================
# Output a streaming reader collects
# =============================================================================

def _level() -> Optional[str]:
    """`verbose` or `debug` when there is a detail folder to write to, else None."""
    level = (os.environ.get(_LEVEL_ENV) or "").strip().lower()
    if level not in ("verbose", "debug"):
        return None
    path = os.environ.get(_DIR_ENV) or ""
    return level if path and os.path.isdir(path) else None


class StreamCapture:
    """The lines a streaming reader already reads, handed to ``record(stdout=...)``.

    Debug writes them out, so only debug keeps them, and only up to the per-file
    cap; verbose counts their bytes; normal does nothing. ``withheld()`` makes
    one that never keeps a byte.
    """

    def __init__(self, *, withhold: bool = False):
        level = _level()
        self._count = level is not None
        self._keep = level == "debug" and not withhold
        self._limit = _cap(_FILE_CAP_ENV, _DEFAULT_FILE_CAP_MB) + 1
        self._parts: list = []
        self._kept = 0
        self.total = 0
        self.withheld = withhold

    def add(self, line: Union[str, bytes, None]) -> None:
        if not self._count or not line:
            return
        try:
            text = _as_text(line)
            size = _utf8_len(text)
            self.total += size
            if self._keep and self._kept < self._limit:
                self._parts.append(text)
                self._kept += size
        except Exception:  # noqa: BLE001 - collecting detail never breaks a reader
            pass

    def text(self) -> str:
        return "".join(self._parts)


def withheld(data: Union[str, bytes, None]) -> StreamCapture:
    """Output that holds secrets by definition (a secret scanner's findings):
    its size is recorded, its bytes never."""
    capture = StreamCapture(withhold=True)
    capture.add(data)
    return capture


# =============================================================================
# The run's detail folder
# =============================================================================

class _Run:
    """One detail folder: the seq counter and the bytes written, across threads."""

    def __init__(self, used: int, jsonl_bytes: int):
        self.lock = threading.Lock()
        self.seq = 0
        self.used = used
        self.jsonl_bytes = jsonl_bytes
        self.jsonl_capped = False
        self.full = False


_runs: dict = {}
_runs_lock = threading.Lock()


def _cap(name: str, default_mb: int) -> int:
    try:
        mb = float(os.environ.get(name) or default_mb)
    except ValueError:
        mb = default_mb
    return round((mb if mb > 0 else default_mb) * _MIB)


def _run_for(path: str, dir_fd: int) -> _Run:
    with _runs_lock:
        run = _runs.get(path)
        if run is None:
            # What an earlier process left counts against the run cap too.
            used, jsonl = 0, 0
            with os.scandir(dir_fd) as entries:
                for entry in entries:
                    if entry.is_file(follow_symlinks=False):
                        size = entry.stat(follow_symlinks=False).st_size
                        used += size
                        if entry.name == _JSONL:
                            jsonl = size
            run = _runs[path] = _Run(used, jsonl)
        return run


def _safe(value, limit: int) -> str:
    return _UNSAFE.sub("_", str(value))[:limit]


def _as_text(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def _utf8_len(text: str) -> int:
    if text.isascii():
        return len(text)
    return sum(len(text[i:i + _CHUNK].encode("utf-8", errors="replace"))
               for i in range(0, len(text), _CHUNK))


def _tail(text: str) -> str:
    raw = text[-_STDERR_TAIL_BYTES:].encode("utf-8", errors="replace")[-_STDERR_TAIL_BYTES:]
    return raw.decode("utf-8", errors="ignore")


def _open_file(dir_fd: int, name: str, extra: int) -> int:
    fd = os.open(name, _FILE_FLAGS | os.O_CREAT | extra, 0o644, dir_fd=dir_fd)
    try:
        owner = os.fstat(dir_fd)
        os.fchown(fd, owner.st_uid, owner.st_gid)
        os.fchmod(fd, 0o644)
    except OSError:
        pass  # a refused chown leaves the file readable; it never fails the record
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _line(obj: dict) -> bytes:
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8", errors="replace")


def _append_jsonl(dir_fd: int, data: bytes) -> int:
    fd = _open_file(dir_fd, _JSONL, os.O_APPEND)
    try:
        _write_all(fd, data)
    finally:
        os.close(fd)
    return len(data)


def _mark_full(run: _Run, dir_fd: int, run_cap: int) -> None:
    """Called with run.lock held: the run cap's marker, once, then no more writes."""
    if run.full:
        return
    run.full = True
    run.used += _append_jsonl(dir_fd, _line({"marker": "run_cap", "cap_mb": run_cap / _MIB}))


def _jsonl_line(run: _Run, dir_fd: int, entry: dict, file_cap: int, run_cap: int) -> None:
    """Called with run.lock held, so the lines land in seq order."""
    if run.full or run.jsonl_capped:
        return
    data = _line(entry)
    if run.jsonl_bytes + len(data) > file_cap:
        run.jsonl_capped = True
        marker = _append_jsonl(dir_fd, _line({"marker": "file_cap", "file": _JSONL,
                                              "cap_mb": file_cap / _MIB}))
        run.used += marker
        run.jsonl_bytes += marker
        return
    if run.used + len(data) > run_cap:
        _mark_full(run, dir_fd, run_cap)
        return
    written = _append_jsonl(dir_fd, data)
    run.used += written
    run.jsonl_bytes += written


def _reserve(run: _Run, want: int, run_cap: int) -> int:
    with run.lock:
        if run.full:
            return 0
        grant = max(0, min(want, run_cap - run.used))
        run.used += grant
        return grant


def _write_capped(run: _Run, dir_fd: int, name: str, chunks, file_cap: int, run_cap: int) -> None:
    """Write `chunks` (bytes) to `name` up to both caps; past one, its marker and stop."""
    fd = _open_file(dir_fd, name, os.O_TRUNC)
    written = 0
    try:
        for chunk in chunks:
            while chunk:
                if written >= file_cap:
                    _write_all(fd, f"\n[detail truncated: the {file_cap / _MIB:g} MB "
                                   f"per-file cap was reached]\n".encode())
                    return
                piece = chunk[:file_cap - written]
                grant = _reserve(run, len(piece), run_cap)
                _write_all(fd, piece[:grant])
                written += grant
                if grant < len(piece):
                    _write_all(fd, f"\n[detail truncated: the run's {run_cap / _MIB:g} MB "
                                   f"detail cap was reached]\n".encode())
                    with run.lock:
                        _mark_full(run, dir_fd, run_cap)
                    return
                chunk = chunk[len(piece):]
    finally:
        os.close(fd)


def _text_chunks(text: str):
    for i in range(0, len(text), _CHUNK):
        yield text[i:i + _CHUNK].encode("utf-8", errors="replace")


def _out_chunks(stdout, stderr: str):
    yield b"===== stdout =====\n"
    if isinstance(stdout, StreamCapture):
        if stdout.withheld:
            yield (f"[withheld: {stdout.total} bytes; this tool's output holds "
                   f"secrets by definition]\n").encode()
        else:
            yield from _text_chunks(stdout.text())
    else:
        yield from _text_chunks(_as_text(stdout))
    yield b"\n===== stderr =====\n"
    yield from _text_chunks(stderr)


def _source_chunks(fd: int):
    while True:
        data = os.read(fd, _CHUNK)
        if not data:
            return
        yield data


def _copy_files(run: _Run, dir_fd: int, prefix: str, files, file_cap: int, run_cap: int) -> None:
    taken = set()
    for path in files:
        if run.full:
            return
        try:
            # A link or a FIFO in a tool's output folder is never followed or read.
            src = os.open(os.fspath(path), _SOURCE_FLAGS)
        except (OSError, TypeError, ValueError):
            continue
        try:
            if not stat.S_ISREG(os.fstat(src).st_mode):
                continue
            stem, ext = os.path.splitext(os.path.basename(os.fspath(path)))
            stem = _safe(stem, 80) or "file"
            name = f"{prefix}_{stem}" + (f".{_safe(ext[1:], 16)}" if ext[1:] else "")
            n = 1
            while name in taken:
                n += 1
                name = f"{prefix}_{stem}_{n}" + (f".{_safe(ext[1:], 16)}" if ext[1:] else "")
            taken.add(name)
            _write_capped(run, dir_fd, name, _source_chunks(src), file_cap, run_cap)
        finally:
            os.close(src)


# =============================================================================
# Public entry point
# =============================================================================

def record(tool: str, argv: Sequence[str], *, rc: Optional[int], duration_s: float,
           stdout: Union[str, bytes, StreamCapture, None],
           stderr: Union[str, bytes, None], timed_out: bool = False,
           files: Sequence[str] = ()) -> None:
    """Record one tool run in the run's detail folder. Never raises, never prints.

    ``argv`` is the command the tool really ran; ``rc`` None when it never
    exited on its own (a timeout, a kill). ``stdout`` may be a ``StreamCapture``
    for a reader that streamed it. ``files`` are the output files the tool
    wrote, copied at debug.
    """
    try:
        _record(tool, argv, rc, duration_s, stdout, stderr, timed_out, files)
    except Exception:  # noqa: BLE001 - the detail never changes the scan
        pass


def _record(tool, argv, rc, duration_s, stdout, stderr, timed_out, files) -> None:
    level = _level()
    if level is None:
        return
    path = os.environ[_DIR_ENV]
    file_cap = _cap(_FILE_CAP_ENV, _DEFAULT_FILE_CAP_MB)
    run_cap = _cap(_RUN_CAP_ENV, _DEFAULT_RUN_CAP_MB)
    name = _safe(tool, 40) or "tool"
    stderr_text = _as_text(stderr)
    if isinstance(stdout, StreamCapture):
        stdout_bytes = stdout.total
    else:
        stdout_bytes = _utf8_len(_as_text(stdout))
    try:
        duration = max(0.0, round(float(duration_s), 3))
    except (TypeError, ValueError):
        duration = 0.0
    entry = {
        "tool": name,
        "argv": mask_argv(argv or ()),
        "rc": rc if isinstance(rc, int) and not isinstance(rc, bool) else None,
        "timed_out": bool(timed_out),
        "duration_s": duration,
        "stdout_bytes": stdout_bytes,
        "stderr_tail": _tail(stderr_text),
    }

    dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        run = _run_for(path, dir_fd)
        with run.lock:
            run.seq += 1
            seq = run.seq
            _jsonl_line(run, dir_fd, {"seq": seq, **entry}, file_cap, run_cap)
        if level != "debug" or run.full:
            return
        prefix = f"{seq:05d}_{name}"
        _write_capped(run, dir_fd, f"{prefix}.out", _out_chunks(stdout, stderr_text),
                      file_cap, run_cap)
        if isinstance(files, (str, bytes, os.PathLike)):
            files = [files]
        _copy_files(run, dir_fd, prefix, files or (), file_cap, run_cap)
    finally:
        os.close(dir_fd)
