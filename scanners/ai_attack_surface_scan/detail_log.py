"""Verbose and Debug detail of a scan: the scanner's log records in
<REDAMON_DETAIL_DIR>/scanner.log.

The orchestrator binds a per-run detail folder at REDAMON_DETAIL_DIR only when the
project's level for this log group is verbose or debug, and redacts it once the run
ends, so records are written raw. Nothing here writes to stdout or stderr: the live
drawers stream a scan's output to anyone who may read the project, so a Verbose run
prints exactly what a normal one prints.

Each scan image copies only its own folder, so gvm_scan, github_secret_hunt,
trufflehog_scan and ai_attack_surface_scan each hold this file, byte for byte
(tests/test_scanner_detail_log.py).
"""

from __future__ import annotations

import logging
import os
from typing import Callable, Iterable, Optional

LEVELS = ("normal", "verbose", "debug")
LOG_NAME = "scanner.log"
_MB = 1024 * 1024
_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def level() -> str:
    """REDAMON_LOG_LEVEL; unset or anything unknown is normal."""
    value = (os.environ.get("REDAMON_LOG_LEVEL") or "").strip().lower()
    return value if value in LEVELS else "normal"


def _cap(name: str, default_mb: int) -> int:
    try:
        mb = float(os.environ.get(name) or default_mb)
    except ValueError:
        mb = default_mb
    return int((mb if mb > 0 else default_mb) * _MB)


def _used(folder: str) -> int:
    total = 0
    for base, _dirs, names in os.walk(folder):
        for name in names:
            try:
                total += os.lstat(os.path.join(base, name)).st_size
            except OSError:
                pass
    return total


def marker(limit: int) -> bytes:
    return (f"[redamon] detail cap of {limit} bytes reached: "
            "nothing more is written to this file\n").encode()


class _Capped:
    """A file that takes bytes up to its cap (the per-file cap, or what the run's
    cap leaves), then a marker line, then nothing. Never raises after it opens: a
    full disk ends the file the same way, and the scan goes on."""

    def __init__(self, path: str, folder: str):
        self.limit = max(0, min(_cap("LOGS_DETAIL_MAX_FILE_MB", 32),
                                _cap("LOGS_DETAIL_MAX_RUN_MB", 512) - _used(folder)))
        self._left = self.limit - len(marker(self.limit)) - 1
        if self._left <= 0:
            raise OSError("no room left in the detail folder")
        self._fh = open(path, "ab")
        try:
            st = os.stat(folder)
            # Every writer under the logs root hands its files to the root's owner.
            # A scan running as a non-root uid is refused, and already owns it.
            os.chown(path, st.st_uid, st.st_gid)
        except OSError:
            pass
        try:
            os.chmod(path, 0o644)
        except OSError:
            pass

    def write(self, data: bytes) -> bool:
        if self._fh is None:
            return False
        try:
            if len(data) <= self._left:
                self._fh.write(data)
                self._fh.flush()
                self._left -= len(data)
                return True
            self._fh.write(data[:self._left] + b"\n" + marker(self.limit))
        except OSError:
            pass
        self.close()
        return False

    def close(self) -> None:
        fh, self._fh = self._fh, None
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass


class _CappedHandler(logging.Handler):
    """Never calls handleError, which would print a traceback to stderr."""

    def __init__(self, sink: _Capped):
        super().__init__(logging.DEBUG)
        self._sink = sink
        self.setFormatter(logging.Formatter(_FORMAT))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            data = (self.format(record) + "\n").encode("utf-8", "replace")
        except Exception:
            return
        self._sink.write(data)

    def close(self) -> None:
        self._sink.close()
        super().close()


def _logger(name: str) -> logging.Logger:
    return logging.getLogger() if name == "root" else logging.getLogger(name)


class _AsBefore(logging.Filter):
    """On a handler that was already there (a console): pass only a record its
    logger would have made before attach() lowered the levels, so raising a logger
    to DEBUG never makes a console print more."""

    def __init__(self, before: dict):
        super().__init__()
        self._before = before

    def filter(self, record: logging.LogRecord) -> bool:
        node: Optional[logging.Logger] = _logger(record.name)
        while node is not None:
            lvl = self._before.get(node.name, node.level)
            if lvl:
                return record.levelno >= lvl
            node = node.parent
        return True


class _LastResort(logging.Handler):
    """Root had no handler, so Python printed a WARNING that met no handler on its
    way up through logging.lastResort. The detail handler on root would count as
    one and silence those lines; this prints exactly what lastResort would have."""

    def __init__(self, ours: set):
        super().__init__()
        self._ours = ours

    def emit(self, record: logging.LogRecord) -> None:
        last = logging.lastResort
        if last is None or record.levelno < last.level:
            return
        node: Optional[logging.Logger] = _logger(record.name)
        while node is not None:
            if any(h not in self._ours for h in node.handlers):
                return
            node = node.parent
        last.handle(record)


def _consoles(names: Iterable[str], ours: set) -> list:
    """The handlers already on each named logger, its ancestors and its children."""
    existing = [lg for lg in list(logging.Logger.manager.loggerDict.values())
                if isinstance(lg, logging.Logger)]
    found: list = []
    for name in names:
        chain = [lg for lg in existing if lg.name.startswith(name + ".")]
        node: Optional[logging.Logger] = logging.getLogger(name)
        while node is not None:
            chain.append(node)
            node = node.parent
        for lg in chain:
            for h in lg.handlers:
                if h not in ours and h not in found:
                    found.append(h)
    return found


class Detail:
    """What attach() set up. Inactive (normal, or no usable folder) it does nothing."""

    def __init__(self, lvl: str, folder: Optional[str] = None):
        self.level = lvl
        self.folder = folder
        self._undo: list = []

    @property
    def active(self) -> bool:
        return self.folder is not None

    @property
    def debug(self) -> bool:
        return self.active and self.level == "debug"

    def defer(self, undo: Callable[[], None]) -> None:
        """Run `undo` at close(), before what attach() itself set up is undone."""
        self._undo.append(undo)

    def copy(self, src: str, name: str, start: int = 0) -> None:
        """Copy a file the scan wrote, from byte `start`, into the detail folder,
        cut at the cap."""
        if not self.active:
            return
        try:
            sink = _Capped(os.path.join(self.folder, name), self.folder)
        except Exception:
            return
        try:
            with open(src, "rb") as fh:
                fh.seek(start)
                while (chunk := fh.read(_MB)) and sink.write(chunk):
                    pass
        except Exception:
            pass
        sink.close()

    def close(self) -> None:
        while self._undo:
            try:
                self._undo.pop()()
            except Exception:
                pass


def attach(loggers: Iterable[str], debug_loggers: Iterable[str] = ()) -> Detail:
    """At Verbose and Debug, write every record of `loggers` (the scanner's own),
    from DEBUG up, to scanner.log; at Debug `debug_loggers` too (a library's). The
    handler sits on the root logger, so the file also keeps what any library logs
    at its usual level. Stdout and stderr stay what they are at normal. Never
    raises: a missing or unwritable folder means no detail."""
    lvl = level()
    folder = os.environ.get("REDAMON_DETAIL_DIR") or ""
    if lvl == "normal" or not folder or not os.path.isdir(folder):
        return Detail(lvl)
    try:
        handler = _CappedHandler(_Capped(os.path.join(folder, LOG_NAME), folder))
    except Exception:
        return Detail(lvl)
    detail = Detail(lvl, folder)
    names = list(loggers) + (list(debug_loggers) if lvl == "debug" else [])
    try:
        root = logging.getLogger()
        ours = {handler}
        added = [handler]
        if not root.handlers:
            added.append(_LastResort(ours))
            ours.update(added)
        before = {name: logging.getLogger(name).level for name in names}
        guard = _AsBefore(before)
        detail.defer(handler.close)
        for h in added:
            root.addHandler(h)
            detail.defer(lambda h=h: root.removeHandler(h))
        for h in _consoles(names, ours):
            h.addFilter(guard)
            detail.defer(lambda h=h: h.removeFilter(guard))
        for name in names:
            logging.getLogger(name).setLevel(logging.DEBUG)
            detail.defer(lambda name=name: logging.getLogger(name).setLevel(before[name]))
    except Exception:
        detail.close()
        return Detail(lvl)
    return detail
