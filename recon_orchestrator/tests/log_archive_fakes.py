"""A docker-py stand-in for the log archive tests.

`FakeLogContainer.logs()` behaves like the daemon's json-file reader: one line
per message, each prefixed with its RFC3339Nano stamp, filtered by a `since`
given in whole seconds (a line is returned when its second is >= since). It
fails the test on a non-streamed or following read, or on a `since` that is not
a positive int, since docker-py refuses `since=0` and truncates a datetime.
"""
from __future__ import annotations

import calendar
import threading
import time

from docker.errors import APIError, NotFound

# A fixed, arbitrary UTC second: the tests' stamps are offsets from it.
BASE = calendar.timegm((2026, 1, 2, 3, 4, 5, 0, 0, 0))


def stamp(sec: int, ns: int = 0) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(BASE + sec)) + f".{ns:09d}Z"


def _second(st: str) -> int:
    return calendar.timegm(time.strptime(st[:19], "%Y-%m-%dT%H:%M:%S"))


class FakeLogContainer:
    def __init__(self, cid, name, labels=None, status="running", exit_code=0, oom=False,
                 started_sec=0, chunk_delay=0.0):
        self.id = cid
        self.name = name
        self.labels = dict(labels or {})
        self.status = status
        self.exit_code = exit_code
        self.oom = oom
        self.started = stamp(started_sec)
        self.finished = "0001-01-01T00:00:00Z"
        self.lines: list = []          # (stamp or None, text)
        self.log_calls: list = []      # the kwargs of every logs() call
        self.verbs: list = []
        self.removed = False
        self.gone = False
        self.chunk_delay = chunk_delay
        self.on_chunk = None           # called with the index of each yielded line
        self.logs_error = None         # raised by the next logs() call
        self.termed = False
        self.drain_polls = 1
        self.stop_exit = 143           # what this scanner exits with on `docker stop`
        # Called with this container as stop() or kill() starts, before the signal
        # lands; a test uses it to check what must already hold at that moment.
        self.signal_guard = None
        self._lock = threading.Lock()

    # --- What the container prints ----------------------------------------------

    def emit(self, st, text):
        with self._lock:
            self.lines.append((st, text))

    def emit_raw(self, text):
        """A line that reaches the reader with no stamp in front."""
        with self._lock:
            self.lines.append((None, text))

    def exit(self, code=0, oom=False, finished_sec=60):
        self.status, self.exit_code, self.oom = "exited", code, oom
        self.finished = stamp(finished_sec)

    # --- docker-py's Container --------------------------------------------------

    @property
    def attrs(self):
        return {"Created": self.started, "Config": {"Labels": self.labels},
                "State": {"Status": self.status, "ExitCode": self.exit_code,
                          "OOMKilled": self.oom, "StartedAt": self.started,
                          "FinishedAt": self.finished}}

    def reload(self):
        self.verbs.append("reload")
        if self.gone:
            raise NotFound(f"no container {self.id}")
        if self.termed and self.status == "running":
            self.drain_polls -= 1
            if self.drain_polls <= 0:
                self.exit(143)

    def logs(self, **kw):
        self.log_calls.append(dict(kw))
        if self.gone:
            raise NotFound(f"no container {self.id}")
        if self.logs_error is not None:
            err, self.logs_error = self.logs_error, None
            raise err
        if kw.get("stream") is not True:
            raise AssertionError("the archiver must stream a log, never read it whole")
        if kw.get("follow") is not False:
            raise AssertionError("the archiver reads to the end of the log, it never follows")
        if kw.get("timestamps") is not True:
            raise AssertionError("the archiver needs each line's stamp")
        since = kw.get("since")
        if since is not None and (type(since) is not int or since <= 0):
            raise AssertionError(f"since must be a positive int, got {since!r}")
        with self._lock:
            snapshot = list(self.lines)

        def gen():
            included = True
            for index, (st, text) in enumerate(snapshot):
                if st is not None:
                    included = since is None or _second(st) >= since
                if not included:
                    continue
                yield (f"{st} {text}\n" if st else f"{text}\n").encode("utf-8")
                if self.on_chunk is not None:
                    self.on_chunk(index)
                if self.chunk_delay:
                    time.sleep(self.chunk_delay)
        return gen()

    def kill(self, signal="SIGKILL"):
        if self.signal_guard is not None:
            self.signal_guard(self)
        self.verbs.append(f"kill:{signal}")
        if signal == "SIGTERM":
            self.termed = True
        elif signal in ("SIGKILL", 9):
            self.exit(137)

    def stop(self, timeout=10):
        if self.signal_guard is not None:
            self.signal_guard(self)
        self.verbs.append("stop")
        self.exit(self.stop_exit)

    def unpause(self):
        self.status = "running"

    def wait(self, timeout=None):
        return {"StatusCode": self.exit_code}

    def remove(self, force=False, v=False):
        self.verbs.append(("remove", force, v))
        self.removed = self.gone = True


class _FakeContainers:
    def __init__(self, containers):
        self.items = {c.id: c for c in containers}
        self.list_error = None

    def add(self, container):
        self.items[container.id] = container
        return container

    def get(self, ref):
        for c in self.items.values():
            if not c.gone and ref in (c.id, c.name):
                return c
        raise NotFound(f"no container {ref}")

    def list(self, all=False, filters=None, **_kw):
        if self.list_error is not None:
            raise self.list_error
        wanted = (filters or {}).get("label", [])
        wanted = [wanted] if isinstance(wanted, str) else list(wanted)
        statuses = (filters or {}).get("status")
        statuses = [statuses] if isinstance(statuses, str) else statuses
        out = []
        for c in self.items.values():
            if c.gone or (not all and c.status != "running"):
                continue
            if statuses is not None and c.status not in statuses:
                continue
            ok = True
            for w in wanted:
                key, eq, value = w.partition("=")
                if key not in c.labels or (eq and c.labels[key] != value):
                    ok = False
            if ok:
                out.append(c)
        return out


class FakeLogClient:
    def __init__(self, containers=()):
        self.containers = _FakeContainers(containers)


def marked_stopping_guard(archiver, unmarked: list):
    """A signal_guard recording each container signalled before the archiver had
    it marked stopping. The order matters: the archiver's poll finalizes an exited
    container on its own thread, so a mark that comes after the signal can lose
    that race and save a deliberate stop as `failed`. It records instead of
    raising because the stop paths catch Exception around the signal."""
    def guard(container):
        tracked = archiver._lookup(container)
        if tracked is None or not tracked.stopping:
            unmarked.append(container.id)
    return guard


def driver_cannot_read() -> APIError:
    return APIError('configured logging driver does not support reading')
