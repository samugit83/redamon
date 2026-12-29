"""What the webapp reads about the updater: one file per operation, and a sign of life.

The webapp restarts in the middle of an install, so these files, not a connection, are how it
learns how the install ended.
"""
from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .files import write_json

_KEEP = 20
_REASON_MAX = 450  # the webapp reads up to 1000 UTF-16 units, and a character can take two
# The webapp calls an operation stuck after 30 minutes without news, and one image can take longer.
_BEAT_SECONDS = 60
_FILE = re.compile(r"[0-9a-f]{32}\.json")


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Status:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.operations = folder / "operations"

    def alive(self, **facts: object) -> None:
        write_json(self.folder / "updater.json", {"aliveAt": now(), **facts})

    def begin(self, operation: str, **facts: object) -> Progress:
        self.operations.mkdir(exist_ok=True)
        old = sorted((p for p in self.operations.iterdir() if _FILE.fullmatch(p.name)),
                     key=lambda p: p.stat().st_mtime_ns)
        for path in old[:-_KEEP]:
            path.unlink(missing_ok=True)
        path = self.operations / f"{operation}.json"
        try:
            # Picked up again after a restart: what is known about it stays.
            facts = {**json.loads(path.read_text(encoding="utf-8")), **facts}
        except (FileNotFoundError, ValueError):
            pass
        return Progress(path, {"startedAt": now(), **facts, "operation": operation})

    def forget(self, plugin_id: str, keep: set[str]) -> None:
        """Drops the reports on a removed plugin, but those of the operations in `keep`."""
        for path in self.operations.iterdir():
            if not _FILE.fullmatch(path.name) or path.stem in keep:
                continue
            try:
                about = json.loads(path.read_text(encoding="utf-8")).get("id")
            except (FileNotFoundError, ValueError):
                continue
            if about == plugin_id:
                path.unlink(missing_ok=True)


class Progress:
    def __init__(self, path: Path, facts: dict) -> None:
        self._path = path
        self._facts = facts
        self._lock = threading.Lock()
        self._write(state="running", step="checking")

    def _write(self, **facts: object) -> None:
        with self._lock:
            self._facts |= {**facts, "updatedAt": now()}
            write_json(self._path, self._facts)

    @contextmanager
    def beating(self) -> Iterator[None]:
        """Says that it is still at work while one long command runs."""
        over = threading.Event()

        def beat() -> None:
            while not over.wait(_BEAT_SECONDS):
                self._write()

        thread = threading.Thread(target=beat, daemon=True)
        thread.start()
        try:
            yield
        finally:
            # Joined before the result is written, so that no late beat can follow it.
            over.set()
            thread.join()

    def about(self, **facts: object) -> None:
        self._write(**facts)

    def step(self, step: str) -> None:
        self._write(step=step)
        print(f"[core-updater] {step}", flush=True)

    def done(self) -> None:
        self._write(state="done", finishedAt=now())

    def failed(self, reason: str, code: str | None = None) -> None:
        # It can quote what a package says: one line, and only what a log can print.
        reason = " ".join(reason.encode("utf-8", "replace").decode("utf-8").split())
        reason = "".join(c for c in reason if c.isprintable())
        if len(reason) > _REASON_MAX:
            reason = reason[:_REASON_MAX] + "…"
        self._write(state="failed", reason=reason, code=code, finishedAt=now())
        print(f"[core-updater] failed: {reason}", flush=True)
