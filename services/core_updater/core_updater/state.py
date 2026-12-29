"""What the updater remembers in a volume nothing else mounts.

The highest catalog serial it accepted per plugin, key and source: an older signed catalog is
genuine and can still be a trap, because it may offer a version whose hole is known. And the
operations it has finished, so a request left in the staging folder is never run twice.
"""
from __future__ import annotations

import fcntl
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from core_hooks._runtime.record import RecordedPlugin
from core_hooks._runtime.semver import parse_version

from .errors import Busy, Refused
from .files import write_json
from .verify import Catalog

_MAX_OPERATIONS = 200
#: The outcome of an operation that `apply --allow-downgrade` may run again.
DOWNGRADE = "downgrade"


class State:
    """Read by anyone, written only by whoever holds the lock."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self._file = folder / "state.json"
        self.journal = folder / "journal.json"

    @contextmanager
    def lock(self) -> Iterator[None]:
        """One operation at a time, the service's and the command line's alike."""
        fd = os.open(self.folder / "lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Busy("another Core plugin operation is running") from None
            yield
        finally:
            os.close(fd)

    def _read(self) -> dict:
        try:
            return json.loads(self._file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"serials": {}, "operations": {}}

    @staticmethod
    def _mark(catalog: Catalog) -> str:
        return f"{catalog.plugin_id} {catalog.key_id} {catalog.source}"

    def highest_serial(self, catalog: Catalog) -> int:
        return self._read()["serials"].get(self._mark(catalog), 0)

    def accept_serial(self, catalog: Catalog) -> None:
        data = self._read()
        highest = data["serials"].get(self._mark(catalog), 0)
        if catalog.serial < highest:
            raise Refused(f"the catalog is older (serial {catalog.serial}) than one already accepted ({highest})")
        data["serials"][self._mark(catalog)] = catalog.serial
        write_json(self._file, data, 0o600)

    def outcome(self, operation: str) -> str | None:
        """None while it was never carried out."""
        return self._read()["operations"].get(operation)

    def mark_done(self, operation: str, outcome: str) -> None:
        data = self._read()
        data["operations"].pop(operation, None)
        data["operations"][operation] = outcome
        data["operations"] = dict(list(data["operations"].items())[-_MAX_OPERATIONS:])
        write_json(self._file, data, 0o600)


def check_replaces(installed: RecordedPlugin | None, catalog: Catalog, version: str, allow_downgrade: bool) -> None:
    """Whether this package may take the installed one's place."""
    if installed is None:
        return
    # A build made on this machine has no source: it may replace a release, and be replaced by one.
    if installed.source and catalog.signer == "core" and installed.source.lower() != catalog.source.lower():
        raise Refused(f"{installed.id} was installed from {installed.source}: remove it before installing it from "
                      f"{catalog.source}")
    if not allow_downgrade and parse_version(version) < parse_version(installed.version):
        raise Refused(f"{installed.id} {installed.version} is installed, which is newer than {version}. "
                      "To go back: ./redamon.sh core-plugin apply --allow-downgrade", DOWNGRADE)
