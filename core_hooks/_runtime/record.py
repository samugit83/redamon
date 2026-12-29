"""The build record, `installed.json`, and the hash of an installed plugin's files.

The strict twin of webapp/src/lib/corePlugins/schemas/buildRecord.ts. Written by hand because
not every service image has a JSON Schema library; both run tests/fixtures/core_build_record/.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from .semver import parse_version

RECORD_NAME = "installed.json"
_MAX_RECORD_BYTES = 256 * 1024
_MAX_PLUGINS = 50

PLUGIN_ID = re.compile(r"[a-z][a-z0-9-]{1,39}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SIGNER = re.compile(r"core|dev:[A-Za-z0-9._-]{1,64}")
# A line of the hash is `path TAB hash NEWLINE`: a tab or a newline in a name could make two
# different trees hash alike. ASCII only, so every writer and reader agree on the rest.
_FILE_NAME = re.compile(r"[!-\[\]-~]+")
_SOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/redamon-dist-[a-z][a-z0-9-]{1,39}")
# RESERVED_PLUGIN_IDS of webapp/src/lib/plugins/ids.ts, held equal by tests/test_core_hooks_record.py.
RESERVED_IDS = frozenset({
    "staging", "platform", "core", "redamon", "plugins", "admin", "api", "system", "internal", "status",
    "llm-features", "jobs", "offline-install", "access-keys", "contributions", "overrides", "add", "state",
    "update-follow", "external-link",
})


class RecordError(ValueError):
    pass


class TreeError(ValueError):
    pass


@dataclass(frozen=True)
class RecordedPlugin:
    id: str
    version: str
    archive_sha256: str
    signer: str
    tree_sha256: str
    source: str | None


@dataclass(frozen=True)
class BuildRecord:
    edition_sha256: str | None
    plugins: tuple[RecordedPlugin, ...]
    # Of the file's bytes: what the services compare to know they run the same record.
    sha256: str | None = None


EMPTY = BuildRecord(None, ())


def _keys(value: object, expected: set[str], where: str) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise RecordError(f"{where} must hold exactly {', '.join(sorted(expected))}")
    return value


def _text(value: object, pattern: re.Pattern, where: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise RecordError(f"{where} is not valid")
    return value


def parse_record(data: object) -> BuildRecord:
    top = _keys(data, {"recordVersion", "edition", "plugins"}, "the record")
    # `is True` would pass `== 1`, and zod refuses it.
    if type(top["recordVersion"]) is not int or top["recordVersion"] != 1:
        raise RecordError("recordVersion must be 1")
    edition = None
    if top["edition"] is not None:
        edition = _text(_keys(top["edition"], {"sha256"}, "edition")["sha256"], _SHA256, "edition.sha256")
    if not isinstance(top["plugins"], list) or len(top["plugins"]) > _MAX_PLUGINS:
        raise RecordError(f"plugins must be a list of at most {_MAX_PLUGINS}")
    plugins = []
    for i, entry in enumerate(top["plugins"]):
        where = f"plugins.{i}"
        e = _keys(entry, {"id", "version", "archiveSha256", "signer", "treeSha256", "source"}, where)
        plugin_id = _text(e["id"], PLUGIN_ID, f"{where}.id")
        if plugin_id in RESERVED_IDS:
            raise RecordError(f"{where}.id is a reserved name")
        try:
            parse_version(e["version"])
        except ValueError as err:
            raise RecordError(f"{where}.version: {err}") from None
        plugins.append(RecordedPlugin(
            id=plugin_id,
            version=e["version"],
            archive_sha256=_text(e["archiveSha256"], _SHA256, f"{where}.archiveSha256"),
            signer=_text(e["signer"], _SIGNER, f"{where}.signer"),
            tree_sha256=_text(e["treeSha256"], _SHA256, f"{where}.treeSha256"),
            source=None if e["source"] is None else _text(e["source"], _SOURCE, f"{where}.source"),
        ))
    if len({p.id for p in plugins}) != len(plugins):
        raise RecordError("plugins lists a plugin twice")
    return BuildRecord(edition, tuple(plugins))


def read_record(root: Path) -> BuildRecord:
    """The record under `root`; EMPTY when there is none, which is every RedAmon with no Core plugin."""
    try:
        fd = os.open(root / RECORD_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError):
        return EMPTY
    except OSError as e:
        raise RecordError(f"cannot be opened ({e.strerror})") from None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise RecordError("is not a regular file")
        raw = f.read(_MAX_RECORD_BYTES + 1)
    if len(raw) > _MAX_RECORD_BYTES:
        raise RecordError("is too large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise RecordError("is not valid JSON") from None
    return replace(parse_record(data), sha256=hashlib.sha256(raw).hexdigest())


def _files(folder: Path, prefix: str = "") -> list[tuple[str, Path]]:
    out = []
    with os.scandir(folder) as entries:
        for entry in entries:
            path = prefix + entry.name
            if not _FILE_NAME.fullmatch(entry.name):
                raise TreeError("a file name holds a character that is not allowed")
            if entry.is_dir(follow_symlinks=False):
                out += _files(Path(entry.path), path + "/")
            elif entry.is_file(follow_symlinks=False):
                out.append((path, Path(entry.path)))
            else:
                raise TreeError(f"{path} is a link or a special file")
    return out


def tree_sha256(folder: Path) -> str:
    """SHA-256 of `<path>\\t<sha256 of the file>\\n` per regular file, sorted by path as bytes."""
    return read_tree(folder, lambda path: False)[0]


def read_tree(folder: Path, keep: Callable[[str], bool]) -> tuple[str, dict[str, bytes]]:
    """The tree's hash, and the content of the files whose path `keep` accepts, from one read:
    a file read again later may no longer be the one that was hashed."""
    if not stat.S_ISDIR(os.lstat(folder).st_mode):
        raise TreeError("is not a real folder")
    whole, kept = hashlib.sha256(), {}
    for path, file in sorted(_files(folder), key=lambda f: f[0].encode("utf-8")):
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            if keep(path):
                kept[path] = f.read()
                digest = hashlib.sha256(kept[path]).hexdigest()
            else:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
        whole.update(f"{path}\t{digest}\n".encode("utf-8"))
    return whole.hexdigest(), kept
