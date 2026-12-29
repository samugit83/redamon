"""Reads the files the webapp staged, each one once.

The webapp can write that folder at any moment. A file checked by name and opened again would
let it swap the bytes after the check, so what is verified is the memory that is then used.
"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .caps import ARCHIVE_MAX_BYTES, CATALOG_MAX_BYTES, REQUEST_MAX_BYTES, SIGNATURE_MAX_BYTES
from .errors import Refused

OPERATION_ID = re.compile(r"[0-9a-f]{32}")
# Written last, by a rename: while it is missing the other files may still be arriving.
REQUEST = "request.json"
CATALOG = "catalog.json"
SIGNATURE = "catalog.json.sig"
ARCHIVE = "plugin.tar.gz"


@dataclass(frozen=True)
class Staged:
    catalog: bytes
    signature: bytes
    archive: bytes


def read_once(folder_fd: int, name: str, max_bytes: int) -> bytes:
    try:
        # O_NONBLOCK: opening a FIFO nobody writes to would otherwise wait for ever.
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder_fd)
    except OSError as e:
        raise Refused(f"{name} cannot be opened ({e.strerror})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"{name} is not a regular file")
        if info.st_size > max_bytes:
            raise Refused(f"{name} is larger than {max_bytes} bytes")
        with os.fdopen(fd, "rb", closefd=False) as f:
            # The size is of the moment of the fstat: the read has its own limit.
            data = f.read(max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise Refused(f"{name} is larger than {max_bytes} bytes")
    return data


def _open_folder(root: Path, operation: str) -> int:
    if not OPERATION_ID.fullmatch(operation):
        raise Refused("the operation has no valid id")
    try:
        return os.open(root / operation, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise Refused(f"nothing is staged for this operation ({e.strerror})") from None


def read_package(folder: Path) -> tuple[bytes, Staged]:
    """A package on its own, as the pack tool leaves it, with the request for what it holds."""
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        catalog = read_once(fd, CATALOG, CATALOG_MAX_BYTES)
        try:
            data = json.loads(catalog)
            request = {"op": "install", "id": data["pluginId"], "version": data["plugins"][0]["releases"][0]["version"]}
        except (ValueError, RecursionError, LookupError, TypeError):
            raise Refused(f"{CATALOG} is not a catalog") from None
        # Only what the signature is checked against: an id or a version that is not signed is refused.
        return json.dumps(request).encode(), Staged(catalog, read_once(fd, SIGNATURE, SIGNATURE_MAX_BYTES),
                                                    read_once(fd, ARCHIVE, ARCHIVE_MAX_BYTES))
    finally:
        os.close(fd)


def read_request(root: Path, operation: str) -> bytes:
    folder = _open_folder(root, operation)
    try:
        return read_once(folder, REQUEST, REQUEST_MAX_BYTES)
    finally:
        os.close(folder)


def read_staged(root: Path, operation: str) -> Staged:
    folder = _open_folder(root, operation)
    try:
        return Staged(
            catalog=read_once(folder, CATALOG, CATALOG_MAX_BYTES),
            signature=read_once(folder, SIGNATURE, SIGNATURE_MAX_BYTES),
            archive=read_once(folder, ARCHIVE, ARCHIVE_MAX_BYTES),
        )
    finally:
        os.close(folder)


def waiting(root: Path) -> list[str]:
    """The ids of the operations whose request has arrived, oldest first."""
    found = []
    try:
        entries = list(os.scandir(root))
    except FileNotFoundError:
        return []
    for entry in entries:
        if not OPERATION_ID.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
            continue
        try:
            found.append((os.lstat(os.path.join(entry.path, REQUEST)).st_mtime_ns, entry.name))
        except OSError:
            continue
    return [name for _, name in sorted(found)]
