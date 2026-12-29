"""The strict reader of a plugin archive: a port of webapp/src/lib/plugins/archive.ts.

Never `tarfile`: it accepts links, devices and headers this platform refuses, and it writes
what it reads. Both readers run tests/fixtures/core_verify_vectors/, so a change here is a
change there.
"""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass

from .errors import Refused

BLOCK = 512
_CHUNK = 1024 * 1024

_TYPE_REFUSALS = {
    "1": "a hard link", "2": "a symlink", "3": "a device", "4": "a device", "6": "a fifo",
    "x": "a pax header", "g": "a pax header", "L": "a GNU long name header", "K": "a GNU long name header",
}


class ArchiveError(Refused):
    pass


@dataclass(frozen=True)
class ReadArchive:
    #: By path under the top folder. The archive's own modes are never used.
    files: dict[str, bytes]
    dirs: tuple[str, ...]


def _gunzip(gz: bytes, max_bytes: int) -> bytes:
    if gz[:2] != b"\x1f\x8b":
        raise ArchiveError("the archive is not gzip-compressed")
    out = bytearray()
    data = gz
    try:
        # Like Node's gunzip: members one after another, and zero bytes after the last are padding.
        while data and data[0] != 0:
            stream = zlib.decompressobj(wbits=31)
            while not stream.eof:
                piece = stream.decompress(data, min(_CHUNK, max_bytes + 1 - len(out)))
                out += piece
                if len(out) > max_bytes:
                    raise ArchiveError(f"the unpacked archive is larger than {max_bytes} bytes")
                data = stream.unconsumed_tail
                if not piece and not data and not stream.eof:
                    raise ArchiveError("the archive is not valid gzip")
            data = stream.unused_data
    except zlib.error:
        raise ArchiveError("the archive is not valid gzip") from None
    return bytes(out)


def _field(header: bytes, offset: int, width: int, what: str) -> bytes:
    raw = header[offset:offset + width]
    value, nul, rest = raw.partition(b"\0")
    if nul and rest.strip(b"\0"):
        raise ArchiveError(f"{what} contains a NUL character")
    return value


def _octal(header: bytes, offset: int, width: int, what: str) -> int:
    raw = header[offset:offset + width]
    if raw[0] & 0x80:
        raise ArchiveError(f"{what} uses a base-256 number, which ustar does not")
    text = raw.rstrip(b"\0 ").lstrip(b" ")
    if not re.fullmatch(rb"[0-7]*", text):
        raise ArchiveError(f"{what} is not an octal number")
    return int(text, 8) if text else 0


def _checksum_ok(header: bytes) -> bool:
    stored = _octal(header, 148, 8, "the header checksum")
    return sum(header[:148]) + 8 * 0x20 + sum(header[156:]) == stored


def _entry_name(header: bytes) -> str:
    name = _field(header, 0, 100, "a name")
    prefix = _field(header, 345, 155, "a name prefix")
    try:
        text = (prefix + b"/" + name if prefix else name).decode("utf-8")
    except UnicodeDecodeError:
        raise ArchiveError("a name is not valid UTF-8") from None
    if "\\" in text:
        raise ArchiveError(f'"{text}" contains a backslash')
    if re.search(r"[\x00-\x1f\x7f]", text):
        raise ArchiveError("a name contains a control character")
    if text.startswith("/"):
        raise ArchiveError(f'"{text}" is an absolute path')
    return text


def _components(name: str, is_dir: bool) -> list[str]:
    parts = (name[:-1] if is_dir and name.endswith("/") else name).split("/")
    for part in parts:
        if part == "..":
            raise ArchiveError(f'"{name}" climbs out of its folder with ..')
        if part in ("", "."):
            raise ArchiveError(f'"{name}" has an empty or "." path component')
    return parts


def read_archive(gz: bytes, plugin_id: str, max_bytes: int, max_entries: int) -> ReadArchive:
    tar = _gunzip(gz, max_bytes)
    files: dict[str, bytes] = {}
    kinds: dict[str, str] = {}
    entries = at = 0
    ended = False

    while at + BLOCK <= len(tar):
        header = tar[at:at + BLOCK]
        if not header.strip(b"\0"):
            ended = True
            break
        if not _checksum_ok(header):
            raise ArchiveError(f"the header at byte {at} has a wrong checksum")
        if header[257:263] != b"ustar\0" or header[263:265] != b"00":
            raise ArchiveError("an entry is not in the POSIX ustar format")
        flag = chr(header[156])
        if flag in _TYPE_REFUSALS:
            raise ArchiveError(f"the archive contains {_TYPE_REFUSALS[flag]}")
        if flag not in ("0", "\0", "5"):
            raise ArchiveError(f'unsupported entry type "{flag}"')
        is_dir = flag == "5"

        name = _entry_name(header)
        if _field(header, 157, 100, "a link name"):
            raise ArchiveError(f'"{name}" carries a link name')
        size = _octal(header, 124, 12, "a size")
        _octal(header, 100, 8, "a mode")
        if is_dir and size:
            raise ArchiveError(f'the directory "{name}" has a size')

        entries += 1
        if entries > max_entries:
            raise ArchiveError(f"the archive has more than {max_entries} entries")

        parts = _components(name, is_dir)
        if parts[0] != plugin_id or (not is_dir and len(parts) == 1):
            raise ArchiveError(f'everything must be inside one top folder named "{plugin_id}" (found "{name}")')
        path = "/".join(parts[1:])

        at += BLOCK
        if at + size > len(tar):
            raise ArchiveError("the archive is truncated: an entry is longer than the data left")
        data = tar[at:at + size]
        at += -(-size // BLOCK) * BLOCK

        if not path:
            continue
        for i in range(1, len(parts) - 1):
            ancestor = "/".join(parts[1:i + 1])
            if kinds.setdefault(ancestor, "dir") == "file":
                raise ArchiveError(f'"{ancestor}" is both a file and a directory')
        kind = "dir" if is_dir else "file"
        seen = kinds.get(path)
        if seen and seen != kind:
            raise ArchiveError(f'"{path}" is both a file and a directory')
        if seen == "file":
            raise ArchiveError(f'"{path}" appears twice')
        kinds[path] = kind
        if len(kinds) > max_entries:
            raise ArchiveError(f"the archive has more than {max_entries} files and folders")
        if not is_dir:
            files[path] = data

    if not ended:
        raise ArchiveError("the archive is truncated: it has no end-of-archive block")
    if tar[at:].strip(b"\0"):
        raise ArchiveError("the archive has data after the end-of-archive blocks")
    if not files:
        raise ArchiveError("the archive contains no file")
    return ReadArchive(files, tuple(p for p, kind in kinds.items() if kind == "dir"))
