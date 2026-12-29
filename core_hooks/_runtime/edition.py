"""The edition: RedAmon's generated files as they are with the installed Core plugins.

The installer builds it into `.edition/` beside the plugins when one of them adds to a generated file
(tooling/scripts/build_edition.py), and the build record names the hash of its EDITION.json. Then each
file listed there is read in place of the one in the checkout or image. An edition that is named but is
not the one that was built is an error and never a reason to read the public files: the parts of
RedAmon would then work with different settings.
"""
from __future__ import annotations

import hashlib
import importlib.abc
import importlib.util
import json
import re
import stat
import sys
from functools import lru_cache
from pathlib import Path

from .loader import plugins_root
from .record import BuildRecord, RecordError, read_record

EDITION_FOLDER = ".edition"
EDITION_FILE = "EDITION.json"
_PATH = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*")
_SHA256 = re.compile(r"[0-9a-f]{64}")
#: The folder that holds core_hooks/, recon_settings/ and graph_db/: the checkout, or /app in an image.
_CODE = Path(__file__).resolve().parents[2]


class EditionError(RuntimeError):
    pass


def _read(path: Path) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise EditionError(f"{path.name} is not a regular file")
    return path.read_bytes()


def _hashes(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or not all(
            isinstance(k, str) and _PATH.fullmatch(k) and isinstance(v, str) and _SHA256.fullmatch(v) for k, v in value.items()):
        raise EditionError(f"{EDITION_FILE} is not valid")
    return value


def read_edition(root: Path, record: BuildRecord) -> tuple[dict[str, str], dict[str, str]]:
    """(its files, the public files they replace), by path and hash. Both empty when the record names none."""
    if record.edition_sha256 is None:
        return {}, {}
    folder = root / EDITION_FOLDER
    try:
        raw = _read(folder / EDITION_FILE)
    except OSError as e:
        raise EditionError(f"the installed plugins' {EDITION_FILE} cannot be read ({e.strerror})") from None
    if hashlib.sha256(raw).hexdigest() != record.edition_sha256:
        raise EditionError(f"the installed plugins' {EDITION_FILE} is not the one the build record names")
    try:
        data = json.loads(raw)
    except ValueError:
        raise EditionError(f"{EDITION_FILE} is not valid") from None
    if not isinstance(data, dict) or data.get("editionVersion") != 1:
        raise EditionError(f"{EDITION_FILE} is not valid")
    return _hashes(data.get("files")), _hashes(data.get("replaces"))


def checked_files(root: Path, record: BuildRecord) -> dict[str, bytes]:
    """The content of every file of the edition, each one checked."""
    files, _ = read_edition(root, record)
    return {path: _checked(root, path, sha256) for path, sha256 in files.items()}


def _checked(root: Path, path: str, sha256: str) -> bytes:
    try:
        content = _read(root / EDITION_FOLDER / path)
    except OSError as e:
        raise EditionError(f"{path} of the installed plugins' edition cannot be read ({e.strerror})") from None
    if hashlib.sha256(content).hexdigest() != sha256:
        raise EditionError(f"{path} of the installed plugins' edition is not the one that was built")
    return content


def stale_files(root: Path, record: BuildRecord, code: Path) -> list[str]:
    """The files under `code` that are no longer the ones the edition was built from."""
    _, replaces = read_edition(root, record)
    return [path for path, sha256 in replaces.items()
            if (code / path).is_file() and hashlib.sha256((code / path).read_bytes()).hexdigest() != sha256]


@lru_cache(maxsize=4)
def _installed(root: Path) -> tuple[dict[str, str], dict[str, str]]:
    try:
        record = read_record(root)
    except RecordError:
        # No plugin loads from a record that cannot be read (loader.py), so the public files are right.
        return {}, {}
    return read_edition(root, record)


def edition_file(path: str) -> Path | None:
    """The edition's copy of a generated file, or None when the one in the checkout is right."""
    root = plugins_root()
    files, replaces = _installed(root)
    if path not in files:
        return None
    # Some containers have the checkout mounted: after a `git pull` alone, its files are newer.
    public = _CODE / path
    if public.is_file() and hashlib.sha256(public.read_bytes()).hexdigest() != replaces.get(path):
        raise EditionError(f"RedAmon's {path} is not the one the installed plugins' edition was built from: "
                           "run ./redamon.sh update, or ./redamon.sh install")
    _checked(root, path, files[path])
    return root / EDITION_FOLDER / path


class _EditionFinder(importlib.abc.MetaPathFinder):
    def __init__(self, modules: dict[str, str]) -> None:
        self.modules = modules

    def find_spec(self, name, path=None, target=None):
        file = edition_file(self.modules[name]) if name in self.modules else None
        return importlib.util.spec_from_file_location(name, file) if file else None


def use_edition(modules: dict[str, str]) -> None:
    """Makes `import <name>` read the edition's copy of a generated module: `{name: its path}`. Called by
    the package that holds them, so that whoever imports one needs to know nothing. An edition that is
    not right raises at that import."""
    try:
        named = read_record(plugins_root()).edition_sha256 is not None
    except RecordError:
        named = False
    if named:
        sys.meta_path.insert(0, _EditionFinder(modules))
