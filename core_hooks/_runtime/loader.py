"""Loads the Core plugins the build record names into one service.

A plugin that fails any step is left out, with its reason, and the service starts without it:
a broken plugin must not take the core down. A folder the record does not name is never
opened, and the plugins folder is never listed.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import logging
import os
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

from ..version import CORE_HOOKS_VERSION
from .record import RecordedPlugin, RecordError, TreeError, read_record, tree_sha256
from .semver import RangeSyntaxError, satisfies

logger = logging.getLogger(__name__)

SERVICES = ("agent", "recon", "orchestrator", "graph_db")
DEFAULT_ROOT = "/opt/redamon/core-plugins"


def plugins_root() -> Path:
    return Path(os.environ.get("REDAMON_CORE_PLUGINS_DIR") or DEFAULT_ROOT)


@dataclass(frozen=True)
class LoadedPlugin:
    """A verified plugin. `hooks` is None when it brings nothing to this service."""
    id: str
    version: str
    archive_sha256: str
    path: Path
    manifest: dict = field(repr=False)
    hooks: Any = None


@dataclass(frozen=True)
class RefusedPlugin:
    id: str
    reason: str


@dataclass(frozen=True)
class LoadResult:
    plugins: tuple[LoadedPlugin, ...] = ()
    refused: tuple[RefusedPlugin, ...] = ()
    record_error: str | None = None
    record_sha256: str | None = None

    @property
    def hooks(self) -> tuple[Any, ...]:
        return tuple(p.hooks for p in self.plugins if p.hooks is not None)

    def status(self) -> dict:
        """What a service reports to the webapp: ids, hashes and reasons, never a path."""
        return {
            "recordSha256": self.record_sha256,
            "plugins": {p.id: p.archive_sha256 for p in self.plugins},
            "refused": [{"id": r.id, "reason": r.reason} for r in self.refused],
            "recordError": self.record_error,
        }


class Refusal(Exception):
    """Why a plugin is left out. Raised by a service's hooks too, for a name already taken."""


class _SourceOnlyLoader(importlib.machinery.SourceFileLoader):
    """Imports a plugin's checked source and nothing else.

    The default loader writes `__pycache__` beside the source, which would change the tree the
    record describes, and would run a `.pyc` found there without anyone having checked it.
    """

    def get_code(self, fullname: str):
        path = self.get_filename(fullname)
        return compile(self.get_data(path), path, "exec", dont_inherit=True)


class _PluginFinder:
    """Resolves `core_plugin_<id>.<service>...` to source files under that plugin's own folder."""

    def __init__(self) -> None:
        self._packages: dict[str, Path] = {}

    def add(self, package: str, folder: Path) -> None:
        self._packages[package] = folder

    def forget(self, package: str) -> None:
        self._packages.pop(package, None)

    def find_spec(self, fullname: str, path=None, target=None):
        package = next((p for p in self._packages if fullname == p or fullname.startswith(p + ".")), None)
        if package is None:
            return None
        base = self._packages[package].joinpath(*fullname[len(package) + 1:].split(".")) if fullname != package \
            else self._packages[package]
        for file, search in ((base / "__init__.py", [str(base)]), (base.with_name(base.name + ".py"), None)):
            if file.is_file():
                return importlib.util.spec_from_file_location(
                    fullname, file, loader=_SourceOnlyLoader(fullname, str(file)), submodule_search_locations=search)
        return None


_finder = _PluginFinder()


def _import_package(plugin_id: str, service: str, folder: Path) -> ModuleType:
    if _finder not in sys.meta_path:
        sys.meta_path.insert(0, _finder)
    parent = "core_plugin_" + plugin_id.replace("-", "_")
    package = f"{parent}.{service}"
    if parent not in sys.modules:
        module = ModuleType(parent)
        module.__path__ = []
        sys.modules[parent] = module
    _finder.add(package, folder)
    try:
        return importlib.import_module(package)
    except BaseException:
        _finder.forget(package)
        for name in [n for n in sys.modules if n == package or n.startswith(package + ".")]:
            del sys.modules[name]
        raise


def _manifest(plugin: RecordedPlugin, folder: Path) -> dict:
    # The tree hash already covers this file, so its shape is what the updater validated.
    try:
        manifest = json.loads((folder / "core-plugin.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refusal("manifest_unreadable") from None
    if not isinstance(manifest, dict) or (manifest.get("id"), manifest.get("version")) != (plugin.id, plugin.version):
        raise Refusal("manifest_mismatch")
    try:
        if not satisfies(CORE_HOOKS_VERSION, manifest.get("coreHooks")):
            raise Refusal(f"range_excludes:{CORE_HOOKS_VERSION}")
    except RangeSyntaxError:
        raise Refusal("manifest_range") from None
    return manifest


def _load_one(plugin: RecordedPlugin, root: Path, service: str, make_hooks: Callable[[str], Any]) -> LoadedPlugin:
    folder = root / plugin.id
    try:
        if tree_sha256(folder) != plugin.tree_sha256:
            raise Refusal("tree_hash_mismatch")
    except TreeError as e:
        raise Refusal(f"tree:{e}") from None
    except OSError:
        raise Refusal("folder_unreadable") from None
    manifest = _manifest(plugin, folder)
    declared = manifest.get("services")
    part = declared.get(service) if isinstance(declared, dict) else None
    hooks = None
    if part is not None:
        package = folder / str(part)
        if not package.resolve().is_relative_to(folder.resolve()) or not (package / "__init__.py").is_file():
            raise Refusal("package_missing")
        try:
            module = _import_package(plugin.id, service, package)
            # Each plugin fills its own object, so one that fails halfway registered nothing.
            hooks = make_hooks(plugin.id)
            module.register(hooks)
        except Refusal:
            raise
        except Exception as e:
            logger.exception("Core plugin %s failed to load in %s", plugin.id, service)
            raise Refusal(f"import_error:{type(e).__name__}") from None
    return LoadedPlugin(plugin.id, plugin.version, plugin.archive_sha256, folder, manifest, hooks)


def load(service: str, make_hooks: Callable[[str], Any], accept: Callable[[Any], None] | None = None,
         root: Path | None = None) -> LoadResult:
    """Load every recorded plugin into `service`, uncached.

    `make_hooks(plugin_id)` returns the object the plugin's `register` fills. `accept(hooks)`
    joins it to the service and raises Refusal for a name the core or an earlier plugin has;
    it must check everything before it adds anything.
    """
    if service not in SERVICES:
        raise ValueError(f"unknown service {service!r}")
    root = root or plugins_root()
    try:
        record = read_record(root)
    except RecordError as e:
        logger.error("Core plugins: installed.json %s; no Core plugin is loaded", e)
        return LoadResult(record_error=str(e))
    loaded, refused = [], []
    for plugin in record.plugins:
        try:
            one = _load_one(plugin, root, service, make_hooks)
            if one.hooks is not None and accept is not None:
                accept(one.hooks)
        except Refusal as e:
            logger.error("Core plugin %s %s is not loaded in %s: %s", plugin.id, plugin.version, service, e)
            refused.append(RefusedPlugin(plugin.id, str(e)))
            continue
        loaded.append(one)
        logger.info("Core plugin %s %s loaded in %s", plugin.id, plugin.version, service)
    return LoadResult(tuple(loaded), tuple(refused), record_sha256=record.sha256)


_results: dict[str, LoadResult] = {}
_lock = threading.RLock()


def load_service(service: str, make_hooks: Callable[[str], Any],
                 accept: Callable[[Any], None] | None = None) -> LoadResult:
    """`load`, once per process: a plugin installed later appears after the service restarts."""
    with _lock:
        if service not in _results:
            _results[service] = load(service, make_hooks, accept)
        return _results[service]
