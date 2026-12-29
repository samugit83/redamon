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
from .record import RecordedPlugin, RecordError, TreeError, read_record, read_tree
from .semver import RangeSyntaxError, satisfies

logger = logging.getLogger(__name__)

SERVICES = ("agent", "recon", "orchestrator", "graph_db")
DEFAULT_ROOT = "/opt/redamon/core-plugins"
MANIFEST = "core-plugin.json"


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

    def status(self, *parts: LoadResult) -> dict:
        """What a service reports to the webapp: ids, hashes and reasons, never a path. `parts`
        are the other services it loads in its own process, as the agent does the graph client:
        a plugin one of them refused is not loaded."""
        refused = {r.id: r.reason for result in (*parts, self) for r in result.refused}
        return {
            "recordSha256": self.record_sha256,
            "plugins": {p.id: p.archive_sha256 for p in self.plugins if p.id not in refused},
            "refused": [{"id": i, "reason": reason} for i, reason in refused.items()],
            "recordError": self.record_error,
        }


class Refusal(Exception):
    """Why a plugin is left out. Raised by a service's hooks too, for a name already taken."""


class _CheckedLoader(importlib.machinery.SourceFileLoader):
    """Imports the source that was read for the tree hash, and nothing else.

    The default loader reads the file again, which may have changed since; it writes
    `__pycache__` beside the source, which would change the tree the record describes; and it
    would run a `.pyc` found there without anyone having checked it.
    """

    def __init__(self, fullname: str, path: str, source: bytes) -> None:
        super().__init__(fullname, path)
        self._source = source

    def get_data(self, path: str) -> bytes:
        return self._source if path == self.path else super().get_data(path)

    def get_code(self, fullname: str):
        return compile(self._source, self.path, "exec", dont_inherit=True)


@dataclass(frozen=True)
class _Package:
    folder: Path
    # The package's path inside the plugin, and every checked .py file of the plugin.
    path: str
    sources: dict[str, bytes]


class _PluginFinder:
    """Resolves `core_plugin_<id>.<service>...` to that plugin's checked source."""

    def __init__(self) -> None:
        self._packages: dict[str, _Package] = {}

    def add(self, name: str, package: _Package) -> None:
        self._packages[name] = package

    def forget(self, name: str) -> None:
        self._packages.pop(name, None)

    def find_spec(self, fullname: str, path=None, target=None):
        name = next((p for p in self._packages if fullname == p or fullname.startswith(p + ".")), None)
        if name is None:
            return None
        package = self._packages[name]
        base = package.path + fullname[len(name):].replace(".", "/")
        for file, is_package in ((f"{base}/__init__.py", True), (f"{base}.py", False)):
            if file in package.sources:
                full = str(package.folder / file)
                spec = importlib.util.spec_from_file_location(
                    fullname, full, loader=_CheckedLoader(fullname, full, package.sources[file]))
                # No folder to search: Python's own finder would import an unchecked file from it.
                spec.submodule_search_locations = [] if is_package else None
                return spec
        return None


_finder = _PluginFinder()


def _import_package(plugin_id: str, service: str, source: _Package) -> ModuleType:
    if _finder not in sys.meta_path:
        sys.meta_path.insert(0, _finder)
    parent = "core_plugin_" + plugin_id.replace("-", "_")
    package = f"{parent}.{service}"
    if parent not in sys.modules:
        module = ModuleType(parent)
        module.__path__ = []
        sys.modules[parent] = module
    _finder.add(package, source)
    try:
        return importlib.import_module(package)
    except BaseException:
        _finder.forget(package)
        for name in [n for n in sys.modules if n == package or n.startswith(package + ".")]:
            del sys.modules[name]
        raise


def _manifest(plugin: RecordedPlugin, content: bytes | None) -> dict:
    # The tree hash already covers this file, so its shape is what the updater validated.
    try:
        manifest = json.loads((content or b"").decode("utf-8"))
    except (ValueError, RecursionError):
        raise Refusal("manifest_unreadable") from None
    if not isinstance(manifest, dict) or (manifest.get("id"), manifest.get("version")) != (plugin.id, plugin.version):
        raise Refusal("manifest_mismatch")
    try:
        if not satisfies(CORE_HOOKS_VERSION, manifest.get("coreHooks")):
            raise Refusal(f"range_excludes:{CORE_HOOKS_VERSION}")
    except RangeSyntaxError:
        raise Refusal("manifest_range") from None
    return manifest


def owned_names(kind: str) -> tuple[str, ...]:
    """What the recorded plugins' manifests list under `owns.<kind>`. Of a plugin that is not loaded
    too: its data is still the person's."""
    names: set[str] = set()
    try:
        plugins = read_record(plugins_root()).plugins
    except RecordError:
        return ()
    for plugin in plugins:
        try:
            owns = json.loads((plugins_root() / plugin.id / MANIFEST).read_bytes())["owns"][kind]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        names |= {str(name) for name in owns} if isinstance(owns, list) else set()
    return tuple(sorted(names))


def _load_one(plugin: RecordedPlugin, root: Path, service: str, make_hooks: Callable[[str], Any]) -> LoadedPlugin:
    folder = root / plugin.id
    try:
        tree, files = read_tree(folder, lambda path: path == MANIFEST or path.endswith(".py"))
        if tree != plugin.tree_sha256:
            raise Refusal("tree_hash_mismatch")
    except TreeError as e:
        raise Refusal(f"tree:{e}") from None
    except OSError:
        raise Refusal("folder_unreadable") from None
    manifest = _manifest(plugin, files.get(MANIFEST))
    declared = manifest.get("services")
    part = declared.get(service) if isinstance(declared, dict) else None
    hooks = None
    if part is not None:
        if f"{part}/__init__.py" not in files:
            raise Refusal("package_missing")
        module = _import_package(plugin.id, service, _Package(folder, str(part), files))
        # Each plugin fills its own object, so one that fails halfway registered nothing.
        hooks = make_hooks(plugin.id)
        module.register(hooks)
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
        except KeyboardInterrupt:
            raise
        except BaseException as e:  # noqa: BLE001 - its code runs here, and may even call sys.exit()
            reason = str(e) if isinstance(e, Refusal) else f"import_error:{type(e).__name__}"
            logger.error("Core plugin %s %s is not loaded in %s: %s", plugin.id, plugin.version, service, reason,
                         exc_info=None if isinstance(e, Refusal) else e)
            refused.append(RefusedPlugin(plugin.id, reason))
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
