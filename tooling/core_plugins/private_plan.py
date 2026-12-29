#!/usr/bin/env python3
"""What the private section of the gate runs for one plugin (redamon.sh, _test_run_private).

    python3 tooling/core_plugins/private_plan.py <plugin folder> <build record to write> [<its edition>]

Prints a line `<key> <folder>` for each entry of its manifest's `tests`, that of `webapp` with the
folder of the webapp part after it. A test file that no entry holds is refused. The record names the
plugin with the hash of its files, as the installer writes it, so that the services' own loader takes it.

A Sandboxed plugin, whose manifest is plugin.json, has its tests in `tests/` and runs in the plugin
runner: one line, and no record. Standard library only: it runs on the host.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from itertools import chain
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from core_hooks._runtime.edition import EDITION_FILE  # noqa: E402
from core_hooks._runtime.record import PLUGIN_ID, tree_sha256  # noqa: E402

KEYS = ("agent", "recon", "orchestrator", "graph_db", "webapp")
_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")
_PYTHON, _WEBAPP = ("test_*.py",), ("*.test.ts", "*.test.tsx")


class PlanError(ValueError):
    pass


def _tests(folder: Path, names: tuple[str, ...]) -> list[Path]:
    return sorted(p for p in chain.from_iterable(folder.rglob(name) for name in names) if "node_modules" not in p.parts)


def _sandboxed(folder: Path) -> list[tuple[str, ...]]:
    if (folder / "core-plugin.json").exists():
        raise PlanError("it has a core-plugin.json and a plugin.json: a plugin is of one type")
    try:
        plugin_id = json.loads((folder / "plugin.json").read_text(encoding="utf-8"))["id"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise PlanError(f"plugin.json cannot be read: {type(e).__name__}") from None
    if plugin_id != folder.name:
        raise PlanError(f"plugin.json is not that of {folder.name}")
    if not _tests(folder / "tests", _PYTHON):
        raise PlanError("tests holds no test")
    return [("plugin_runner", "tests")]


def plan(folder: Path, record: Path, edition: Path | None = None) -> list[tuple[str, ...]]:
    if (folder / "plugin.json").exists():
        return _sandboxed(folder)
    try:
        manifest = json.loads((folder / "core-plugin.json").read_text(encoding="utf-8"))
        plugin_id, version, tests = manifest["id"], manifest["version"], manifest.get("tests", {})
        entries = [(str(key), str(path)) for key, path in tests.items()]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise PlanError(f"core-plugin.json cannot be read: {type(e).__name__}") from None
    if plugin_id != folder.name or not PLUGIN_ID.fullmatch(folder.name):
        raise PlanError(f"core-plugin.json is not that of {folder.name}")
    for key, path in entries:
        if key not in KEYS:
            raise PlanError(f"tests.{key}: no part of RedAmon has that name")
        inside = (folder / path).resolve()
        # The webapp's run with the part they test, which is copied into the webapp for that.
        whole, name = (folder / str(manifest.get("webapp")), "webapp part") if key == "webapp" else (folder, "plugin")
        if not _PATH.fullmatch(path) or ".." in path or not inside.is_relative_to(whole.resolve()):
            raise PlanError(f"tests.{key}: {path} is not a folder of the {name}")
        # A folder without a test would make a section that proves nothing.
        if not _tests(inside, _WEBAPP if key == "webapp" else _PYTHON):
            raise PlanError(f"tests.{key}: {path} holds no test")
    if not entries:
        raise PlanError("core-plugin.json names no tests")
    for names, held in ((_PYTHON, [p for k, p in entries if k != "webapp"]), (_WEBAPP, [p for k, p in entries if k == "webapp"])):
        for file in _tests(folder, names):
            if not any(file.is_relative_to(folder / path) for path in held):
                raise PlanError(f"{file.relative_to(folder)} is in no folder that core-plugin.json names under tests, so it never runs")
    sealed = {"sha256": hashlib.sha256((edition / EDITION_FILE).read_bytes()).hexdigest()} if edition else None
    record.write_text(json.dumps({"recordVersion": 1, "edition": sealed, "plugins": [{
        "id": plugin_id, "version": version, "archiveSha256": "0" * 64, "signer": "dev:private-section",
        "treeSha256": tree_sha256(folder), "source": None}]}), encoding="utf-8")
    return [(key, path.rstrip("/"), *([manifest["webapp"]] if key == "webapp" else [])) for key, path in entries]


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        entries = plan(*map(Path, argv))
    except (PlanError, OSError, ValueError) as e:
        print(e, file=sys.stderr)
        return 1
    for entry in entries:
        print(*entry)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
