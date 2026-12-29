#!/usr/bin/env python3
"""What the private section of the gate runs for one Core plugin (redamon.sh, _test_run_private).

    python3 tooling/core_plugins/private_plan.py <plugin folder> <build record to write>

Prints a line `<key> <folder>` for each entry of its manifest's `tests`, the folder of `webapp` as it
is in the webapp part. The record names the plugin with the hash of its files, as the installer
writes it, so that the services' own loader takes it. Standard library only: it runs on the host.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from core_hooks._runtime.record import PLUGIN_ID, tree_sha256  # noqa: E402

KEYS = ("agent", "recon", "orchestrator", "graph_db", "webapp")
_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")
_TESTS = {"webapp": ("*.test.ts", "*.test.tsx")}


class PlanError(ValueError):
    pass


def plan(folder: Path, record: Path) -> list[tuple[str, str]]:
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
        if not any(next(inside.rglob(name), None) for name in _TESTS.get(key, ("test_*.py",))):
            raise PlanError(f"tests.{key}: {path} holds no test")
    if not entries:
        raise PlanError("core-plugin.json names no tests")
    record.write_text(json.dumps({"recordVersion": 1, "edition": None, "plugins": [{
        "id": plugin_id, "version": version, "archiveSha256": "0" * 64, "signer": "dev:private-section",
        "treeSha256": tree_sha256(folder), "source": None}]}), encoding="utf-8")
    return [(key, Path(path).relative_to(manifest["webapp"]).as_posix() if key == "webapp" else path) for key, path in entries]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        entries = plan(Path(argv[0]), Path(argv[1]))
    except (PlanError, OSError, ValueError) as e:
        print(e, file=sys.stderr)
        return 1
    for key, path in entries:
        print(key, path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
