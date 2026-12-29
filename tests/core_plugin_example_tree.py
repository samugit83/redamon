"""Installs Core plugins for a test: each one's folder and the build record that names them.

Built again in every test, so no committed record can go stale. A section other than the
root's adds this folder to `sys.path` first.
"""
import json
import shutil
from pathlib import Path

from core_hooks._runtime import record
from core_hooks.version import CORE_HOOKS_VERSION

EXAMPLE_ID = "example-core-plugin"
EXAMPLE = Path(__file__).resolve().parent / "fixtures" / "core_plugin_example"


def entry(folder: Path) -> dict:
    """The record's line for an installed folder."""
    manifest = json.loads((folder / "core-plugin.json").read_text())
    return {"id": folder.name, "version": manifest["version"], "archiveSha256": "a" * 64, "signer": "core",
            "treeSha256": record.tree_sha256(folder), "source": None}


def add_example(root: Path) -> dict:
    folder = root / EXAMPLE_ID
    shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("__pycache__"))
    return entry(folder)


def add_plugin(root: Path, plugin_id: str, files: dict, **manifest) -> dict:
    """A small plugin of `files`, a map from a path in its folder to the text."""
    folder = root / plugin_id
    data = {"id": plugin_id, "version": "1.0.0", "displayName": "Demo", "coreHooks": f">={CORE_HOOKS_VERSION} <2.0.0",
            "redamon": ">=8.2.0 <9.0.0", **manifest}
    for path, text in {"core-plugin.json": json.dumps(data), **files}.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(text)
    return entry(folder)


def add_service(root: Path, plugin_id: str, service: str, code: str) -> dict:
    """A plugin that is one service package of `code`."""
    return add_plugin(root, plugin_id, {f"python/{service}/__init__.py": code},
                      services={service: f"python/{service}"})


def write_record(root: Path, *entries: dict) -> None:
    (root / record.RECORD_NAME).write_text(
        json.dumps({"recordVersion": 1, "edition": None, "plugins": list(entries)}))


def flip_one_byte(path: Path) -> None:
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(bytes(data))
