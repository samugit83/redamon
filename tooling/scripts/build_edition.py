#!/usr/bin/env python3
"""Build the generated files of a RedAmon with these Core plugins in it: its edition.

    python3 tooling/scripts/build_edition.py --edition <folder> --plugin <plugin folder>...

Runs each generator some plugin has an input for, then writes EDITION.json: every file it made and
the public file that one takes the place of, each with its SHA-256. The build record names the hash of
EDITION.json, and whoever reads an edition checks both (core_hooks/_runtime/edition.py). The same
inputs give the same bytes. Plugins without an input make no edition, and nothing is written.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from plugin_inputs import REPO, Edition, add_flags, edition_of  # noqa: E402

EDITION_FILE = "EDITION.json"
#: In this order: the node filters are checked against the other two.
GENERATORS = (
    ("recon_settings", "recon_settings/build.py"),
    ("schema_catalog", "tooling/scripts/seed_schema_catalog.py"),
    ("node_filters", "graph_db/node_filters/build.py"),
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seal(edition: Edition) -> str:
    made = sorted(p.relative_to(edition.folder).as_posix() for p in edition.folder.rglob("*") if p.is_file())
    return json.dumps({
        "editionVersion": 1,
        "files": {path: _sha256(edition.folder / path) for path in made},
        "replaces": {path: _sha256(REPO / path) for path in made},
        "plugins": [{"id": p.id, "inputs": {name: _sha256(p.folder / path) for name, path in sorted(p.inputs.items())}}
                    for p in edition.plugins if p.inputs],
    }, indent=1) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="build_edition.py", description=__doc__.splitlines()[0])
    add_flags(parser)
    args = parser.parse_args(argv)
    edition = edition_of(parser, args)
    if edition is None:
        parser.error("name the folder with --edition and each plugin with --plugin")
    if edition.folder.exists() and any(edition.folder.iterdir()):
        parser.error(f"{edition.folder} is not empty")
    flags = ["--edition", str(edition.folder.resolve())]
    for plugin in edition.plugins:
        flags += ["--plugin", str(plugin.folder.resolve())]
    # In a container with an edition in it, the generators' own imports would read that one.
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "REDAMON_CORE_PLUGINS_DIR": "/nonexistent"}
    env.pop("RECON_SETTINGS_REGISTRY", None)
    for name, script in GENERATORS:
        if not any(name in p.inputs for p in edition.plugins):
            continue
        done = subprocess.run([sys.executable, str(REPO / script), *flags], cwd=REPO, env=env, capture_output=True, text=True)
        if done.returncode:
            print(done.stderr.strip() or f"{script} failed", file=sys.stderr)
            return 1
    if edition.folder.exists():
        (edition.folder / EDITION_FILE).write_text(seal(edition), encoding="utf-8", newline="\n")
        print(f"edition: {len(json.loads((edition.folder / EDITION_FILE).read_text())['files'])} file(s)")
    else:
        print("edition: none, no plugin adds to a generated file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
