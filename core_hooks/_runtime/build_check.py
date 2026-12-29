"""Run while the agent and recon images are built, so that an image never holds a plugin it can't run.

    stage <core-plugins folder> <target> [--record <sha256>]   copy what the record names, checked
    load <module>...                                           load it, as the service will

`stage` runs in a stage of its own: what it leaves out was never in the image that ships.
"""
from __future__ import annotations

import argparse
import importlib
import os
import sys
from pathlib import Path

from .loader import plugins_root
from .record import RECORD_NAME, RecordError, TreeError, read_record, read_tree


class CheckError(Exception):
    pass


def stage(source: Path, target: Path, expected: str = "") -> list[str]:
    """`expected` is the hash of the record the image will be labelled with."""
    record = read_record(source)
    if expected and expected != record.sha256:
        raise CheckError(f"{RECORD_NAME} is not the one this build was started for: start it again")
    target.mkdir(parents=True, exist_ok=True)
    for plugin in record.plugins:
        try:
            digest, files = read_tree(source / plugin.id, lambda path: True)
        except (OSError, TreeError) as e:
            raise CheckError(f"{plugin.id}: {e}") from None
        if digest != plugin.tree_sha256:
            raise CheckError(f"{plugin.id}: its files are not the ones that were installed")
        for path, data in files.items():
            file = target / plugin.id / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
            file.chmod(0o755 if os.access(source / plugin.id / path, os.X_OK) else 0o644)
    if record.sha256 is not None:
        (target / RECORD_NAME).write_bytes((source / RECORD_NAME).read_bytes())
    return [p.id for p in record.plugins]


def load(modules: list[str]) -> list[str]:
    """Each module's `result()` loads its service's part of every plugin."""
    recorded = {p.id for p in read_record(plugins_root()).plugins}
    # With no plugin there is nothing to load, and a service's modules are slow to import.
    for name in modules if recorded else []:
        result = importlib.import_module(name).result()
        if result.record_error:
            raise CheckError(f"{name}: {result.record_error}")
        if result.refused:
            raise CheckError("; ".join(f"{r.id} does not load in {name}: {r.reason}" for r in result.refused))
        if {p.id for p in result.plugins} != recorded:
            raise CheckError(f"{name} did not load every plugin")
    return sorted(recorded)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="build_check")
    commands = parser.add_subparsers(dest="command", required=True)
    staging = commands.add_parser("stage")
    staging.add_argument("source", type=Path)
    staging.add_argument("target", type=Path)
    staging.add_argument("--record", default="")
    commands.add_parser("load").add_argument("modules", nargs="+")
    args = parser.parse_args(argv)
    try:
        done = stage(args.source, args.target, args.record) if args.command == "stage" else load(args.modules)
    except (CheckError, RecordError) as e:
        print(f"core-plugins: {e}", file=sys.stderr)
        return 1
    print(f"core-plugins: {', '.join(done) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
