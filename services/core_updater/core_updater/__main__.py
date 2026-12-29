"""core-updater: `serve` runs beside RedAmon; every other command is one run of ./redamon.sh core-plugin.

    serve                                  carry out what the webapp stages, one at a time
    apply [--allow-downgrade]              carry out what is staged now
    dev-install <folder>                   install a package signed with a development key
    remove <plugin id>...                  remove installed plugins, and keep their data. RedAmon's
                                           images are built once, without all of them
    place [--preview]                      put what is staged into core-plugins/ and build no image of
                                           RedAmon's: its own update does that next. With
                                           --preview a removal waits for the update itself
    edition                                build the generated files the installed plugins add to again,
                                           when RedAmon's own have changed
    check-range <redamon> <core hooks>     exit code 4 when an installed plugin does not work with them
    images                                 build the installed plugins' own images that are gone
    busy                                   exit code 3 while an operation runs
    status                                 what is installed, and which keys are trusted
    verify [--self-test]                   whether the installed files are the ones the record names
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core_hooks._runtime.edition import EditionError, checked_files
from core_hooks._runtime.loader import MANIFEST
from core_hooks._runtime.record import PLUGIN_ID, RecordError, TreeError, read_record, tree_sha256
from core_hooks._runtime.semver import satisfies
from core_hooks.version import CORE_HOOKS_VERSION

from . import install
from .docker import Docker
from .errors import Busy, Refused
from .keys import dev_keys, load_keyring
from .request import Request, parse_request
from .staged import read_request, waiting
from .state import DOWNGRADE, State
from .status import Status
from .verify import SCHEMAS, Versions

STAGING = Path("/staging")
STATUS = Path("/status")
STATE = Path("/state")
_POLL_SECONDS = 2
_ALIVE_SECONDS = 30


def _versions(repo: Path) -> Versions:
    declared = re.search(r'^CORE_HOOKS_VERSION = "([0-9.]+)"$', (repo / "core_hooks/version.py").read_text(), re.M)
    if declared is None or declared[1] != CORE_HOOKS_VERSION:
        raise Refused("RedAmon's code is newer than this updater: run ./redamon.sh update to finish its update")
    return Versions((repo / "VERSION").read_text().strip(), CORE_HOOKS_VERSION)


def _updater() -> tuple[install.Updater, list[str]]:
    repo = Path(os.environ["REDAMON_REPO"])
    ring = load_keyring()
    dev, problems = dev_keys(os.environ.get("REDAMON_CORE_DEV_KEYS", ""), ring, datetime.now(timezone.utc))
    return install.Updater(repo, STAGING, State(STATE), Status(STATUS), ring, tuple(dev), lambda: _versions(repo),
                           Docker(repo, dict(os.environ))), problems


def _alive(up: install.Updater) -> None:
    up.status.alive(redamon=(up.repo / "VERSION").read_text().strip(), coreHooks=CORE_HOOKS_VERSION,
                    coreKeys=[k.id for k in up.ring.core], devKeys=[k.id for k in up.dev_keys])


def serve() -> int:
    up, problems = _updater()
    for problem in problems:
        print(f"[core-updater] {problem}", flush=True)
    try:
        install.recover(up)
    except Refused as e:
        print(f"[core-updater] {e}", flush=True)
    last = 0.0
    while True:
        if time.monotonic() - last >= _ALIVE_SECONDS or last == 0.0:
            _alive(up)
            last = time.monotonic()
        for operation in waiting(up.staging):
            if up.state.outcome(operation) is None:
                try:
                    install.run(up, operation)
                except Busy:
                    # A command of ./redamon.sh core-plugin is at work: the next round asks again.
                    break
        time.sleep(_POLL_SECONDS)


def apply(allow_downgrade: bool) -> int:
    up, _ = _updater()
    finished = install.recover(up)
    again = {None, DOWNGRADE} if allow_downgrade else {None}
    left = [o for o in waiting(up.staging) if up.state.outcome(o) in again]
    if finished and not left:
        return 0
    if not left:
        raise Refused("nothing is staged: choose the version on the Plugins page first")
    return 0 if install.run(up, left[-1], allow_downgrade=allow_downgrade) else 1


def dev_install(folder: Path) -> int:
    up, problems = _updater()
    if not up.dev_keys:
        raise Refused("; ".join(problems) or "REDAMON_CORE_DEV_KEYS holds no key: put the public half in .env")
    install.recover(up)
    return 0 if install.run(up, uuid.uuid4().hex, package=folder) else 1


def remove(plugin_ids: list[str]) -> int:
    for plugin_id in plugin_ids:
        if not PLUGIN_ID.fullmatch(plugin_id):
            raise Refused(f"{plugin_id!r} is not a plugin id")
    up, _ = _updater()
    install.recover(up)
    *before, last = dict.fromkeys(plugin_ids)
    if before:
        install.check_removals(up, [*before, last])
    # Two plugins that a new RedAmon cannot be built with would each stop the other's removal.
    for plugin_id in before:
        if not install.run(up, uuid.uuid4().hex, request=Request("remove", plugin_id), place=True):
            return 1
    if install.run(up, uuid.uuid4().hex, request=Request("remove", last)):
        return 0
    if before:
        print(f"core-updater: {' and '.join(before)} is removed from core-plugins/, but RedAmon's images still hold it. "
              "Remove the rest, or build them again: ./redamon.sh install", file=sys.stderr)
    return 1


def place(preview: bool) -> int:
    up, _ = _updater()
    install.recover(up)
    failed = False
    for operation in waiting(up.staging):
        if up.state.outcome(operation) is None:
            # A removal takes the plugin's containers away at once, and a preview touches nothing that runs.
            if preview and parse_request(read_request(up.staging, operation)).op == "remove":
                print(f"waits {operation}")
                continue
            if install.run(up, operation, place=True):
                print(f"placed {operation}")
            else:
                failed = True
    # RedAmon's own files are the new version's by now, also when nothing was staged.
    if install.refresh_edition(up):
        print("placed the edition")
    return 1 if failed else 0


def edition() -> int:
    up, _ = _updater()
    install.recover(up)
    if install.refresh_edition(up):
        print("built the installed plugins' generated files again")
    return 0


def check_range(redamon: str, core_hooks: str) -> int:
    """Asked before RedAmon's own update is merged: the plugins that do not work with what it brings."""
    plugins = Path(os.environ["REDAMON_REPO"]) / "core-plugins"
    outside = 0
    for plugin in read_record(plugins).plugins:
        try:
            manifest = json.loads((plugins / plugin.id / MANIFEST).read_text(encoding="utf-8"))
            fits = satisfies(redamon, manifest["redamon"]) and satisfies(core_hooks, manifest["coreHooks"])
        except (OSError, ValueError, LookupError, TypeError):
            fits = False
        if not fits:
            outside += 1
            print(f"{plugin.id} {plugin.version}")
    return 4 if outside else 0


def images() -> int:
    up, _ = _updater()
    for name in install.missing_images(up):
        print(f"built {name}")
    return 0


def busy() -> int:
    try:
        with State(STATE).lock():
            return 0
    except Busy:
        return 3


def status() -> int:
    up, problems = _updater()
    record = read_record(up.plugins)
    for plugin in record.plugins:
        print(f"{plugin.id} {plugin.version}  signed by {plugin.signer}  from {plugin.source or 'this machine'}")
    if not record.plugins:
        print("No Core plugin is installed.")
    print(f"Core keys: {', '.join(k.id for k in up.ring.core) or 'none (Core keyring not set)'}")
    for key in up.dev_keys:
        print(f"WARNING: development key {key.id} is trusted until {key.not_after:%Y-%m-%d %H:%M} UTC. "
              "Whoever holds it can take over this server.")
    for problem in problems:
        print(f"WARNING: {problem}")
    return 0


def verify() -> int:
    root = Path(os.environ["REDAMON_REPO"]) / "core-plugins"
    wrong = 0
    record = read_record(root)
    for plugin in record.plugins:
        try:
            same = tree_sha256(root / plugin.id) == plugin.tree_sha256
            why = "" if same else "its files are not the ones that were installed"
        except (OSError, TreeError) as e:
            why = str(e)
        wrong += bool(why)
        print(f"{plugin.id} {plugin.version}: {why or 'ok'}")
    try:
        checked_files(root, record)
    except EditionError as e:
        wrong += 1
        print(f"their generated files: {e}")
    return 1 if wrong else 0


def self_test() -> int:
    """That this image can do its work: run after a build, with no network and no socket."""
    for key in load_keyring().core:
        Ed25519PublicKey.from_public_bytes(key.public)
    missing = [name for name in ("core-catalog", "core-plugin") if not (SCHEMAS / f"{name}.schema.json").is_file()]
    missing += [tool for tool in ("docker", "bash") if shutil.which(tool) is None]
    print(f"missing: {', '.join(missing)}" if missing else "ok")
    return 1 if missing else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="core-updater", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve")
    commands.add_parser("apply", allow_abbrev=False).add_argument("--allow-downgrade", action="store_true")
    commands.add_parser("dev-install").add_argument("folder", type=Path)
    commands.add_parser("remove").add_argument("plugin_ids", nargs="+")
    commands.add_parser("place").add_argument("--preview", action="store_true")
    ranges = commands.add_parser("check-range")
    ranges.add_argument("redamon")
    ranges.add_argument("core_hooks")
    commands.add_parser("edition")
    commands.add_parser("images")
    commands.add_parser("busy")
    commands.add_parser("status")
    commands.add_parser("verify", allow_abbrev=False).add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            return serve()
        if args.command == "apply":
            return apply(args.allow_downgrade)
        if args.command == "dev-install":
            return dev_install(args.folder)
        if args.command == "remove":
            return remove(args.plugin_ids)
        if args.command == "place":
            return place(args.preview)
        if args.command == "check-range":
            return check_range(args.redamon, args.core_hooks)
        if args.command == "edition":
            return edition()
        if args.command == "images":
            return images()
        if args.command == "busy":
            return busy()
        if args.command == "status":
            return status()
        return self_test() if args.self_test else verify()
    except (Refused, RecordError) as e:
        print(f"core-updater: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
