#!/usr/bin/env python3
"""Write core_hooks/contract.snapshot.json: everything a Core plugin can use, name by name.

    python3 tooling/scripts/core_hooks_snapshot.py           write it
    python3 tooling/scripts/core_hooks_snapshot.py --check   change nothing, exit 1 when it is stale

The snapshot is how a change of the contract is noticed. A plugin declares the CORE_HOOKS_VERSION
it works with, so a changed contract is written only under a new version: a minor one for an
addition, a major one for anything a working plugin could break on. Before the first release that
has the contract there is no such plugin: delete the file and write it again.

It needs `node` and webapp/node_modules for the TypeScript half, and writes both halves or nothing.
"""
from __future__ import annotations

import argparse
import dataclasses
import importlib
import inspect
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = ROOT / "core_hooks" / "contract.snapshot.json"
ALLOWED_IMPORTS = ROOT / "core_hooks" / "allowed_imports.yaml"
HALVES = ("python", "typescript", "allowedImports")

#: What the core builds and hands to a plugin: a new field of one breaks no plugin.
GIVEN_BY_THE_CORE = {"ToolContext", "JobRequest", "RouteRequest", "SlotProps", "PluginProject", "McpCall"}

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class SnapshotError(Exception):
    pass


# The surface: {module: {entry: declaration}}. An entry is a name, `Name.member` or
# `name(parameter)`; `? ` starts the declaration of one a plugin may leave out.

def _default(value) -> str:
    return value.__name__ if callable(value) else repr(value)


def _signature(entry: str, function) -> dict[str, str]:
    signature = inspect.signature(function)
    waits = "async " if inspect.iscoroutinefunction(function) else ""
    out = {entry: f"{waits}() -> {signature.return_annotation}"}
    params = [p for p in signature.parameters.values() if p.name != "self"]
    for i, p in enumerate(params):
        place = f"#{i}" if p.kind is p.POSITIONAL_OR_KEYWORD else p.kind.description
        optional = p.default is not p.empty
        out[f"{entry}({p.name})"] = (f"? {p.annotation} = {_default(p.default)} {place}" if optional
                                     else f"{p.annotation} {place}")
    return out


def _dataclass_fields(entry: str, cls: type) -> dict[str, str]:
    out, position = {}, 0
    for f in dataclasses.fields(cls):
        default = f.default if f.default is not dataclasses.MISSING else f.default_factory
        text = str(f.type) if default is dataclasses.MISSING else f"? {f.type} = {_default(default)}"
        # A plugin may give a field by its position; one it only reads has none.
        if entry not in GIVEN_BY_THE_CORE:
            text += " keyword-only" if f.kw_only else f" #{position}"
            position += not f.kw_only
        out[f"{entry}.{f.name}"] = text
    return out


def _describe(name: str, value) -> dict[str, str]:
    if inspect.isfunction(value):
        return _signature(name, value)
    if isinstance(value, tuple):
        return {name: "list", **{f"{name}.{item}": "item" for item in value}}
    if not inspect.isclass(value):
        return {name: repr(value)}
    if dataclasses.is_dataclass(value):
        return {name: "dataclass", **_dataclass_fields(name, value)}
    out = {name: "class"}
    for member, body in vars(value).items():
        if member.startswith("_"):
            continue
        if isinstance(body, property):
            out[f"{name}.{member}"] = f"property -> {inspect.signature(body.fget).return_annotation}"
        elif inspect.isfunction(body):
            out |= _signature(f"{name}.{member}", body)
        else:
            raise SnapshotError(f"can't describe {name}.{member}")
    return out


def describe_module(module) -> dict[str, str]:
    """Every public name the module defines. One it only imports is not the contract's."""
    names = {n for n, v in vars(module).items() if not n.startswith("_") and not inspect.ismodule(v)
             and n != "annotations" and getattr(v, "__module__", module.__name__) == module.__name__}
    declared = set(getattr(module, "__all__", names))
    if names != declared:
        raise SnapshotError(f"{module.__name__}: __all__ and its public names differ: {', '.join(sorted(names ^ declared))}")
    return {k: v for name in sorted(names) for k, v in _describe(name, getattr(module, name)).items()}


def python_surface() -> dict:
    files = sorted(p.stem for p in (ROOT / "core_hooks").glob("*.py") if p.stem not in ("__init__", "version"))
    return {name: describe_module(importlib.import_module(f"core_hooks.{name}")) for name in files}


def typescript_surface() -> dict:
    script = ROOT / "webapp" / "scripts" / "core-hooks-surface.mjs"
    try:
        done = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SnapshotError(f"the TypeScript half needs node: {e}") from e
    if done.returncode != 0:
        raise SnapshotError(f"the TypeScript half failed: {done.stderr.strip()[-1000:]}")
    return json.loads(done.stdout)


def allowed_imports(path: Path = ALLOWED_IMPORTS) -> dict:
    import yaml
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict) or set(data) != {"version", "modules"} or data["version"] != 1 \
            or not isinstance(data["modules"], list):
        raise SnapshotError(f"{path.name}: must be `version: 1` and a list of `modules`")
    out: dict[str, dict[str, str]] = {}
    for entry in data["modules"]:
        if not isinstance(entry, dict) or set(entry) != {"module", "names", "reason"}:
            raise SnapshotError(f"{path.name}: an entry has `module`, `names` and `reason`: {entry}")
        module, names, reason = entry["module"], entry["names"], entry["reason"]
        if not isinstance(names, list) or not names or not all(isinstance(v, str) and v.strip() for v in (module, reason, *names)):
            raise SnapshotError(f"{path.name}: {module} needs its names and its reason")
        if module in out or len(set(names)) != len(names):
            raise SnapshotError(f"{path.name}: {module} is listed twice")
        out[module] = {n: "allowed" for n in sorted(names)}
    return out


def current() -> dict:
    from core_hooks.version import CORE_HOOKS_VERSION
    return {"coreHooksVersion": CORE_HOOKS_VERSION, "python": python_surface(),
            "typescript": typescript_surface(), "allowedImports": allowed_imports()}


# The version a change needs

def _entries(snapshot: dict) -> dict[tuple[str, str, str], str]:
    return {(half, module, entry): text for half in HALVES
            for module, entries in snapshot[half].items() for entry, text in entries.items()}


def _breaks_when_added(key: tuple[str, str, str], text: str, old: dict) -> bool:
    """A field or parameter that a plugin written before it can't know it has to give."""
    half, module, entry = key
    owner = entry.split("(")[0] if "(" in entry else entry.rpartition(".")[0]
    kind = old.get((half, module, owner), "")
    given = "(" in entry or kind == "dataclass" or kind.startswith("interface")
    return bool(kind) and given and not text.startswith("? ") and owner not in GIVEN_BY_THE_CORE


def changes(old: dict, new: dict) -> tuple[str | None, list[str]]:
    """("minor" | "major" | None, what changed)."""
    before, after = _entries(old), _entries(new)
    lines, level = [], None
    for key in sorted(before.keys() | after.keys()):
        name = f"{key[0]} {key[1]}: {key[2]}"
        if key not in after:
            lines.append(f"removed  {name}")
        elif key not in before:
            lines.append(f"added    {name}")
            if not _breaks_when_added(key, after[key], before):
                level = level or "minor"
                continue
        elif before[key] != after[key]:
            lines.append(f"changed  {name}: {before[key]} -> {after[key]}")
        else:
            continue
        level = "major"
    return level, lines


def version_allows(level: str | None, old: str, new: str) -> bool:
    a, b = (tuple(int(n) for n in v.split(".")) for v in (old, new))
    if level is None:
        return b >= a
    return b[0] > a[0] or (level == "minor" and b[:2] > a[:2])


def main() -> int:
    parser = argparse.ArgumentParser(description="The snapshot of the Core plugin contract.")
    parser.add_argument("--check", action="store_true", help="change nothing, exit 1 when it is stale")
    check = parser.parse_args().check
    try:
        new = current()
    except SnapshotError as e:
        print(f"core_hooks_snapshot: {e}", file=sys.stderr)
        return 1
    old = json.loads(SNAPSHOT.read_text()) if SNAPSHOT.exists() else None
    if old == new:
        return 0
    level, lines = changes(old, new) if old else (None, [])
    if check:
        print("\n".join(["core_hooks_snapshot: contract.snapshot.json is stale", *lines]), file=sys.stderr)
        return 1
    if old and not version_allows(level, old["coreHooksVersion"], new["coreHooksVersion"]):
        print("\n".join([f"core_hooks_snapshot: the contract changed since {old['coreHooksVersion']}: raise "
                         f"CORE_HOOKS_VERSION by a {level or 'higher'} version", *lines]), file=sys.stderr)
        return 1
    SNAPSHOT.write_text(json.dumps(new, indent=2) + "\n")
    print("\n".join([f"wrote {SNAPSHOT.relative_to(ROOT)} at {new['coreHooksVersion']}", *lines]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
