"""What a Core plugin may call its own.

"Remove plugin and delete its data" deletes what `owns` names, so a name that is RedAmon's or
another plugin's is refused before the plugin is installed. Whose a table or a column is stands in
RedAmon's own schema (`/// owner: core-plugin <id>`), never in the plugin.

The same rules and words as webapp/src/lib/corePlugins/owns.ts: both read
tests/fixtures/core_owns_vectors.json.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from core_hooks.safety_floor import CORE_REMOVAL_REFUSED_WHILE

#: The folders that hold one folder per project, and that the core can delete from.
PATH_ROOTS = ("workspace",)

_OWNER = re.compile(r"///\s*owner:\s*core-plugin\s+([a-z0-9-]+)\s*$")
_MODEL = re.compile(r"model\s+(\w+)\s*\{$")
_FIELD = re.compile(r"(\w+)\s+(\w+)(\[\]|\?)?(?:\s|$)")
_DATABASE_DEFAULT = re.compile(r"@default\((?!\s*(?:uuid|cuid|ulid|nanoid|auto)\()")


@dataclass
class Column:
    owner: str | None
    #: Whether `SET column = DEFAULT` gives a row the value a new one gets.
    resettable: bool


@dataclass
class Model:
    owner: str | None
    columns: dict[str, Column] = field(default_factory=dict)


def read_markers(schema: str) -> dict[str, Model]:
    models: dict[str, Model] = {}
    model: Model | None = None
    owner: str | None = None
    for raw in schema.splitlines():
        line = raw.strip()
        marker = _OWNER.search(line)
        if line.startswith("///"):
            owner = marker[1] if marker else owner
            continue
        opened = _MODEL.match(line)
        if model is None and opened:
            model = models[opened[1]] = Model(owner)
        elif line == "}":
            model = None
        elif model is not None and (found := _FIELD.match(line)):
            model.columns[found[1]] = Column(
                marker[1] if marker else owner,
                "@id" not in line and (found[3] == "?" or bool(_DATABASE_DEFAULT.search(line))))
        owner = None
    return models


def owns_problem(plugin_id: str, manifest: Mapping, schema: str, core: Mapping[str, list[str]],
                 others: Mapping[str, Mapping]) -> str | None:
    """What is wrong with the manifest's `owns` and `removalRefusedWhile`, or None.

    `core` is coreNames.json, `others` the `owns` of every other installed plugin by its id.
    """
    for condition in manifest.get("removalRefusedWhile") or []:
        if condition not in CORE_REMOVAL_REFUSED_WHILE:
            return f"removalRefusedWhile names {condition}, which RedAmon has no way to check"
    owns = manifest.get("owns") or {}
    models = read_markers(schema)
    for name in owns.get("models") or []:
        if name not in models:
            return f"owns.models names {name}, which RedAmon does not have"
        if models[name].owner != plugin_id:
            return f"owns.models names {name}, which is {_whose(models[name].owner)}"
    for reset in owns.get("columnResets") or []:
        name = f"{reset['model']}.{reset['column']}"
        column = models[reset["model"]].columns.get(reset["column"]) if reset["model"] in models else None
        if column is None:
            return f"owns.columnResets names {name}, which RedAmon does not have"
        if column.owner != plugin_id:
            return f"owns.columnResets names {name}, which is {_whose(column.owner)}"
        if not column.resettable:
            return f"owns.columnResets names {name}, which has no default to go back to"
    for path in owns.get("paths") or []:
        if path.split("/{project}/")[0] not in PATH_ROOTS:
            return f"owns.paths names {path}, which is not in a folder of a project"
        if ".." in path:
            return f"owns.paths names {path}, which is not a plain path"
        # As a disk that ignores case has it: there, Notes and notes are one folder.
        if _folders(path)[0] in {name.lower() for name in core["workspaceFolders"]}:
            return f"owns.paths names {path}, in a folder of RedAmon's own"
        for other, theirs in others.items():
            for taken in theirs.get("paths") or []:
                if all(mine == its for mine, its in zip(_folders(path), _folders(taken))):
                    return f"owns.paths names {path}, which overlaps with {taken} of {other}"
    for key, what in (("graphLabels", "label"), ("logGroups", "log group")):
        for name in owns.get(key) or []:
            if name in core[key]:
                return f"owns.{key} names {name}, a {what} of RedAmon's own"
            for other, theirs in others.items():
                if name in (theirs.get(key) or []):
                    return f"owns.{key} names {name}, a {what} of {other}"
    return None


def _folders(path: str) -> list[str]:
    return path.split("/{project}/")[1].rstrip("/").lower().split("/")


def _whose(owner: str | None) -> str:
    return f"of {owner}" if owner else "RedAmon's own"
