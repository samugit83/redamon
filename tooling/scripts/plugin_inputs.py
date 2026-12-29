"""How a generator of this repository takes what an installed Core plugin adds to its output.

    --edition <folder> --plugin <plugin folder> [--plugin <plugin folder>]...

With both, it writes into <folder>, at the path the file has in the repository, and no tracked
file. Without them it writes the tracked file from RedAmon's own sources, whatever plugin lies in
the checkout: a generator never looks for one, or a private plugin's names would reach a public file.

The input files are named in the plugin's manifest (`generatorInputs`). A plugin only adds: a name
that RedAmon or another plugin uses is refused.
"""
from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MANIFEST = "core-plugin.json"
#: The generators that take one: recon_settings/build.py, graph_db/node_filters/build.py and
#: tooling/scripts/seed_schema_catalog.py.
INPUTS = ("recon_settings", "node_filters", "schema_catalog")


class InputError(Exception):
    """A plugin's input that cannot be used. The message names the plugin."""


@dataclass(frozen=True)
class Plugin:
    id: str
    folder: Path
    inputs: dict[str, str]

    def read(self, name: str) -> str | None:
        path = self.inputs.get(name)
        if path is None:
            return None
        try:
            return (self.folder / path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise InputError(f"{self.id}: {path} cannot be read ({type(e).__name__})") from None

    def read_yaml(self, name: str, sections: tuple[str, ...]) -> dict[str, dict]:
        """The input as `{section: {name: entry}}`, with no other section."""
        import yaml

        text = self.read(name)
        if text is None:
            return {}
        path = self.inputs[name]
        try:
            document = yaml.safe_load(text) or {}
        except yaml.YAMLError as e:
            where = getattr(e, "problem_mark", None)
            raise InputError(f"{self.id}: {path} is not valid YAML{f', line {where.line + 1}' if where else ''}") from None
        if not isinstance(document, dict) or not all(isinstance(v, dict) for v in document.values()):
            raise InputError(f"{self.id}: {path} must hold sections of named entries")
        other = sorted(str(s) for s in set(document) - set(sections))
        if other:
            raise InputError(f"{self.id}: {path} may only add to {', '.join(sections)}, not to {', '.join(other)}")
        return document


@dataclass(frozen=True)
class Edition:
    folder: Path
    plugins: tuple[Plugin, ...]

    def path(self, tracked: Path) -> Path:
        return self.folder / tracked.relative_to(REPO)


def read_plugin(folder: Path) -> Plugin:
    try:
        manifest = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
        plugin_id, inputs = str(manifest["id"]), dict(manifest.get("generatorInputs") or {})
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise InputError(f"{folder} holds no plugin: its {MANIFEST} cannot be read") from None
    unknown = sorted(set(inputs) - set(INPUTS))
    if unknown:
        raise InputError(f"{plugin_id}: no generator takes {', '.join(unknown)}")
    for path in inputs.values():
        if not (folder / path).resolve().is_relative_to(folder.resolve()):
            raise InputError(f"{plugin_id}: {path} is not a file of the plugin")
    return Plugin(plugin_id, folder, inputs)


def add_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--edition", type=Path, metavar="FOLDER", help="write here what the plugins add, not the tracked files")
    parser.add_argument("--plugin", type=Path, action="append", default=[], metavar="FOLDER", help="a Core plugin (repeatable)")


def edition_of(parser: argparse.ArgumentParser, args: argparse.Namespace) -> Edition | None:
    """What the two flags say, or None without them. Ends with status 2 on a wrong use."""
    if (args.edition is None) != (not args.plugin):
        parser.error("--edition and --plugin belong together")
    if args.edition is None:
        return None
    if args.edition.resolve() == REPO:
        parser.error("--edition is a folder of its own: in the checkout's the plugins' entries would reach the tracked files")
    try:
        return Edition(args.edition, tuple(read_plugin(p) for p in args.plugin))
    except InputError as e:
        parser.error(str(e))


def merge(core: dict[str, dict], plugins: list[tuple[str, dict[str, dict]]]) -> dict[str, dict]:
    """`core`'s sections with each plugin's entries added."""
    out = {section: dict(entries) for section, entries in core.items()}
    owner: dict[tuple[str, str], str] = {}
    for plugin_id, added in plugins:
        for section, entries in added.items():
            for name, entry in entries.items():
                if name in out.setdefault(section, {}):
                    raise InputError(f"{plugin_id}: {section}.{name} is there already, from {owner.get((section, name), 'RedAmon')}")
                out[section][name] = entry
                owner[section, name] = plugin_id
    return out
