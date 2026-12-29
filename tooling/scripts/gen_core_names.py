#!/usr/bin/env python3
"""Writes webapp/src/lib/corePlugins/coreNames.json: the graph labels, log groups and workspace
folders that are RedAmon's own, so that no Core plugin can call one its own and have it deleted.

    python3 tooling/scripts/gen_core_names.py [--check]
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
TARGET = REPO / "webapp/src/lib/corePlugins/coreNames.json"
# Written by the code, but no node type anyone asks about: a mute's mark and the migrations' own node.
_UNLISTED = {"Muted", "RedamonSchemaMigration"}


def _knowledge_labels() -> set[str]:
    """Read, not imported: the loader needs the database's client."""
    tree = ast.parse((REPO / "services/knowledge_base/neo4j_loader.py").read_text(encoding="utf-8"))
    [schemas] = [node.value for node in tree.body if isinstance(node, (ast.Assign, ast.AnnAssign))
                 for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
                 if getattr(target, "id", "") == "SOURCE_SCHEMAS"]
    return {ast.literal_eval(key) for key in schemas.keys}


def render() -> str:
    # RedAmon's own labels only, also where a plugin is installed and the image reads its schema.
    os.environ["REDAMON_CORE_PLUGINS_DIR"] = "/nonexistent"
    from graph_db.schema import LEGACY_LABEL_RENAMES
    from graph_db.schema_catalog import DOCUMENTED
    from graph_db.schema_keys import KEY_CONSTRAINTS

    labels = _UNLISTED | set(DOCUMENTED) | {k["label"] for k in KEY_CONSTRAINTS}
    labels |= {label for pair in LEGACY_LABEL_RENAMES for label in pair[:2]} | _knowledge_labels()
    types = (REPO / "webapp/src/lib/logs/types.ts").read_text(encoding="utf-8")
    groups = re.findall(r"'(\w+)'", re.search(r"LOG_GROUPS = \[(.*?)\]", types, re.S)[1])
    workspace = (REPO / "agentic/workspace_fs.py").read_text(encoding="utf-8")
    folders = re.findall(r'"([\w-]+)"', re.search(r"^_DEFAULT_SUBDIRS = \((.*?)\)", workspace, re.S | re.M)[1])
    names = {"graphLabels": sorted(labels), "logGroups": sorted(groups), "workspaceFolders": sorted(folders)}
    return json.dumps(names, indent=2) + "\n"


def main() -> int:
    text = render()
    if sys.argv[1:] == ["--check"]:
        if TARGET.read_text(encoding="utf-8") == text:
            return 0
        print(f"{TARGET.relative_to(REPO)} is not current: run python3 {Path(__file__).relative_to(REPO)}")
        return 1
    TARGET.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
