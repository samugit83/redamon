"""The Core plugin contract's snapshot: its Python half is current, and a change needs a version.

The TypeScript half is checked where node is: webapp/src/lib/coreHooks/snapshot.test.ts.
"""
import copy
import json
import types
from dataclasses import dataclass, field, make_dataclass

import pytest

from core_hooks.version import CORE_HOOKS_VERSION
from tooling.scripts import core_hooks_snapshot as snap

STORED = json.loads(snap.SNAPSHOT.read_text())


@pytest.mark.parametrize("part, now", [
    ("coreHooksVersion", lambda: CORE_HOOKS_VERSION),
    ("python", snap.python_surface),
    ("allowedImports", snap.allowed_imports),
])
def test_the_snapshot_is_current(part, now):
    assert STORED[part] == now(), "run: python3 tooling/scripts/core_hooks_snapshot.py"


def test_every_area_a_service_loads_is_in_it():
    assert set(STORED["python"]) == {"agent", "features", "graph", "orchestrator", "recon", "safety_floor"}
    assert set(STORED["typescript"]) == {"access", "docs", "features", "orchestrator", "server", "webapp"}


# What a change needs. Each edit is made on the real snapshot.

def _set(half, module, entry, text):
    def edit(s):
        s[half].setdefault(module, {})[entry] = text
    return edit


def _drop(half, module, entry):
    def edit(s):
        del s[half][module][entry]
    return edit


@pytest.mark.parametrize("edit, level", [
    (lambda s: None, None),
    (_set("python", "agent", "NewThing", "class"), "minor"),
    (_set("python", "shell", "ShellHooks", "class"), "minor"),
    (_set("python", "agent", "AgentHooks.add_other", "() -> None"), "minor"),
    (_set("python", "agent", "PHASES.reporting", "item"), "minor"),
    (_set("python", "agent", "AgentTool.icon", "? str = ''"), "minor"),
    (_set("python", "agent", "ToolContext.mode", "str"), "minor"),
    (_set("python", "agent", "AgentHooks.add_tool(early)", "? bool = False #1"), "minor"),
    (_set("typescript", "webapp", "SlotEntry.icon", "? string"), "minor"),
    (_set("typescript", "server", "McpCall.level", "ProjectLevel"), "minor"),
    (_set("allowedImports", "recon.helpers", "scope", "allowed"), "minor"),
    (_set("python", "agent", "AgentTool.icon", "str"), "major"),
    (_set("python", "agent", "AgentHooks.add_tool(early)", "bool #1"), "major"),
    (_set("typescript", "webapp", "SlotEntry.icon", "string"), "major"),
    (_set("python", "agent", "AgentTool.phases", "list[str]"), "major"),
    (_set("typescript", "server", "McpTool.effect", "'read'"), "major"),
    (_drop("python", "agent", "AttackSkill.criteria"), "major"),
    (_drop("python", "recon", "PLACES.osint"), "major"),
    (_set("typescript", "server", "ProjectLevel.X", "item"), "minor"),
    (_drop("typescript", "server", "McpScope.recon:read"), "major"),
    (_drop("typescript", "webapp", "SLOTS.graph.tabs"), "major"),
])
def test_what_a_change_needs(edit, level):
    new = copy.deepcopy(STORED)
    edit(new)
    needed, lines = snap.changes(STORED, new)
    assert needed == level
    assert len(lines) == (level is not None)


def test_removing_an_allowed_import_is_a_major_change():
    old = copy.deepcopy(STORED)
    old["allowedImports"] = {"recon.helpers": {"scope": "allowed"}}
    assert snap.changes(old, STORED)[0] == "major"


def test_an_addition_beside_a_removal_is_still_major():
    new = copy.deepcopy(STORED)
    del new["python"]["agent"]["PromptText.phases"]
    new["python"]["agent"]["ANew"] = new["python"]["zzz"] = {}
    new["python"]["agent"]["ANew"] = "class"
    assert snap.changes(STORED, new)[0] == "major"


@pytest.mark.parametrize("level, old, new, allowed", [
    (None, "1.0.0", "1.0.0", True), (None, "1.0.0", "1.0.1", True), (None, "1.1.0", "1.0.0", False),
    ("minor", "1.0.0", "1.0.0", False), ("minor", "1.0.0", "1.0.1", False), ("minor", "1.0.0", "1.1.0", True),
    ("minor", "1.9.0", "1.10.0", True), ("minor", "1.2.0", "2.0.0", True), ("minor", "2.0.0", "1.9.0", False),
    ("major", "1.0.0", "1.1.0", False), ("major", "1.9.3", "2.0.0", True), ("major", "2.0.0", "1.0.0", False),
])
def test_the_version_that_allows_it(level, old, new, allowed):
    assert snap.version_allows(level, old, new) is allowed


# The command

@pytest.fixture
def command(monkeypatch, tmp_path):
    """Run it on a copy, where the contract is `new` instead of today's."""
    stored = tmp_path / "contract.snapshot.json"
    stored.write_text(json.dumps(STORED))
    monkeypatch.setattr(snap, "SNAPSHOT", stored)
    monkeypatch.setattr(snap, "ROOT", tmp_path)

    def run(new, *args):
        monkeypatch.setattr(snap, "current", lambda: new)
        monkeypatch.setattr("sys.argv", ["core_hooks_snapshot.py", *args])
        return snap.main(), json.loads(stored.read_text()) if stored.exists() else None
    run.stored = stored
    return run


def test_a_change_under_the_same_version_is_refused(command, capsys):
    new = copy.deepcopy(STORED)
    new["python"]["agent"]["NewThing"] = "class"
    assert command(new) == (1, STORED)
    said = capsys.readouterr().err
    assert "by a minor version" in said and "added    python agent: NewThing" in said
    new["coreHooksVersion"] = "1.1.0"
    assert command(new) == (0, new)


def test_check_changes_nothing(command, capsys):
    new = {**STORED, "coreHooksVersion": "9.0.0"}
    assert command(new, "--check") == (1, STORED)
    assert command(STORED, "--check") == (0, STORED)
    command.stored.unlink()
    assert command(STORED, "--check") == (1, None)


def test_the_first_snapshot_needs_no_version(command):
    command.stored.unlink()
    assert command(STORED) == (0, STORED)


def test_half_a_snapshot_is_never_written(command, monkeypatch, capsys):
    def no_node():
        raise snap.SnapshotError("the TypeScript half needs node: not found")
    command(STORED)
    monkeypatch.setattr(snap, "current", no_node)
    assert snap.main() == 1
    assert json.loads(command.stored.read_text()) == STORED
    monkeypatch.setattr(snap.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("node")))
    with pytest.raises(snap.SnapshotError, match="needs node"):
        snap.typescript_surface()


# What the Python half sees

def _module(**names):
    module = types.ModuleType("demo")
    for name, value in names.items():
        if isinstance(value, type) or callable(value):
            value.__module__ = "demo"
        setattr(module, name, value)
    return module


def test_a_field_with_a_default_is_optional_and_one_without_is_not():
    made = make_dataclass("Made", [("a", "int"), ("b", "str", "x")])
    assert snap.describe_module(_module(Made=made)) == {
        "Made": "dataclass", "Made.a": "int #0", "Made.b": "? str = 'x' #1"}


def test_where_a_field_stands_counts_unless_the_core_builds_it():
    made = make_dataclass("Made", [("a", "int"), ("b", "str", field(kw_only=True)), ("c", "str")])
    given = make_dataclass("ToolContext", [("user_id", "str")])
    assert snap.describe_module(_module(Made=made, ToolContext=given)) == {
        "Made": "dataclass", "Made.a": "int #0", "Made.b": "str keyword-only", "Made.c": "str #1",
        "ToolContext": "dataclass", "ToolContext.user_id": "str"}


def test_a_function_that_must_be_awaited_says_so():
    async def ask(name: "str") -> "bool": ...
    assert snap.describe_module(_module(ask=ask))["ask"] == "async () -> bool"


def test_a_public_name_missing_from_all_is_refused():
    @dataclass
    class Thing:
        a: int
    module = _module(Thing=Thing, LIMIT=5)
    module.__all__ = ["Thing"]
    with pytest.raises(snap.SnapshotError, match="LIMIT"):
        snap.describe_module(module)


# The allowed imports

@pytest.mark.parametrize("text, wrong", [
    ("modules: []", "version: 1"), ("version: 2\nmodules: []", "version: 1"), ("version: 1\nmodules: {}", "version: 1"),
    ("version: 1\nmodules: []\nextra: 1", "version: 1"),
    ("version: 1\nmodules:\n- {module: a.b, names: [c]}", "`reason`"),
    ("version: 1\nmodules:\n- {module: a.b, names: [], reason: why}", "needs its names"),
    ("version: 1\nmodules:\n- {module: a.b, names: [c], reason: ' '}", "needs its names"),
    ("version: 1\nmodules:\n- {module: a.b, names: [c, c], reason: why}", "twice"),
    ("version: 1\nmodules:\n- {module: a.b, names: [c], reason: why}\n- {module: a.b, names: [d], reason: why}", "twice"),
])
def test_a_malformed_list_of_imports_is_refused(tmp_path, text, wrong):
    (tmp_path / "allowed_imports.yaml").write_text(text)
    with pytest.raises(snap.SnapshotError, match=wrong):
        snap.allowed_imports(tmp_path / "allowed_imports.yaml")


def test_an_allowed_import_is_listed_by_name(tmp_path):
    (tmp_path / "allowed_imports.yaml").write_text(
        "version: 1\nmodules:\n- {module: a.b, names: [d, c], reason: no hook reads it}")
    assert snap.allowed_imports(tmp_path / "allowed_imports.yaml") == {"a.b": {"c": "allowed", "d": "allowed"}}
