"""A Core plugin can only add: no hook replaces, removes or switches off a check of the core.

Read from the snapshot, which test_core_hooks_snapshot.py holds equal to the code, so both halves of
the contract are covered and a new hook is too.
"""
import json
import re
from pathlib import Path

import pytest

SNAPSHOT = json.loads((Path(__file__).resolve().parents[1] / "core_hooks/contract.snapshot.json").read_text(encoding="utf-8"))
MEMBERS = {(half, member): declared for half in ("python", "typescript") for area in SNAPSHOT[half].values()
           for member, declared in area.items() if re.fullmatch(r"\w+Hooks\.\w+", member)}
METHODS = {name for name, declared in MEMBERS.items() if "()" in declared}


def test_it_sees_both_halves():
    assert {("python", "AgentHooks.add_tool"), ("typescript", "WebappHooks.addSlotEntry")} <= METHODS


@pytest.mark.parametrize("half, method", sorted(METHODS))
def test_every_method_of_a_hooks_object_adds(half, method):
    assert re.fullmatch(r"\w+\.(add_[a-z_]+|add[A-Z]\w*)", method)


@pytest.mark.parametrize("half, member", sorted(set(MEMBERS) - METHODS))
def test_what_was_added_can_only_be_read(half, member):
    declared = MEMBERS[half, member]
    assert declared.startswith("property -> tuple[" if half == "python" else "readonly ") or declared == "string"
