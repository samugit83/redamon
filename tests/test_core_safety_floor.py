"""The safety floor in Python: a manifest's lists only add to it. Its twin in the webapp is compared by
webapp/src/lib/corePlugins/safetyFloor.parity.test.ts."""
import ast
import sys
from pathlib import Path

import pytest

from core_hooks import safety_floor
from core_hooks.safety_floor import (
    CORE_ALWAYS_AVAILABLE, CORE_REMOVAL_REFUSED_WHILE, always_available, removal_refused_while,
)


@pytest.mark.parametrize("declared", [(), ["clean_up"]])
def test_the_floor_holds_whatever_a_manifest_declares(declared):
    assert all(always_available(action, declared) for action in CORE_ALWAYS_AVAILABLE)
    assert set(CORE_REMOVAL_REFUSED_WHILE) <= set(removal_refused_while(declared))


def test_a_manifest_adds_to_the_floor():
    assert always_available("clean_up", ["clean_up"]) and not always_available("clean_up")
    assert removal_refused_while(["tunnel_open", "work_running"]) == ["work_running", "tunnel_open"]


def test_starting_work_is_never_on_the_floor():
    assert not [a for a in CORE_ALWAYS_AVAILABLE if "start" in a or "run" in a or "scan" in a]


def test_it_imports_only_the_standard_library():
    tree = ast.parse(Path(safety_floor.__file__).read_text())
    imported = {(n.module if isinstance(n, ast.ImportFrom) else n.names[0].name).split(".")[0]
                for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))}
    assert imported <= sys.stdlib_module_names
