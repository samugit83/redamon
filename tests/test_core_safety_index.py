"""Which tests hold each security rule of the Core plugins, S1 to S20 (tests/fixtures/core_safety_rules.json).

A rule has its tests, or one sentence that says why no test here can hold it. Renaming or deleting one
of those tests fails here, so that a rule is never left without one unnoticed.

And for each way a Core plugin adds to RedAmon (tests/fixtures/core_access.json), the test that its
code does not run once its access has ended, or why the core does not ask.
"""
import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RULES = json.loads((REPO / "tests/fixtures/core_safety_rules.json").read_text(encoding="utf-8"))
ACCESS = json.loads((REPO / "tests/fixtures/core_access.json").read_text(encoding="utf-8"))
TESTS = sorted({node for held in RULES.values() for node in held.get("tests", ())}
               | {node for held in ACCESS.values() for node in held.get("tests", ())})


def has_test(node: str) -> bool:
    file, _, name = node.partition("::")
    path = REPO / file
    if not path.is_file():
        return False
    text = path.read_text(encoding="utf-8")
    if not name:
        return True
    if path.suffix == ".py":
        return re.search(rf"^\s*(async )?def {re.escape(name)}\(", text, re.M) is not None
    return any(f"({quote}{name}{quote}," in text for quote in "'\"`")


def test_every_rule_is_there():
    assert list(RULES) == [f"S{n}" for n in range(1, 21)]


@pytest.mark.parametrize("rule", RULES)
def test_a_rule_has_a_test_or_says_why_it_has_none(rule):
    held = RULES[rule]
    assert held["rule"].endswith(".")
    assert set(held) == {"rule", "tests"} and held["tests"] or set(held) == {"rule", "noTest"} and len(held["noTest"].split()) > 5


@pytest.mark.parametrize("node", TESTS)
def test_the_test_is_there(node):
    assert has_test(node)


def test_every_hook_asks_for_the_plugins_access_or_says_why_it_does_not():
    snapshot = json.loads((REPO / "core_hooks/contract.snapshot.json").read_text(encoding="utf-8"))
    hooks = {key for areas in (snapshot["python"], snapshot["typescript"]) for entries in areas.values() for key in entries
             if re.fullmatch(r"\w+Hooks\.add\w+", key)}
    # The one door that is a file's place, not a call.
    assert set(ACCESS) == hooks | {"a route of the plugin's webapp part"}
    for hook, held in ACCESS.items():
        assert set(held) == {"tests"} and held["tests"] or set(held) == {"why"} and len(held["why"].split()) > 5, hook


def test_one_that_is_gone_is_noticed():
    [file, name] = RULES["S8"]["tests"][0].split("::")
    assert not has_test(f"{file}::{name}_more") and not has_test("tests/gone.py") and not has_test(f"{file}::test_every_method")
