"""An injection point lead is confirmed only by a skill that owns its class.

Same rule as route exposure's leads (test_route_exposure_lead_owner.py): the
writer lands a lead's CONFIRMS edge only from an owner while the module is on,
since the proof standard is the module's prompt part. The live half is in
test_injection_point_confirm_live.py.

Run: ./agentic/run_tests.sh tests/test_injection_point_lead_owner.py
"""

import ast
import re
from pathlib import Path

import pytest

from orchestrator_helpers import chain_graph_writer as writer
from state import KNOWN_ATTACK_PATHS

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
#: Recon proves these itself, so no skill owns them.
PROVEN_BY_RECON = {"open_redirect", "verbose_error"}


class _Session:
    def __init__(self):
        self.calls = []

    def run(self, query, params=None, **kw):
        self.calls.append((query, params or kw))


def _confirms_call(skill, module):
    session = _Session()
    writer._resolve_finding_bridges(session, "cf-1", [], [], "vulnerability_confirmed", "u", "p",
                                    related_finding_ids=["injection_point_a"], skill=skill,
                                    injection_point_on=module)
    return next((q, p) for q, p in session.calls if "CONFIRMS" in q)


def _classes():
    line = next(ln for ln in (REPO / "graph_db" / "schema_sections.md").read_text().splitlines()
                if ln.startswith("- injection_class (string):"))
    return set(re.findall(r'"([a-z_]+)"', line))


def test_every_lead_class_has_an_owner_and_every_owner_is_a_skill():
    owners = writer.INJECTION_POINT_LEAD_OWNERS
    assert set(owners) == _classes() - PROVEN_BY_RECON
    for injection_class, skills in owners.items():
        assert skills, injection_class
        assert set(skills) <= KNOWN_ATTACK_PATHS, injection_class


@pytest.mark.parametrize("enabled, first", [
    (["sql_injection"], "sql_injection"),
    (["sql_injection", "orm_nosql_injection"], "orm_nosql_injection")])
def test_nosql_leads_have_an_owner_with_and_without_their_own_skill(enabled, first):
    """Off: sql_injection still owns them, or recon's NoSQL leads could never be confirmed.
    On: orm_nosql_injection comes first and sql_injection stays co-owner."""
    owners = writer.INJECTION_POINT_LEAD_OWNERS["nosql_injection"]
    assert owners == ["orm_nosql_injection", "sql_injection"]
    assert [skill for skill in owners if skill in enabled][0] == first
    for skill in enabled:
        _, params = _confirms_call(skill, True)
        assert params["skill"] in params["injection_point_owners"]["nosql_injection"]


def test_the_write_and_its_read_only_twin_apply_the_same_rule():
    rule = ("OR ($injection_point_on\n                       "
            "AND $skill IN coalesce($injection_point_owners[target.injection_class], []))")
    query, params = _confirms_call("ssrf", True)
    assert rule in query and rule in writer.CONFIRMABLE_CYPHER
    assert "coalesce(target.source, '') <> 'injection_point_scan'" in query
    assert params["injection_point_on"] is True
    assert params["injection_point_owners"] is writer.INJECTION_POINT_LEAD_OWNERS

    session = _Session()
    writer._confirmable_count(session, ["injection_point_a"], "u", "p", skill="ssrf", injection_point_on=True)
    (_, twin), = session.calls
    for key in ("skill", "injection_point_on", "injection_point_owners", "route_exposure_on", "lead_owner"):
        assert twin[key] == params[key], key


@pytest.mark.parametrize("module", [None, False])
def test_the_module_switch_is_a_boolean_even_when_unset(module):
    # null OR false is null in Cypher: a lead would then read as unknown, not as refused.
    _, params = _confirms_call(None, module)
    assert params["injection_point_on"] is False
    assert params["skill"] == ""


@pytest.mark.parametrize("func", ["fire_record_finding", "fire_record_exploit_success"])
def test_every_node_hands_the_writer_the_module_switch(func):
    seen = 0
    for path in ("orchestrator_helpers/nodes/think_node.py",
                 "orchestrator_helpers/nodes/fireteam_member_think_node.py"):
        for node in ast.walk(ast.parse((ROOT / path).read_text())):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == func:
                seen += 1
                kw = {k.arg: ast.unparse(k.value) for k in node.keywords}
                assert kw.get("injection_point_on") == "get_setting('INJECTION_POINT_SCAN_ENABLED', False)", \
                    (path, node.lineno)
    assert seen == 4


def test_no_function_takes_one_switch_without_the_other():
    """A place left out is a lead that can never be confirmed."""
    tree = ast.parse((ROOT / "orchestrator_helpers" / "chain_graph_writer.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = {a.arg for a in node.args.args + node.args.kwonlyargs}
            assert ("route_exposure_on" in args) == ("injection_point_on" in args), node.name
        elif isinstance(node, ast.Call):
            kws = {k.arg for k in node.keywords}
            assert ("route_exposure_on" in kws) == ("injection_point_on" in kws), node.lineno
