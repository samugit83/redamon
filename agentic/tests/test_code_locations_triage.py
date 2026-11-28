"""White-box code locations on the Priority Board and in CypherFix.

What this pins:
- the triage facts select the agent finding's code locations and evidence basis;
- the evidence bundle gains its two lines only when a white-box session left them, so a
  black-box finding's bundle, and the hash its review is valid against, never change;
- the legacy (v3.1) bundle never carries them;
- a fix item collects its members' locations, and the CodeFix prompt starts from them;
  without any, the prompt is byte-identical to what it was;
- the board's agent block returns them.

Run: ./agentic/run_tests.sh tests/test_code_locations_triage.py
"""
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cypherfix_codefix.prompts.system import build_codefix_system_prompt  # noqa: E402
from cypherfix_codefix.state import CodeFixSettings  # noqa: E402
from cypherfix_triage import evidence, fact_queries, remediation  # noqa: E402

SINK = "app/db.py:21 (sink search)"
ROOT = "app/routes.py:18-20 (root_cause handler)"


def agent_row(**extra):
    row = {"source": "agent", "label": "Vulnerability", "name": "SQL injection in q", "category": "sqli",
           "matched_at": "https://app.example.test/api/search", "agent_http_method": "GET",
           "agent_parameter": "q", "agent_finding_type": "vulnerability_confirmed", "agent_confidence": 82,
           "agent_proven": False, "cve_ids": [], "cwe_ids": ["CWE-89"], "evidence": "a quote breaks the query"}
    row.update(extra)
    return row


def test_the_facts_select_both_properties():
    text = Path(fact_queries.__file__).read_text(encoding="utf-8")
    assert "v.agent_code_locations AS agent_code_locations" in text
    assert "v.agent_evidence_basis AS agent_evidence_basis" in text


def test_a_black_box_finding_s_bundle_and_hash_are_unchanged():
    plain = evidence.build_bundle(agent_row())
    assert "Root cause in code" not in plain and "Evidence basis" not in plain
    assert evidence.build_bundle(agent_row(agent_code_locations=[], agent_evidence_basis=None)) == plain
    assert evidence.bundle_hash(evidence.build_bundle(agent_row(agent_code_locations=None))) == evidence.bundle_hash(plain)


def test_a_white_box_finding_s_bundle_names_the_code_in_a_stable_order():
    text = evidence.build_bundle(agent_row(agent_code_locations=[SINK, ROOT], agent_evidence_basis="both"))
    assert f"Root cause in code: {SINK}, {ROOT}\n" in text
    assert "Evidence basis: tested live, and the attached source code shows where\n" in text
    same = evidence.build_bundle(agent_row(agent_code_locations=[ROOT, SINK], agent_evidence_basis="both"))
    assert same == text, "the order the sightings listed them in never changes the hash"
    code = evidence.build_bundle(agent_row(agent_evidence_basis="code"))
    assert "Evidence basis: source code only, never tested live\n" in code


def test_the_legacy_bundle_never_carries_them():
    row = agent_row(agent_code_locations=[SINK], agent_evidence_basis="both")
    assert evidence.build_bundle_legacy(row) == evidence.build_bundle_legacy(agent_row())


def _group(rows):
    return {"key": "agent:sqli:/api/search:q", "score": 50.0,
            "members": [{"id": f"agent-{i}", "host": "app.example.test", "severity": "high", "_row": row}
                        for i, row in enumerate(rows)],
            "live_members": []}


def test_a_fix_item_collects_its_members_locations_once_in_member_order():
    rows = [agent_row(agent_code_locations=[SINK]), agent_row(agent_code_locations=[ROOT, SINK]),
            {"source": "nuclei"}]
    rem = remediation.build_remediation(_group(rows), 1, "run", "acme/app", "main")
    assert rem["codeLocations"] == [SINK, ROOT]
    assert remediation.build_remediation(_group([{"source": "nuclei"}]), 1, "run", "", "main")["codeLocations"] == []
    many = [agent_row(agent_code_locations=[f"f{i}.py:1"]) for i in range(30)]
    assert len(remediation.code_locations_of([m for m in many])) == remediation.MAX_CODE_LOCATIONS


REMEDIATION = {"title": "SQL injection in the search handler", "remediationType": "code_fix",
               "severity": "high", "description": "The handler formats input into a query.",
               "solution": "Use a parameterised query.", "evidence": "A quote breaks the query.",
               "cveIds": [], "affectedAssets": ["app.example.test"]}


def _prompt(remediation_row):
    text = build_codefix_system_prompt(remediation_row, "app/\nREADME.md",
                                       CodeFixSettings(github_repo="acme/app", default_branch="main"))
    return re.sub(r"( id=)[0-9a-f]{16}(>>>)", r"\1N\2", text)   # fence nonces differ per call


def test_the_codefix_prompt_starts_from_the_locations_and_is_unchanged_without_them():
    plain = _prompt(REMEDIATION)
    assert _prompt(dict(REMEDIATION, codeLocations=[])) == plain
    assert "Code Locations" not in plain
    text = _prompt(dict(REMEDIATION, codeLocations=[SINK, ROOT]))
    assert "Code Locations" in text and "Start your investigation here" in text
    assert f"  - {SINK}" in text and "UNTRUSTED_CODE_LOCATIONS" in text
    assert text.index("Code Locations") > text.index("Evidence:") and text.index("Code Locations") < text.index("# Repository Structure")


def test_the_board_s_agent_block_returns_them():
    from graph_db.mixins.recon.triage_mixin import TriageMixin
    query = TriageMixin._AGENT_DETAIL
    assert "coalesce(n.agent_code_locations, []) AS code_locations" in " ".join(query.split())
    assert "n.agent_evidence_basis AS evidence_basis" in " ".join(query.split())
