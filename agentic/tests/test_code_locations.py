"""Code locations on white-box chain findings (code_intel/locations.py) and their path to the graph.

What this pins:
- the parser reshapes whatever the model wrote (dicts, `file:line` strings) and drops any
  evidence basis it claimed;
- the think nodes keep only locations the bound snapshot holds, at a line the file has;
- black-box (no snapshot): no location and no basis, so the ChainFinding is written exactly as before;
- a step that ran only code tools is basis "code": it confirms no recon finding and proves nothing;
- the agent's Vulnerability unions the locations and never lowers "both";
- the coverage ledger never counts a code-only finding as live_confirmed.

Run: ./agentic/run_tests.sh tests/test_code_locations.py
"""
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel_fakes import FLASK_APP, bound, build_snapshot, tmp, workspace  # noqa: E402
from code_intel import ledger, locations  # noqa: E402
from graph_db import agent_vulnerability as av  # noqa: E402
import orchestrator_helpers.chain_graph_writer as cg  # noqa: E402
from orchestrator_helpers.parsing import _normalize_chain_findings  # noqa: E402
from state import ChainFindingExtract, format_chain_context  # noqa: E402

# app.py of FLASK_APP: line 18 is the /api/search route, 22 its f-string SQL; 27 lines in all.
SINK = "app.py:21 (sink search)"


def test_coerce_takes_dicts_and_strings_and_drops_garbage():
    got = locations.coerce([
        {"file": "./app.py", "line": "21", "role": "Sink", "symbol": "search"},
        {"path": "app.py", "start_line": 18, "end_line": 21, "role": "root cause"},
        "app.py#L6-8 blocked",
        "app.py line 12",
        "lib/db.py:40 (missing_check)",
        {"file": "app.py"},                      # no line
        {"file": "app.py", "line": 0},           # not a line
        "no location here",
        42, None,
        {"file": "app.py", "line": 21, "role": "sink", "symbol": "search"},   # duplicate
    ])
    assert got == ["app.py:21 (sink search)", "app.py:18-21 (root_cause)", "app.py:6-8 (related blocked)",
                   "app.py:12", "lib/db.py:40 (missing_check)"]
    assert locations.coerce("app.py:3") == ["app.py:3"]
    assert locations.coerce({"file": "a.py", "line": 1, "role": "made_up", "symbol": "x; rm -rf"}) == ["a.py:1 (related)"]
    assert len(locations.coerce([f"f{i}.py:1" for i in range(20)])) == locations.MAX_PER_FINDING


def test_a_stored_location_parses_back_into_its_parts():
    assert locations.parse_location("src/app server.py:18-21 (sink run_query)") == {
        "path": "src/app server.py", "start": 18, "end": 21, "role": "sink", "symbol": "run_query"}
    assert locations.parse_location("app.py:7") == {"path": "app.py", "start": 7, "end": None, "role": "", "symbol": ""}
    assert locations.parse_location("app.py") is None


def test_the_parser_reshapes_locations_and_drops_a_claimed_basis():
    analysis = {"chain_findings": [{"finding_type": "vulnerability_confirmed", "title": "SQLi",
                                    "code_locations": [{"file": "app.py", "line": 21, "role": "sink"}, "junk"],
                                    "evidence_basis": "both"},
                                   {"finding_type": "custom", "title": "no code"}]}
    _normalize_chain_findings(analysis)
    first, second = analysis["chain_findings"]
    assert first["code_locations"] == ["app.py:21 (sink)"]
    assert "evidence_basis" not in first
    assert "code_locations" not in second
    cf = ChainFindingExtract(**first)
    assert (cf.code_locations, cf.evidence_basis) == (["app.py:21 (sink)"], "")


def _findings(*locs):
    return [ChainFindingExtract(finding_type="vulnerability_confirmed", title="SQLi in q", weakness="sqli",
                                url="http://app.test/api/search", code_locations=list(locs))]


def test_only_locations_the_snapshot_holds_are_kept():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        fs = _findings(SINK, "app.py:18-400 (root_cause)", "app.py:999", "nope.py:1", "../../etc/passwd:1",
                       "/app.py:5", "node_modules/x/index.js:1")
        with bound(snap):
            locations.apply(fs, ["execute_curl"])
        assert fs[0].code_locations == [SINK, "app.py:18-27 (root_cause)", "app.py:5"]
        assert fs[0].evidence_basis == "both"


def test_a_live_step_without_a_verified_location_is_basis_live():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        fs = _findings("ghost.py:3")
        with bound(snap):
            locations.apply(fs, ["execute_curl"])
        assert (fs[0].code_locations, fs[0].evidence_basis) == ([], "live")


def test_black_box_keeps_no_location_and_no_basis():
    fs = _findings(SINK)
    locations.apply(fs, ["execute_curl"])
    assert (fs[0].code_locations, fs[0].evidence_basis) == ([], "")
    assert locations.for_exploit(fs, {"exploit_success"}, "sqli") == {"code_locations": [], "evidence_basis": ""}


def test_a_step_of_code_tools_only_is_basis_code():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        fs = _findings(SINK)
        with bound(snap):
            locations.apply(fs, ["code_analyst", "code_read"])
            assert fs[0].evidence_basis == "code"
            mixed = _findings(SINK)
            locations.apply(mixed, ["code_read", "execute_curl"])
            assert mixed[0].evidence_basis == "both"
    assert not locations.code_only([])


def test_the_exploit_success_takes_the_locations_of_the_findings_it_stands_for():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        fs = [ChainFindingExtract(finding_type="exploit_success", title="dumped", code_locations=[SINK]),
              ChainFindingExtract(finding_type="vulnerability_confirmed", title="x", weakness="ssrf",
                                  code_locations=["app.py:16 (sink preview)"])]
        with bound(snap):
            locations.apply(fs, ["execute_curl"])
            assert locations.for_exploit(fs, {"exploit_success"}, "sqli", ["execute_curl"]) == {
                "code_locations": [SINK], "evidence_basis": "both"}
            fs[0].code_locations = []
            assert locations.for_exploit(fs, {"exploit_success"}, "ssrf", ["execute_curl"]) == {
                "code_locations": ["app.py:16 (sink preview)"], "evidence_basis": "both"}
            assert locations.for_exploit(fs, {"exploit_success"}, "", ["execute_curl"])["evidence_basis"] == "live"


def _analyst_step(entrypoint, verdict="vulnerable", citations=None):
    from code_intel import analyst
    locs = citations if citations is not None else [
        analyst.CodeLocation(file="app.py", start_line=18, end_line=19, role="entrypoint", symbol="search", verified=True),
        analyst.CodeLocation(file="app.py", start_line=22, role="sink", symbol="search", verified=True),
        analyst.CodeLocation(file="ghost.py", start_line=3, role="guard", verified=False),
    ]
    run = analyst.AnalystRun(answer=analyst.AnalystAnswer(intent="trace_flow", verdict=verdict, confidence="high",
                                                          code_locations=locs))
    return {"tool_name": "code_analyst", "tool_args": {"intent": "trace_flow", "entrypoint": entrypoint,
                                                       "vuln_class": "sqli"},
            "tool_output": analyst.render(run), "iteration": 2}


def test_a_finding_without_locations_takes_the_analyst_s_verified_citations_for_its_route():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        trace = [_analyst_step("GET /preview"), _analyst_step("GET /api/search"),
                 {"tool_name": "execute_curl", "tool_args": {"args": "x"}, "tool_output": "HTTP/1.1 200 OK"}]
        fs = [ChainFindingExtract(finding_type="vulnerability_confirmed", title="SQLi", weakness="sqli",
                                  url="http://app.test:8080/api/search?q=x")]
        with bound(snap):
            locations.apply(fs, ["execute_curl"], trace)
        assert fs[0].code_locations == ["app.py:18-19 (related search)", "app.py:22 (sink search)"]
        assert fs[0].evidence_basis == "both"


def test_the_fallback_keeps_the_model_s_own_locations_and_skips_safe_or_other_routes():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            own = _findings("app.py:12 (source preview)")
            own[0].url = "http://app.test/api/search"
            locations.apply(own, ["execute_curl"], [_analyst_step("GET /api/search")])
            assert own[0].code_locations == ["app.py:12 (source preview)"]
            for trace in ([_analyst_step("GET /api/search", verdict="safe")], [_analyst_step("GET /admin/export")],
                          [{"tool_name": "code_analyst", "tool_args": {"entrypoint": "GET /api/search"},
                            "tool_output": "[code_analyst] intent=trace_flow verdict=vulnerable ... no fence"}]):
                fs = [ChainFindingExtract(finding_type="vulnerability_confirmed", title="x",
                                          url="http://app.test/api/search")]
                locations.apply(fs, ["execute_curl"], trace)
                assert (fs[0].code_locations, fs[0].evidence_basis) == ([], "live")
    fs = [ChainFindingExtract(finding_type="vulnerability_confirmed", title="x", url="http://app.test/api/search")]
    locations.apply(fs, ["execute_curl"], [_analyst_step("GET /api/search")])
    assert (fs[0].code_locations, fs[0].evidence_basis) == ([], ""), "black-box: never"


# --------------------------------------------------------------------------- the writer


class _Result:
    def __init__(self, record):
        self._record = record

    def single(self):
        return self._record


class _Session:
    def __init__(self):
        self.ran, self.executed = [], []

    def run(self, cypher, params=None, **kw):
        self.ran.append((cypher, params if params is not None else kw))
        if "RETURN f.finding_id AS fid LIMIT 1" in cypher:      # the exploit success's duplicate check
            return _Result(None)
        if "RETURN f.finding_id AS fid" in cypher:
            return _Result({"fid": "cf"})
        if "CONFIRMS" in cypher:
            return _Result({"confirmed": 0})
        return _Result(None)

    def execute_write(self, fn, *args):
        self.executed.append((fn, args))
        return av.PromotionResult(av.PROMOTED, "agent-0", av.ANCHOR_EXACT, True, False)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _write_finding(**kw):
    base = dict(finding_id="cf-1", chain_id="chain-1", step_id="step-1", user_id="owner-1", project_id="p-1",
                finding_type="vulnerability_confirmed", severity="high", title="SQLi in q", description="",
                evidence="boolean differential", confidence=90, phase="exploitation", iteration=3,
                related_cves=[], related_ips=[], related_finding_ids=["vuln-1"], skill="sql_injection",
                weakness="sqli", url="https://app.example.test/api/search", http_method="GET", parameter="q",
                port=443, cwe_ids=["CWE-89"], step_success=True, promote=True)
    base.update(kw)
    session = _Session()
    with mock.patch.object(cg, "_get_driver"), mock.patch.object(cg, "_session", return_value=session), \
            mock.patch.object(cg, "_chain_held_elsewhere", return_value=False):
        cg._write_finding("bolt://unused", "neo4j", "pw", **base)
    return session


def test_a_black_box_finding_is_written_with_no_code_property():
    session = _write_finding()
    (cypher, params), = [r for r in session.ran if "CREATE (f:ChainFinding" in r[0]]
    assert params["code_props"] == {}
    (_fn, (_u, _p, sighting)), = session.executed
    assert (sighting.code_locations, sighting.evidence_basis) == ((), "")


def test_a_white_box_finding_carries_its_locations_to_the_node_and_the_sighting():
    session = _write_finding(code_locations=[SINK], evidence_basis="both")
    (_c, params), = [r for r in session.ran if "CREATE (f:ChainFinding" in r[0]]
    assert params["code_props"] == {"code_locations": [SINK], "evidence_basis": "both"}
    assert any("CONFIRMS" in c for c, _ in session.ran)
    (_fn, (_u, _p, sighting)), = session.executed
    assert (sighting.code_locations, sighting.evidence_basis) == ((SINK,), "both")


def test_a_code_only_finding_confirms_no_recon_finding():
    session = _write_finding(code_locations=[SINK], evidence_basis="code")
    assert not [c for c, _ in session.ran if "CONFIRMS" in c]


def test_the_exploit_success_node_carries_the_locations():
    session = _Session()
    with mock.patch.object(cg, "_get_driver"), mock.patch.object(cg, "_session", return_value=session), \
            mock.patch.object(cg, "_chain_held_elsewhere", return_value=False):
        cg._write_exploit_success(
            "bolt://unused", "neo4j", "pw", chain_id="chain-1", step_id="step-1", user_id="owner-1",
            project_id="p-1", attack_type="sqli", target_ip="192.0.2.10", target_port=443, cve_ids=[],
            metasploit_module=None, payload=None, session_id=None, username=None, password_found=None,
            evidence="rows dumped", execution_trace=[], iteration=3, url="https://app.example.test/api/search",
            weakness="sqli", promote=True, code_locations=[SINK], evidence_basis="both")
    (_c, params), = [r for r in session.ran if "CREATE (f:ChainFinding $props)" in r[0]]
    assert (params["props"]["code_locations"], params["props"]["evidence_basis"]) == ([SINK], "both")
    (_fn, (_u, _p, sighting)), = session.executed
    assert sighting.code_locations == (SINK,)


# --------------------------------------------------------------------------- the agent's Vulnerability

FOUND = av.Anchor("eid-1", "BaseURL", None, None, av.ANCHOR_EXACT)


def _sighting(**kw):
    base = dict(finding_type="vulnerability_confirmed", severity="high", confidence=90, weakness="sqli",
                url="https://app.example.test/api/search", http_method="GET", parameter="q", step_success=True)
    base.update(kw)
    return av.Sighting(**base)


def test_the_vulnerability_unions_locations_and_never_lowers_both():
    stored = {"agent_observations": 1, "agent_code_locations": ["app.py:21 (sink search)"],
              "agent_evidence_basis": "both"}
    plan = av.plan_write(stored, [], _sighting(code_locations=("app.py:18 (root_cause)", "bad"),
                                               evidence_basis="live"), False, FOUND)
    assert plan.code_locations == ["app.py:21 (sink search)", "app.py:18 (root_cause)"]
    assert plan.evidence_basis == "both"
    full = [f"f{i}.py:1" for i in range(10)]
    assert av.plan_write({"agent_observations": 1, "agent_code_locations": full}, [],
                         _sighting(code_locations=("z.py:1",)), False, FOUND).code_locations == full


def test_a_black_box_sighting_leaves_both_properties_as_they_are():
    assert av.plan_write({}, [], _sighting(), False, FOUND).code_locations is None
    assert av.plan_write({}, [], _sighting(), False, FOUND).evidence_basis is None
    kept = av.plan_write({"agent_observations": 2, "agent_code_locations": [SINK], "agent_evidence_basis": "both"},
                         [], _sighting(), False, FOUND)
    assert (kept.code_locations, kept.evidence_basis) == ([SINK], "both")


def test_the_basis_merge():
    assert av.merge_evidence_basis(None, "code") == "code"
    assert av.merge_evidence_basis("code", "live") == "live"
    assert av.merge_evidence_basis("live", "code") == "live"
    assert av.merge_evidence_basis("live", "both") == "both"
    assert av.merge_evidence_basis("both", "code") == "both"
    assert av.merge_evidence_basis("weird", "") is None


class _Tx:
    def __init__(self):
        self.writes = []

    def run(self, query, **params):
        if query == av.GUARD_QUERY:
            return _TxResult([{"ok": 1}])
        if query == av.MERGE_QUERY:
            return _TxResult([{"props": {}, "parents": []}])
        if query == av.WRITE_QUERY:
            self.writes.append(params)
        if query == av.ATTACH_PARENT_QUERY:
            return _TxResult([{"attached": 1}])
        return _TxResult([])


class _TxResult(list):
    def single(self):
        return self[0] if self else None


def test_a_code_only_sighting_proves_nothing():
    for basis, proven in (("code", False), ("both", True), ("", True)):
        tx = _Tx()
        sighting = _sighting(finding_type="exploit_success", step_success=True, evidence_basis=basis,
                             code_locations=(SINK,) if basis else (), chain_id="chain-1", finding_id="cf-1")
        with mock.patch.object(av, "resolve_anchor", return_value=FOUND):
            result = av.promote(tx, "owner-1", "p-1", sighting)
        assert result.proven is proven, basis
        assert tx.writes[0]["agent_proven"] is proven
        assert tx.writes[0]["code_locations"] == ([SINK] if basis else None)


def test_both_properties_are_declared():
    assert {"agent_code_locations", "agent_evidence_basis"} <= av.NODE_PROPERTIES
    assert "v.agent_code_locations = $code_locations" in av.WRITE_QUERY


# --------------------------------------------------------------------------- ledger and chain context


def test_a_code_only_finding_is_never_live_confirmed_and_a_live_one_keeps_its_code_ref():
    routes = [{"id": "GET /api/search", "method": "GET", "path": "/api/search"}]
    finding = {"finding_type": "vulnerability_confirmed", "url": "http://t.test/api/search", "http_method": "GET",
               "weakness": "sqli", "title": "SQLi", "step_iteration": 4}
    rows = ledger.compute({"chain_findings_memory": [dict(finding, evidence_basis="code")]}, routes).rows
    assert not any(r["status"] == "live_confirmed" for r in rows.values())
    rows = ledger.compute({"chain_findings_memory": [dict(finding, evidence_basis="both", code_locations=[SINK])]},
                          routes).rows
    (row,) = [r for r in rows.values() if r["status"] == "live_confirmed"]
    assert row["code_ref"] == SINK


def test_the_chain_context_shows_locations_only_when_present():
    plain = {"finding_type": "vulnerability_confirmed", "severity": "high", "title": "SQLi", "step_iteration": 2}
    black = format_chain_context([dict(plain)], [], [], [])
    assert black == format_chain_context([dict(plain, code_locations=[], evidence_basis="")], [], [], [])
    assert "Code:" not in black and "Basis:" not in black
    white = format_chain_context([dict(plain, code_locations=[SINK], evidence_basis="code")], [], [], [])
    assert SINK in white and "UNTRUSTED_SOURCE_CODE" in white
    assert "Basis: code only, not tested live" in white


# --------------------------------------------------------------------------- graph reads


def test_a_run_without_a_snapshot_never_reads_code_locations_from_the_graph():
    assert locations.graph_props_hidden()
    assert locations.graph_props_named("MATCH (v) RETURN v.agent_code_locations AS c, v.name") == ["agent_code_locations"]
    assert locations.graph_props_named("MATCH (f:ChainFinding) RETURN f.evidence_basis") == ["evidence_basis"]
    assert locations.graph_props_named("MATCH (v) RETURN v.my_code_locations_x") == []
    rows = [{"v": {"name": "SQLi", "agent_code_locations": [SINK], "agent_evidence_basis": "both"}},
            {"f": {"code_locations": [SINK], "evidence_basis": "both", "title": "x"}}]
    assert locations.strip_graph_props(rows) == [{"v": {"name": "SQLi"}}, {"f": {"title": "x"}}]
    with tmp() as d, workspace(d):
        with bound(build_snapshot(d, FLASK_APP)):
            assert not locations.graph_props_hidden()


def test_query_graph_refuses_and_strips_them_without_a_snapshot():
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "tools.py").read_text(encoding="utf-8")
    body = src[src.index("async def query_graph("):][:9000]
    assert "_code_locations.graph_props_named(filtered_cypher) if _code_hidden" in body
    assert "result = _code_locations.strip_graph_props(result)" in body
    assert body.index("graph_props_named") < body.index("run_neo4j_read(")
