"""White-box coverage ledger: recomputed from the trace, never from chain findings for code-only
claims; the paralysis counter; seeding."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel_fakes import FLASK_APP, bound, build_snapshot, tmp, workspace  # noqa: E402
from code_intel import ledger, prompting  # noqa: E402

ROUTES = [
    {"id": "GET /preview", "method": "GET", "path": "/preview", "file": "app.py", "line": 10, "auth": "none seen"},
    {"id": "GET /api/items/:id", "method": "GET", "path": "/api/items/:id", "file": "app.py", "line": 30, "auth": "none seen"},
]


def step(tool, it, args=None, out="", success=True):
    return {"tool_name": tool, "iteration": it, "tool_args": args or {}, "tool_output": out, "success": success}


def test_norm_class_and_entry():
    assert ledger.norm_class("SQL Injection") == "sqli"
    assert ledger.norm_class("Server-Side Request Forgery") == "ssrf"
    assert ledger.norm_class("IDOR") == "authz"
    assert ledger.norm_entry("get https://h.test/api/items/5?x=1") == "GET /api/items/5"
    assert ledger.match_route(ROUTES, "GET", "/api/items/42") == "GET /api/items/:id"


def test_trace_drives_the_rows_and_live_outcomes_win():
    state = {"execution_trace": [
        step("code_analyst", 1, {"entrypoint": "GET /preview", "vuln_class": "ssrf"},
             "[code_analyst] intent=explain_defense verdict=vulnerable confidence=high citations=2/2"),
        step("code_analyst", 2, {"entrypoint": "GET /api/items/7", "vuln_class": "IDOR"},
             "[code_analyst] intent=authz_check verdict=safe confidence=medium"),
        step("execute_curl", 3, {"args": "-s http://t/preview?url=..."}),
        step("code_coverage", 4, {"entrypoint": "GET /api/items/7", "vuln_class": "authz", "status": "live_refuted"},
             "[code_coverage] recorded"),
        step("code_analyst", 5, {"entrypoint": "GET /api/items/7", "vuln_class": "authz"},
             "[code_analyst] intent=authz_check verdict=vulnerable confidence=low"),
    ]}
    led = ledger.compute(state, ROUTES)
    rows = led.rows
    assert rows["GET /preview::ssrf"]["status"] == "code_suspect"
    # A later code verdict never overwrites a live outcome.
    assert rows["GET /api/items/7::authz"]["status"] == "live_refuted"
    assert led.live_probes == 1 and led.code_calls_since_live == 2 and led.analyst_calls == 3


def test_chain_findings_confirm_by_route_and_class():
    state = {"execution_trace": [], "chain_findings_memory": [
        {"finding_type": "vulnerability_confirmed", "url": "http://t.test/preview?url=x", "http_method": "GET",
         "weakness": "ssrf", "title": "SSRF to metadata", "step_iteration": 6},
        {"finding_type": "service_identified", "url": "http://t.test/api/items/1", "weakness": "sqli"},
    ]}
    rows = ledger.compute(state, ROUTES).rows
    assert rows["GET /preview::ssrf"]["status"] == "live_confirmed"
    assert "GET /api/items/:id::sqli" not in rows


def test_the_paralysis_nudge_needs_a_live_probe_or_a_long_opening():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            reading = {"execution_trace": [step("code_grep", i) for i in range(1, 6)]}
            assert "code calls since" not in prompting.suffix(reading, code_tools_offered=True)
            after_probe = {"execution_trace": [step("execute_curl", 1)] + [step("code_read", i) for i in range(2, 6)]}
            assert "4 code calls since your last live probe" in prompting.suffix(after_probe, code_tools_offered=True)
            assert "code calls since" not in prompting.suffix(after_probe, code_tools_offered=False)
            long_open = {"execution_trace": [step("code_read", i) for i in range(1, 9)]}
            assert "8 code calls since" in prompting.suffix(long_open, code_tools_offered=True)


def test_a_divergence_nudges_until_explained():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        div = step("code_coverage", 2, {"entrypoint": "GET /preview", "vuln_class": "ssrf", "status": "divergent"},
                   "[code_coverage] recorded")
        with bound(snap):
            assert "DIVERGENCE on GET /preview (ssrf)" in prompting.suffix({"execution_trace": [div]}, code_tools_offered=True)
            explained = {"execution_trace": [div, step("code_analyst", 3, {"intent": "explain_divergence"},
                                                       "[code_analyst] intent=explain_divergence verdict=n/a confidence=low")]}
            assert "DIVERGENCE" not in prompting.suffix(explained, code_tools_offered=True)


def test_seeding_runs_once_per_snapshot_and_merges_todos():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            own = {"description": "my own task", "status": "pending"}
            up = prompting.seed_updates({"todo_list": [own], "execution_trace": []}, "find the SQL injection")
            assert up["wb_seeded_for"] == snap.snapshot_id and up["todo_list"][0] == own
            seeds = up["wb_seeds"]
            assert seeds and seeds[0]["vuln_class"] == "sqli"  # the objective ranks its class first
            assert {s["entrypoint"] for s in seeds} >= {"GET /preview", "GET /api/search"}
            assert any("White-box check: sqli on GET /api/search" == t["description"] for t in up["todo_list"])
            assert "wb_upgraded_at" not in up
            assert prompting.seed_updates({**up}, "") is None
            mid = prompting.seed_updates({"todo_list": [], "execution_trace": [{"tool_name": "execute_curl"}],
                                          "current_iteration": 7})
            assert mid["wb_upgraded_at"] == 7
