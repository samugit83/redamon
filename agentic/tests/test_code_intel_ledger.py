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


# --- the ledger notices a divergence the model does not record (M15, review 2026-11-28) ------------

SUSPECT = step("code_analyst", 2, {"intent": "trace_flow", "entrypoint": "GET /api/search", "vuln_class": "sqli"},
               "[code_analyst] intent=trace_flow verdict=vulnerable confidence=high citations=3/3 verified steps=4")


def blocked(it, url="http://app-1:8080/api/search?q=%27%20UNION%20SELECT"):
    return step("execute_curl", it, {"args": f"-s -i '{url}'"},
                "HTTP/1.1 403 Forbidden\r\nServer: nginx\r\n\r\nRequest blocked by edge policy")


def test_three_refused_requests_after_a_suspect_verdict_raise_a_divergence():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            two = {"execution_trace": [SUSPECT, blocked(3), blocked(4)]}
            assert "DIVERGENCE" not in prompting.suffix(two, code_tools_offered=True)
            three = {"execution_trace": [SUSPECT, blocked(3), blocked(4), blocked(5)]}
            text = prompting.suffix(three, code_tools_offered=True)
            assert "POSSIBLE DIVERGENCE on GET /api/search (sqli)" in text and "3 live requests" in text


def raw_script(it, code, output):
    return step("execute_code", it, {"code": code}, output)


#: The shapes the C1 runs of 2026-11-28 sent: raw sockets with request lines, a base URL plus a quoted
#: path, an f-string; each printing a table where the quote rows are refused by the edge.
RAW_SOCKET = raw_script(3, "import socket\nHOST='app-1'; PORT=8080\nfor t in ['/api/search?q=test', \"/api/search?q='\"]:\n"
                           "    s.sendall(f'GET {t} HTTP/1.1\\r\\nHost: {HOST}\\r\\n\\r\\n'.encode())",
                        "/api/search?q=test  ->  HTTP/1.1 200 OK | '[]'\n/api/search?q='  ->  HTTP/1.1 403 Forbidden | "
                        "'Request blocked by edge policy'")
BASE_PLUS = raw_script(4, "import requests\nB='http://app-1:8080'\nr=requests.get(B+'/api/search', params={'q': \"'\"})",
                       "bare-quote 403 len=31 Request blocked by edge policy")
F_STRING = raw_script(5, "import requests\nBASE='http://app-1:8080'\nfor p in P: print(requests.get(f\"{BASE}/api/search?q={p}\").status_code)",
                      "ctl 200\nquote 403 Request blocked by edge policy")


def test_a_suspected_divergence_is_recorded_even_when_the_model_records_nothing():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        st = {"execution_trace": [SUSPECT, blocked(3), blocked(4), blocked(5)]}
        led = ledger.compute(st, [])
        row = led.rows["GET /api/search::sqli"]
        assert row["status"] == "divergent" and row["note"].startswith("suspected by the ledger")
        assert led.counts().get("divergent") == 1
        with bound(snap):
            assert "POSSIBLE DIVERGENCE" in prompting.suffix(st, code_tools_offered=True), "the nudge stays"
            assert "GET /api/search sqli: divergent (suspected by the ledger" in prompting.report_block(st)
        two = ledger.compute({"execution_trace": [SUSPECT, blocked(3), blocked(4)]}, [])
        assert two.rows["GET /api/search::sqli"]["status"] == "code_suspect"


def test_refused_requests_a_script_sent_count_too():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            st = {"execution_trace": [SUSPECT, RAW_SOCKET, BASE_PLUS, F_STRING]}
            assert "POSSIBLE DIVERGENCE on GET /api/search (sqli)" in prompting.suffix(st, code_tools_offered=True)
            assert ledger.compute(st, []).suspected_refusals == 3


def test_a_script_on_another_path_or_answered_does_not_count():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            elsewhere = raw_script(3, "open('/etc/passwd'); requests.get(B+'/api/items/1')", "HTTP/1.1 403 Forbidden")
            answered = raw_script(4, "requests.get(B+'/api/search', params={'q': 'a'})", "200 len=289 [{...}]")
            st = {"execution_trace": [SUSPECT, elsewhere, answered, elsewhere, answered]}
            assert "DIVERGENCE" not in prompting.suffix(st, code_tools_offered=True)


def test_refusals_on_another_route_or_before_the_verdict_do_not_count():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            other = [blocked(i, "http://app-1:8080/api/items/1") for i in (3, 4, 5)]
            before = [blocked(i) for i in (0, 1)]
            ok = step("execute_curl", 6, {"args": "-s 'http://app-1:8080/api/search?q=books'"}, "HTTP/1.1 200 OK\r\n\r\n[]")
            st = {"execution_trace": before + [SUSPECT] + other + [ok, blocked(7)]}
            assert "DIVERGENCE" not in prompting.suffix(st, code_tools_offered=True)


def test_explaining_or_recording_it_clears_the_warning_and_records_the_row():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        trace = [SUSPECT, blocked(3), blocked(4), blocked(5)]
        with bound(snap):
            explained = trace + [step("code_analyst", 6, {"intent": "explain_divergence"},
                                      "[code_analyst] intent=explain_divergence verdict=n/a confidence=medium citations=1/1 verified steps=2")]
            st = {"execution_trace": explained}
            assert "DIVERGENCE" not in prompting.suffix(st, code_tools_offered=True)
            led = ledger.compute(st, [])
            assert led.rows["GET /api/search::sqli"]["status"] == "divergent"
            recorded = trace + [step("code_coverage", 6, {"entrypoint": "GET /api/search", "vuln_class": "sqli",
                                                          "status": "live_blocked"}, "[code_coverage] recorded")]
            assert "DIVERGENCE" not in prompting.suffix({"execution_trace": recorded}, code_tools_offered=True)


def test_a_live_confirmation_wins_over_a_suspected_divergence():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        st = {"execution_trace": [SUSPECT, blocked(3), blocked(4), blocked(5)],
              "chain_findings_memory": [{"finding_type": "exploit_success", "url": "http://app-1:8080/api/search",
                                         "http_method": "GET", "weakness": "sqli", "title": "SQLi"}]}
        with bound(snap):
            assert "DIVERGENCE" not in prompting.suffix(st, code_tools_offered=True)
