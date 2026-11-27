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
