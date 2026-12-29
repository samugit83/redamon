"""The router eval harness, driven by scripted models: it must not report what did not happen.

classify_attack_path answers `cve_exploit` when it gives up, so a dead provider would look
like a confusion between skills, and one that retries would multiply the calls of a run.
The live runner's reasons to skip are checked here too, because in a live run they only skip.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import types

import pytest

import router_eval
import test_router_eval_live as live_runner
from state import KNOWN_ATTACK_PATHS

XSS_POSITIVE = {"msg": "the search term runs as a script", "expect": "xss"}


def _answer(path, **extra):
    body = {"required_phase": "exploitation", "attack_path_type": path, "confidence": 0.9,
            "reasoning": "scripted", **extra}
    return types.SimpleNamespace(content=json.dumps(body), usage_metadata={"input_tokens": 7000},
                                 response_metadata={})


class ScriptedModel:
    """Answers from a function of the prompt; an exception is raised instead."""

    def __init__(self, reply, temperature=None):
        self.reply, self.temperature, self.prompts = reply, temperature, []

    async def ainvoke(self, messages):
        prompt = messages[-1].content
        self.prompts.append(prompt)
        out = self.reply(prompt)
        if isinstance(out, Exception):
            raise out
        return out


def _run(data, reply, **kwargs):
    model = ScriptedModel(reply)
    results = asyncio.run(router_eval.run_cases(router_eval.parse_cases(data), model, **kwargs))
    return results, model


# -- The cases file ------------------------------------------------------------

def test_enabled_takes_all_a_list_and_all_except():
    cases = router_eval.parse_cases({"xss": {
        "positives": [XSS_POSITIVE, {"msg": "b", "expect": "xss", "enabled": ["xss", "rce"]}],
        "fallback": [{"msg": "c", "expect": "unclassified", "enabled": "all except xss"}],
    }})
    assert [set(c.enabled) for c in cases] == [KNOWN_ATTACK_PATHS, {"xss", "rce"}, KNOWN_ATTACK_PATHS - {"xss"}]
    assert [c.id for c in cases] == ["xss/positives/1", "xss/positives/2", "xss/fallback/1"]


@pytest.mark.parametrize("data,problem", [
    ({"not_a_skill": {"positives": []}}, "not a skill of this tree"),
    ({"xss": {"positive": [XSS_POSITIVE]}}, "the kinds are"),
    ({"xss": {"positives": [{"msg": "a", "expect": "rce"}]}}, "a positive of xss expects rce"),
    ({"xss": {"negatives": [{"msg": "a", "expect": "xss"}]}}, "expects xss itself"),
    ({"xss": {"negatives": [{"msg": "a", "expect": "not_a_skill"}]}}, "not a skill of this tree"),
    ({"xss": {"positives": [{"msg": "a", "expect": "xss", "enabled": ["rce"]}]}}, "which the case turns off"),
    ({"xss": {"positives": [{"msg": "a", "expect": "xss", "enabled": "all except typo"}]}}, "unknown skill in enabled"),
    ({"xss": {"positives": [XSS_POSITIVE, XSS_POSITIVE]}}, "the same message twice"),
    ({"xss": {"positives": [{"msg": "a", "expects": "xss"}]}}, "unknown field"),
    ({"xss": {"positives": [XSS_POSITIVE]}, "community_overlap": {"no_such.md": ["xss"]}}, "no file no_such.md"),
])
def test_a_wrong_cases_file_is_refused(data, problem):
    with pytest.raises(ValueError, match=problem):
        router_eval.parse_cases(data)


def test_an_overlap_row_reruns_the_positives_and_waits_for_a_skill_that_has_not_shipped():
    cases = router_eval.parse_cases({
        "xss": {"positives": [XSS_POSITIVE], "negatives": [{"msg": "b", "expect": "rce"}]},
        "community_overlap": {"xss_exploitation.md": ["xss"], "ssti.md": ["a_skill_of_a_later_wave"]},
    })
    assert [(c.id, c.community) for c in cases if c.kind == "overlap"] == [
        ("xss/overlap/1", ("xss_exploitation.md",))]


def test_cases_are_selected_by_id():
    cases = router_eval.parse_cases({"xss": {"positives": [XSS_POSITIVE], "negatives": [{"msg": "b", "expect": "rce"}]}})
    assert [c.id for c in router_eval.select_cases(cases, "*/negatives/*, rce/*")] == ["xss/negatives/1"]
    assert router_eval.select_cases(cases, "") == cases


# -- The run -------------------------------------------------------------------

def test_a_case_sees_only_the_skills_it_enables():
    data = {"xss": {"positives": [XSS_POSITIVE],
                    "fallback": [{"msg": "off", "expect": "unclassified", "enabled": "all except xss"}]}}
    _, model = _run(data, lambda _: _answer("xss"))
    on, off = sorted(model.prompts, key=lambda p: "### xss" not in p)
    assert "### xss" in on and "### xss" not in off and "### rce" in off


def test_right_wrong_and_a_skill_the_case_turned_off():
    data = {"xss": {"positives": [XSS_POSITIVE], "negatives": [{"msg": "b", "expect": "rce"}],
                    "fallback": [{"msg": "c", "expect": "unclassified", "enabled": "all except xss"}]}}
    results, _ = _run(data, lambda _: _answer("xss"))
    assert [(r.got, r.ok, r.turned_off) for r in results] == [
        ("xss", True, False), ("xss", False, False), ("xss-unclassified", True, True)]
    assert router_eval.accuracy(results) == pytest.approx(2 / 3)
    text = router_eval.report(results, model="m", sizes={"classification_prompt": 1, "skill_menu": 2})
    assert "rce -> xss: 1" in text
    assert "turned into `<id>-unclassified`: xss/fallback/1." in text


def test_any_unclassified_term_answers_an_unclassified_case():
    data = {"unclassified": {"positives": [{"msg": "a", "expect": "unclassified"}]}}
    results, _ = _run(data, lambda _: _answer("file_upload-unclassified"))
    assert results[0].ok


@pytest.mark.parametrize("failure", [
    RuntimeError("connection reset"),
    type("RateLimitError", (Exception,), {"status_code": 429})("rate limit, try again in 1s"),
])
def test_a_failed_call_is_made_once_and_is_not_scored_as_cve_exploit(failure):
    results, model = _run({"xss": {"positives": [XSS_POSITIVE]}}, lambda _: failure)
    assert len(model.prompts) == 1
    assert (results[0].status, results[0].got, results[0].ok) == ("call_failed", "", False)
    assert "try again" not in results[0].why, "the provider's text can quote a key or the prompt"


def test_an_answer_that_is_no_classification_is_not_scored_as_cve_exploit():
    results, model = _run({"xss": {"positives": [XSS_POSITIVE]}}, lambda _: _answer("Cross Site Scripting"))
    assert len(model.prompts) == 1
    assert (results[0].status, results[0].got) == ("bad_answer", "")


def test_the_run_stops_when_the_provider_is_down():
    rows = [{"msg": f"m{n}", "expect": "xss"} for n in range(10)]
    results, model = _run({"xss": {"positives": rows}}, lambda _: RuntimeError("down"), parallel=1)
    assert len(model.prompts) == router_eval.MAX_FAILED_CALLS_IN_A_ROW
    assert {r.status for r in results[len(model.prompts):]} == {"not_run"}


def test_a_rejected_parameter_is_dropped_once_for_the_whole_run():
    class Model(ScriptedModel):
        calls = 0

        async def ainvoke(self, messages):
            Model.calls += 1
            if self.temperature is not None:
                raise RuntimeError("temperature is not supported by this model")
            return _answer("xss")

    rows = [{"msg": f"m{n}", "expect": "xss"} for n in range(3)]
    cases = router_eval.parse_cases({"xss": {"positives": rows}})
    results = asyncio.run(router_eval.run_cases(cases, Model(None, temperature=0), parallel=1))
    assert all(r.ok for r in results) and Model.calls == 4


def test_the_overlap_set_accepts_either_skill_and_no_third_one():
    data = {"xss": {"positives": [{"msg": m, "expect": "xss"} for m in ("one", "two", "three")]},
            "community_overlap": {"xss_exploitation.md": ["xss"]}}
    community = f"user_skill:{router_eval.community_skill('xss_exploitation.md')['id']}"

    def reply(prompt):
        if "User-defined attack skill" not in prompt or "## User Request\none" in prompt:
            return _answer("xss")
        return _answer(community if "## User Request\ntwo" in prompt else "rce")

    results, _ = _run(data, reply)
    overlap = [r for r in results if r.kind == "overlap"]
    assert [r.got for r in overlap] == ["xss", "community:xss_exploitation.md", "rce"]
    assert [r.id for r in router_eval.third_skill(results)] == ["xss/overlap/3"]
    assert router_eval.accuracy(results) == 1.0


def test_only_a_positive_that_was_right_is_newly_misrouted():
    data = {"xss": {"positives": [{"msg": "a", "expect": "xss"}, {"msg": "b", "expect": "xss"}],
                    "negatives": [{"msg": "c", "expect": "rce"}]}}
    before = [{"msg": "a", "expect": "xss", "kind": "positives", "ok": True},
              {"msg": "b", "expect": "xss", "kind": "positives", "ok": False},
              {"msg": "c", "expect": "rce", "kind": "negatives", "ok": True}]
    results, _ = _run(data, lambda _: _answer("ssrf"))
    assert [r.msg for r in router_eval.newly_misrouted(results, before)] == ["a"]


def test_the_sizes_cover_every_built_in():
    sizes = contextvars.copy_context().run(router_eval.prompt_sizes)
    every_section = sum(len(s) for s in router_eval.skill_sections().values())
    assert sizes["classification_prompt"] > every_section
    assert sizes["skill_menu"] > every_section - len(router_eval.skill_sections()["unclassified"])


def test_a_community_skill_is_described_as_the_catalog_describes_it():
    skill = router_eval.community_skill("ssrf_exploitation.md")
    assert skill["name"] == "Ssrf Exploitation"
    assert skill["description"].startswith("Server-Side Request Forgery workflow") and len(skill["description"]) <= 200
    assert "ssrf" not in skill["id"]


# -- Why the live runner skips -------------------------------------------------

def _project_answer(monkeypatch, answer):
    import project_settings
    import requests

    def get(url, **_):
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(live_runner, "PROJECT", "a-project")
    monkeypatch.setenv("WEBAPP_API_URL", "http://webapp.invalid:3000")
    monkeypatch.setitem(project_settings.INTERNAL_HEADERS, "X-Internal-Key", "k")
    monkeypatch.setattr(requests, "get", get)


def _webapp_says(status, body):
    return types.SimpleNamespace(status_code=status, json=lambda: body, raise_for_status=lambda: None)


@pytest.mark.parametrize("body,why", [
    ({"agentOpenaiModel": "loop/mcp", "userId": "u"}, "Agent in the Loop"),
    ({"agentOpenaiModel": "", "userId": "u"}, "no model"),
])
def test_a_model_that_cannot_answer_here_skips_before_any_provider_is_read(monkeypatch, body, why):
    import llm_builder
    _project_answer(monkeypatch, _webapp_says(200, body))
    monkeypatch.setattr(llm_builder, "fetch_user_providers", lambda *_: pytest.fail("read the provider keys"))
    with pytest.raises(pytest.skip.Exception, match=why):
        live_runner._project_model()


def test_a_missing_provider_key_skips(monkeypatch):
    import llm_builder
    _project_answer(monkeypatch, _webapp_says(200, {"agentOpenaiModel": "deepseek/some-model", "userId": "u"}))
    monkeypatch.setattr(llm_builder, "fetch_user_providers", lambda *_: [])
    with pytest.raises(pytest.skip.Exception, match="is its provider key set"):
        live_runner._project_model()


def test_a_stack_that_is_down_skips(monkeypatch):
    import requests
    _project_answer(monkeypatch, requests.ConnectionError("refused"))
    with pytest.raises(pytest.skip.Exception, match="not reachable"):
        live_runner._project_model()


def test_a_missing_project_skips(monkeypatch):
    _project_answer(monkeypatch, _webapp_says(404, {}))
    with pytest.raises(pytest.skip.Exception, match="HTTP 404"):
        live_runner._project_model()
