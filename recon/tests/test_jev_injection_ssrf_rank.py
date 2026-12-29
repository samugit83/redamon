"""Jev helper 3 of the injection point scan: the order of the SSRF leads.

What it locks in:
- asked with the main switch alone, never without AI in Pipeline or its own switch;
- one item per distinct lead, 4 per call, 200 and 60 seconds at most;
- an item says why the name looks like an address, never what recon concluded;
- a failed batch costs its own leads the score, and an open breaker stops the rest;
- the leads change places among themselves only.
"""
from __future__ import annotations

import pytest

from recon.helpers.ai_planner import injection_ssrf_rank as sr
from recon.tests.injection_jev_fake import AI, DRAWER, FAILURES, HOSTILE, Agent, field, reply, scores, target

ON = {**AI, "INJECTION_POINT_SCAN_JEV_SSRF": True}


def leads(n, name="hook"):
    out = []
    for i in range(n):
        page = target(f"/page-{chr(97 + i // 26)}{chr(97 + i % 26)}",
                      field(name, "body", hint_reasons=["name", "route"], value="http://intern.example/x?key=1"),
                      field("title", "body", value="a title"), method="POST", is_form=True)
        out.append((page, page.fields[(name, "body")]))
    return out


@pytest.mark.parametrize("missing", list(ON))
def test_nothing_is_asked_unless_every_switch_is_on(missing):
    with Agent(scores()) as agent:
        assert sr.run_for_leads(leads(2), {**ON, missing: False}, {}) == [None, None]
    assert agent.calls == []


def test_an_item_shows_evidence_only():
    page = target("/hooks/81", field("callback_url", "body", hint_reasons=["name", "declared_url"], type="url",
                                     value="http://intern.example/x?key=1"),
                  *(field(f"other{i}" + "x" * 80, "body", value="v") for i in range(30)), method="PUT")
    with Agent(scores(0.823)) as agent:
        assert sr.run_for_leads([(page, page.fields[("callback_url", "body")])], ON, {}) == [82]
    (route, body), = agent.calls
    item = body["leads"][0]
    assert route == "injection-ssrf-rank"
    assert {k: v for k, v in item.items() if k != "siblings"} == {
        "name": "callback_url", "path": "/hooks/{}", "method": "PUT", "position": "body", "type": "url",
        "hidden": False, "from_form": False, "reasons": ["name", "declared_url"]}
    assert len(item["siblings"]) == sr.MAX_SIBLINGS and all(len(s) == sr.MAX_SIBLING_CHARS for s in item["siblings"])
    assert "intern" not in str(body)


def test_alike_leads_are_asked_once_four_per_call_and_two_hundred_at_most():
    many = leads(sr.MAX_LEADS_PER_SCAN + 10)
    with Agent(scores(0.5)) as agent:
        out = sr.run_for_leads(many + many[:1], ON, {})
    assert [len(body["leads"]) for _, body in agent.calls] == [sr.BATCH_SIZE] * (sr.MAX_LEADS_PER_SCAN // sr.BATCH_SIZE)
    assert out == [50] * sr.MAX_LEADS_PER_SCAN + [None] * 10 + [50]


def test_the_time_limit_leaves_the_rest_unasked():
    ticks = iter([0, 10, 61, 62, 63])
    with Agent(scores(0.5)) as agent:
        out = sr.run_for_leads(leads(20), ON, {}, clock=lambda: next(ticks))
    assert len(agent.calls) == 2 and out == [50] * 8 + [None] * 12


WRONG = {
    "short": lambda r, b: reply(200, {"scores": []}),
    "negative": lambda r, b: reply(200, {"scores": [-0.1] * len(b["leads"])}),
    "a bool": lambda r, b: reply(200, {"scores": [False] * len(b["leads"])}),
}


@pytest.mark.parametrize("answer", [*FAILURES.values(), *WRONG.values()], ids=[*FAILURES, *WRONG])
def test_no_usable_answer_means_no_score(answer, capsys):
    recon = {}
    with Agent(answer):
        assert sr.run_for_leads(leads(3), ON, recon) == [None] * 3
    assert recon["jev_shadow"][sr.HOOK]["summary"]["decisions"] == 0
    assert HOSTILE not in capsys.readouterr().out


def test_one_failed_batch_costs_only_its_own_leads():
    def answer(route, body):
        if any(i["path"] == "/page-aa" for i in body["leads"]):
            return reply(200, {"scores": "?"})
        return scores(0.6)(route, body)
    with Agent(answer):
        assert sr.run_for_leads(leads(6), ON, {}) == [None] * 4 + [60, 60]


def test_an_open_breaker_ends_the_batches_with_one_line(capsys):
    with Agent(FAILURES["402"]) as agent:
        assert sr.run_for_leads(leads(40), ON, {}) == [None] * 40
    assert len(agent.calls) == 1
    assert capsys.readouterr().out.count("paused") <= 1


def test_the_leads_change_places_among_themselves_only():
    def lead(n, score=None):
        out = {"id": n, "injection_class": "ssrf"}
        return out if score is None else {**out, "injection_jev_fetch": score}
    findings = [lead("a", 10), {"id": "sql", "injection_class": "sql_injection"}, lead("b"), lead("c", 90),
                {"id": "ldap", "injection_class": "ldap_injection"}, lead("d"), lead("e", 90), lead("f", 0)]
    sr.order_leads(findings)
    assert [f["id"] for f in findings] == ["c", "sql", "e", "a", "ldap", "f", "b", "d"]


def test_stdout_names_nothing(capsys):
    with Agent(scores()):
        sr.run_for_leads(leads(2, name=HOSTILE), ON, {})
    out = capsys.readouterr().out
    assert HOSTILE not in out and "page-a" not in out
    assert not any(DRAWER.search(line) for line in out.splitlines())
