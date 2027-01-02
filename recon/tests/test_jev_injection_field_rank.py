"""Jev helper 1 of the injection point scan: which fields without a hint are tested first.

What it locks in:
- nothing is asked unless AI in Pipeline, the scan and its own switch are on;
- nothing is asked when the limits cut no field without a hint;
- an item carries names, shapes and closed words: no value, no id, no e-mail, no key;
- alike fields are asked once, hosts in turns, at most 400, in one call;
- a wrong answer or a failed call leaves the built-in order;
- stdout names no field and no path.
"""
from __future__ import annotations

import pytest

from recon.helpers.ai_planner import injection_field_rank as fr
from recon.helpers.ai_planner import jev_shadow
from recon.tests.injection_jev_fake import AI, DRAWER, FAILURES, HOSTILE, Agent, field, reply, scores, target

ON = {**AI, "INJECTION_POINT_SCAN_JEV_RANK": True}


def pairs(n, prefix="f", **more):
    page = target("/list", *(field(f"{prefix}{i}") for i in range(n)), **more)
    return [(page, f) for f in page.fields.values()]


@pytest.mark.parametrize("missing", list(ON))
def test_nothing_is_asked_unless_every_switch_is_on(missing):
    with Agent(scores()) as agent:
        assert fr.run_for_fields([(0, pairs(5))], 3, 1000, {**ON, missing: False}, {}) == 0
    assert agent.calls == []


@pytest.mark.parametrize("hinted,plain,per_host,places,asked", [
    (10, 60, 20, 1000, True),           # 10 places for 60 fields
    (10, 10, 20, 1000, False),          # everything fits
    (20, 60, 20, 1000, False),          # the hinted ones fill every place
    (25, 60, 20, 1000, False),
    (0, 20, 200, 10, True),             # the request total pays for 10
    (10, 60, 200, 10, False),           # ... and the hinted ones use it up
    (0, 20, 200, 20, False),
    (0, 0, 20, 5, False),
])
def test_it_asks_only_when_a_limit_decides_between_plain_fields(capsys, hinted, plain, per_host, places, asked):
    recon = {}
    with Agent(scores()) as agent:
        fr.run_for_fields([(hinted, pairs(plain))], per_host, places, ON, recon)
    assert bool(agent.calls) is asked
    if plain and not asked:
        assert "[-][InjectionRank-Jev] not needed: the limits cut no field without a hint" in capsys.readouterr().out
        assert "jev_shadow" not in recon


def test_only_the_hosts_a_limit_cuts_are_asked_about():
    small, big = pairs(3, "s", base="http://a.example.test"), pairs(30, "b", base="http://b.example.test")
    with Agent(scores()) as agent:
        fr.run_for_fields([(0, small), (0, big)], 10, 1000, ON, {})
        assert {i["name"][0] for i in agent.calls[0][1]["fields"]} == {"b"}
        # The total cuts across hosts, so both count.
        fr.run_for_fields([(0, small), (0, big)], 100, 12, ON, {})
        assert [i["name"] for i in agent.calls[1][1]["fields"][:4]] == ["s0", "b0", "s1", "b1"]


def test_an_item_shows_names_and_shapes_only():
    page = target("/users/4711/anna@site.example/9f8e7d6c5b4a3928xyzXYZ01/edit",
                  field("team", "body", value="a-secret-value", type="uuid", category="weird", required=True, hidden=True),
                  field("anna@site.example", "body"), method="post", is_form=True, declared_only=True)
    with Agent(scores()) as agent:
        fr.run_for_fields([(0, [(page, f) for f in page.fields.values()])], 1, 1000, ON, {})
    (route, body), = agent.calls
    assert route == "injection-field-rank"
    assert body["fields"][0] == {
        "name": "team", "path": "/users/{}/{}/{}/edit", "method": "POST", "position": "body", "type": "other",
        "category": "other", "required": True, "hidden": True, "from_form": True, "declared_only": True}
    assert body["fields"][1]["name"] == "{}"
    assert "a-secret-value" not in str(body) and "anna" not in str(body)


@pytest.mark.parametrize("path,shown", [
    ("/shop/list;jsessionid=9F8E7D6C5B4A39281706F5E4D3C2B1A0", "/shop/list"),
    ("/item/42;v=1/edit", "/item/{}/edit"),
    ("/reset/AbCdEfGhIjKlMnOpQrStUvWx", "/reset/{}"),
    ("/reset/kJhG-tRfDsWqPoIu_YtReWqAsD", "/reset/{}"),
    ("/invite/a8Kd93kfLs02jf", "/invite/{}"),
    ("/verify/qwmnzxcvlkjhasdfpoiuytre", "/verify/{}"),
    ("/user/anna%40site.example", "/user/{}"),
])
def test_a_key_or_a_session_in_the_path_stays_here(path, shown):
    assert fr.shown_path(path) == shown


@pytest.mark.parametrize("path", ["/getCustomerOrderHistoryReport", "/internationalization", "/api/v2/oauth2/callback",
                                  "/Reports/CustomerInvoiceTemplates.aspx", "/report-2024/list"])
def test_a_long_word_is_no_key(path):
    assert fr.shown_path(path) == path


def test_readable_path_words_stay():
    assert fr.shown_path("/internal/customer-invoice-templates-preview") == "/internal/customer-invoice-templates-preview"
    assert fr.shown_path("") == "/"
    assert len(fr.shown_path("/" + "word/" * 100)) == fr.MAX_PATH_CHARS


def test_alike_fields_are_asked_once_and_share_the_answer():
    a, b = target("/item/1", field("ref")), target("/item/2", field("ref"))
    c = target("/item/3", field("tone"))
    fields = [(p, f) for p in (a, b, c) for f in p.fields.values()]
    with Agent(scores(lambda i: 0.8 if i["name"] == "ref" else 0.1)) as agent:
        assert fr.run_for_fields([(0, fields)], 1, 1000, ON, {}) == 3
    assert len(agent.calls[0][1]["fields"]) == 2
    assert [f.jev_rank for _, f in fields] == [0.8, 0.8, 0.1]


def test_at_most_400_in_one_call():
    fields = pairs(fr.MAX_FIELDS_PER_SCAN + 60)
    with Agent(scores()) as agent:
        fr.run_for_fields([(0, fields)], 20, 10000, ON, {})
    assert len(agent.calls) == 1 and len(agent.calls[0][1]["fields"]) == fr.MAX_FIELDS_PER_SCAN
    assert [f.jev_rank for _, f in fields[-60:]] == [None] * 60


WRONG = {
    "short": lambda r, b: reply(200, {"scores": [0.5]}),
    "above one": lambda r, b: reply(200, {"scores": [1.5] * len(b["fields"])}),
    "a bool": lambda r, b: reply(200, {"scores": [True] * len(b["fields"])}),
    "a word": lambda r, b: reply(200, {"scores": ["high"] * len(b["fields"])}),
    "not a list": lambda r, b: reply(200, {"scores": "high"}),
}


@pytest.mark.parametrize("answer", [*FAILURES.values(), *WRONG.values()], ids=[*FAILURES, *WRONG])
def test_no_usable_answer_leaves_the_built_in_order(answer, capsys):
    fields, recon = pairs(5), {}
    with Agent(answer) as agent:
        assert fr.run_for_fields([(0, fields)], 2, 1000, ON, recon) == 0
    assert len(agent.calls) == 1                    # no retry
    assert [f.jev_rank for _, f in fields] == [None] * 5
    assert recon["jev_shadow"][fr.HOOK]["summary"]["fallbacks"] == 1
    assert HOSTILE not in capsys.readouterr().out


def test_with_the_breaker_open_nothing_is_sent():
    from recon.helpers.ai_planner import agent_jev_gate
    with Agent(FAILURES["402"]) as agent:
        agent_jev_gate().record(resp=reply(503, {"error_type": "jev_no_credit"}))
        assert fr.run_for_fields([(0, pairs(5))], 2, 1000, ON, {}) == 0
    assert agent.calls == []


def test_a_bug_in_the_hook_never_reaches_the_scan():
    fields = pairs(5)
    fields[3] = (None, fields[3][1])
    with Agent(scores()):
        assert fr.run_for_fields([(0, fields)], 2, 1000, ON, {}) == 0
    assert all(f.jev_rank is None for _, f in fields)


def test_it_acts_and_keeps_its_decisions(capsys):
    page = target("/" + HOSTILE, field(HOSTILE, value="x", value_from="observed"), field("tone"))
    recon = {}
    with Agent(scores(lambda i: 0.2 if i["name"] == HOSTILE else 0.7)):
        fr.run_for_fields([(0, [(page, f) for f in page.fields.values()])], 1, 1000, ON, recon)
    kept = recon["jev_shadow"][fr.HOOK]
    assert fr.ROLLOUT == jev_shadow.ACT == kept["rollout"]
    assert [(r["jev"], r["baseline"]) for r in kept["records"]] == [("unlikely", "likely"), ("likely", "unlikely")]
    out = capsys.readouterr().out
    assert HOSTILE not in out and not any(DRAWER.search(line) for line in out.splitlines())
