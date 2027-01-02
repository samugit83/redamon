"""The three Jev helpers inside a real scan, against a loopback site and a fake agent.

The helpers are tested on their own; this locks in what a scan does with them:
- with the switches off, or AI in Pipeline off, the agent is not called;
- with them on the findings and the results are the same: Jev adds its own properties
  and moves the SSRF leads among themselves;
- under a limit Jev decides which fields without a hint are tested, never whether one
  with a hint is;
- the SSRF order needs the main switch only and sends nothing to the site;
- whatever goes wrong with Jev, the scan ends as it does without it;
- nothing the site or the operator keeps secret is in what the agent is sent.
"""
from __future__ import annotations

import copy
import functools
import json

import pytest

from recon.helpers import circuit_breaker as cb
from recon.injection_points import client, scanner
from recon.injection_points.scanner import run_injection_point_scan, run_injection_point_scan_isolated
from recon.tests.injection_jev_fake import FAILURES, MODEL, Agent, reply
from recon.tests.injection_point_fakeapp import FakeSite, corpus, page, safe, search, settings

SOURCE = "injection_point_scan"
FLAGS = {"JEV_RANK": True, "JEV_ERRORS": True, "JEV_SSRF": True}
PLAIN = page("<p>hello</p>")
SECRET = "S3cr3tV4lue"


def breaks(hit):
    """Every quote breaks it, a pair too: safe or not, nobody can say."""
    note = hit.fields.get("note", "")
    if "'" in note or '"' in note:
        return page(f"The storage engine could not run the statement near {note} for anna@site.example, "
                    f"Cookie: sid={SECRET}", 500)
    return page("<p>saved</p>")


ROUTES = {"/search": search, "/safe": safe, "/note": breaks, "/hook": PLAIN, "/preview": PLAIN}
PAGES = {"/search": {"q": "shoes"}, "/safe": {"q": "shoes"}, "/note": {"note": SECRET},
         "/hook": {"webhook_url": "https://a.example/x"}, "/preview": {"link_url": "https://b.example/y"}}


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    cb.reset_registry()
    monkeypatch.setattr(client.SteadyPacer, "wait", lambda self: None)
    yield
    cb.reset_registry()


def jev(rank=lambda i: 0.5, kind=("database_error", 88), fetch=lambda i: 0.5):
    def answer(route, body):
        if route == "injection-field-rank":
            return reply(200, {"scores": [rank(i) for i in body["fields"]], "model": MODEL})
        if route == "injection-error-read":
            return reply(200, {"labels": [{"kind": kind[0], "confidence": kind[1]} for _ in body["errors"]],
                               "model": MODEL})
        assert route == "injection-ssrf-rank"
        return reply(200, {"scores": [fetch(i) for i in body["leads"]], "model": MODEL})
    return answer


def scan(answer=None, pages=PAGES, routes=ROUTES, ai=True, **over):
    with FakeSite(routes) as site, Agent(answer or jev()) as agent:
        config = {**settings(PROBE_NAMES=False, **over), "AI_IN_PIPELINE": ai}
        combined = corpus(site.url, pages)
        payload = run_injection_point_scan(combined, config)[SOURCE]
        text = json.dumps(payload).replace(site.url, "http://site")
        return json.loads(text), agent, site, combined


@functools.cache
def off() -> dict:
    return scan()[0]


def without_jev(payload) -> dict:
    """What the scan found, without Jev's own properties, the order and the clock."""
    kept = copy.deepcopy(payload)
    for row in kept["findings"] + kept["fields"]:
        for key in [k for k in row if "jev" in k or k == "tested_at"]:
            del row[key]
    kept["findings"].sort(key=lambda f: (f["path"], f["injection_field"], f["family"]))
    kept["summary"] = {k: v for k, v in kept["summary"].items() if not k.endswith("_at")}
    return kept


@pytest.mark.parametrize("over", [{}, {"ai": False, **FLAGS}], ids=["switches off", "AI in Pipeline off"])
def test_off_means_no_call(over):
    payload, agent, _, combined = scan(**over)
    assert agent.calls == [] and "jev_shadow" not in combined
    assert "jev" not in json.dumps(payload)


def test_jev_adds_notes_and_an_order_and_changes_nothing_else(capsys):
    plain, _, quiet_site, _ = scan()
    on, agent, site, combined = scan(jev(fetch=lambda i: 0.9 if i["name"] == "webhook_url" else 0.1), **FLAGS)
    assert without_jev(on) == without_jev(plain)
    assert len(site.hits) == len(quiet_site.hits)
    assert agent.routes == ["injection-ssrf-rank", "injection-error-read"]
    assert "[InjectionRank-Jev] not needed" in capsys.readouterr().out
    ssrf = [(f["injection_field"], f["injection_jev_fetch"], f["injection_jev_source"])
            for f in on["findings"] if f["injection_class"] == "ssrf"]
    assert ssrf == [("webhook_url", 90, "jev_classifier"), ("link_url", 10, "jev_classifier")]
    noted = [f for f in on["fields"] if "jev_error" in f]
    assert [(f["path"], f["reason"], f["jev_error"], f["jev_error_confidence"]) for f in noted] == [
        ("/note", "unexplained_break", "database_error", 88)]
    assert not [f for f in on["findings"] if f["path"] == "/note"]
    assert set(combined["jev_shadow"]) == {"injection_ssrf_rank", "injection_error_read"}
    assert all(r["rollout"] == "act" for r in combined["jev_shadow"].values())


def test_the_other_findings_keep_their_places():
    plain, on = off(), scan(jev(fetch=lambda i: 0.9 if i["name"] == "link_url" else 0.1), **FLAGS)[0]
    places = [[(i, f["path"]) for i, f in enumerate(p["findings"]) if f["injection_class"] != "ssrf"]
              for p in (plain, on)]
    assert places[0] == places[1] != []


@pytest.mark.parametrize("flag,routes", [("JEV_RANK", []), ("JEV_ERRORS", ["injection-error-read"]),
                                         ("JEV_SSRF", ["injection-ssrf-rank"])])
def test_each_switch_calls_its_own_endpoint(flag, routes):
    assert scan(**{flag: True})[1].routes == routes


def plain_pages(count):
    return {f"/p{i:02}": {"word": "x"} for i in range(count)}


def test_under_a_limit_jev_picks_among_the_fields_without_a_hint():
    pages = {**plain_pages(30), "/zz": {"q": "shoes"}, "/old": {"utm_source": "mail"}}
    routes = {**dict.fromkeys(pages, PLAIN), "/zz": search}
    wanted = {f"/p{i}" for i in range(21, 30)}
    payload, agent, site, combined = scan(jev(lambda i: 0.9 if i["path"] in wanted else 0.2), pages, routes,
                                          MAX_FIELDS_PER_HOST=10, JEV_RANK=True)
    assert agent.routes == ["injection-field-rank"]
    asked = agent.calls[0][1]["fields"]
    assert len(asked) == 30 and not {"/zz", "/old"} & {i["path"] for i in asked}
    assert {h.path for h in site.hits} == wanted | {"/zz"}
    said = {f["path"]: (f["result"], f["reason"]) for f in payload["fields"]}
    assert said["/zz"][0] == "reacted" and said["/p00"] == said["/old"] == ("skipped", "budget")
    assert combined["jev_shadow"]["injection_field_rank"]["summary"]["decisions"] == 30


def test_without_an_answer_the_limit_takes_the_built_in_order():
    pages, routes = plain_pages(30), dict.fromkeys(plain_pages(30), PLAIN)
    _, _, plain, _ = scan(None, pages, routes, MAX_FIELDS_PER_HOST=10)
    _, _, failed, _ = scan(FAILURES["500"], pages, routes, MAX_FIELDS_PER_HOST=10, JEV_RANK=True)
    assert {h.path for h in plain.hits} == {h.path for h in failed.hits} == {f"/p{i:02}" for i in range(10)}


def test_unanswered_fields_come_after_answered_ones_and_before_archived_and_tracking():
    from recon.injection_points.collect import OBSERVED, Field, Target
    def one(name, rank=None, archive=False, **more):
        return Target("http://a", "/x", "GET", archive_only=archive), Field(name, "query", jev_rank=rank, **more)
    order = [one("hinted", hints=["query"]), one("high", 0.9), one("low", 0.0), one("seen", value_from=OBSERVED),
             one("plain"), one("archived", archive=True), one("utm_source")]
    assert sorted(reversed(order), key=lambda pair: scanner.rank(*pair)) == order


def test_the_ssrf_order_needs_no_test_and_sends_nothing_to_the_site():
    payload, agent, site, _ = scan(PROBE_URL_FIELDS=False, **FLAGS)
    assert agent.routes == ["injection-ssrf-rank"] and site.hits == []
    assert all(f["injection_jev_fetch"] == 50 for f in payload["findings"])
    assert not any("jev_error" in f for f in payload["fields"])


@pytest.mark.parametrize("answer", ["402", "not json", "agent gone"])
def test_when_jev_fails_the_scan_ends_as_without_it(answer):
    payload = scan(FAILURES[answer], **FLAGS)[0]
    assert "jev" not in json.dumps(payload)
    assert without_jev(payload) == without_jev(off())


@pytest.mark.parametrize("module,name", [("injection_field_rank", "run_for_fields"), ("injection_error_read", "run_for_breaks"),
                                         ("injection_ssrf_rank", "run_for_leads")])
def test_a_helper_that_raises_costs_only_its_own_work(monkeypatch, capsys, module, name):
    import importlib
    helper = importlib.import_module(f"recon.helpers.ai_planner.{module}")
    monkeypatch.setattr(helper, name, lambda *_a, **_k: 1 / 0)
    assert without_jev(scan(**FLAGS)[0]) == without_jev(off())
    assert "skipped (ZeroDivisionError)" in capsys.readouterr().out


def test_nothing_secret_reaches_the_agent():
    _, agent, _, _ = scan(**FLAGS, MAX_FIELDS_PER_HOST=10)
    sent = json.dumps([body for _, body in agent.calls])
    [error] = next(body for route, body in agent.calls if route == "injection-error-read")["errors"]
    assert error["text"].startswith("The storage engine could not run the statement near <value>")
    for secret in (SECRET, "anna@site.example", "a.example", "b.example", "sid=", "shoes", "127.0.0.1",
                   "ssrf", "query_injection", "unexplained", "confidence"):
        assert secret not in sent, secret
    assert all(set(body) - {"fields", "errors", "leads"} == {"user_id", "project_id"} for _, body in agent.calls)


def test_the_isolated_run_hands_back_its_own_records_only():
    with FakeSite(ROUTES) as site, Agent(jev()):
        combined = {**corpus(site.url, PAGES), "jev_shadow": {"route_privacy_rank": {"records": []}}}
        before = copy.deepcopy(combined)
        out = run_injection_point_scan_isolated(combined, {**settings(**FLAGS), "AI_IN_PIPELINE": True})
    assert combined == before
    assert set(out) == {SOURCE, "jev_shadow"}
    assert set(out["jev_shadow"]) == {"injection_ssrf_rank", "injection_error_read"} <= set(scanner.JEV_HOOKS)
