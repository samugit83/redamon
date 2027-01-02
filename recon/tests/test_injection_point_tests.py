"""The scan with the URL tests on, over real sockets against a site with a real SQL bug.
What was sent is read from the site's own log, never from the scan's counters."""
from __future__ import annotations

import re
import socket
import sqlite3
import threading
import time

import pytest

from recon.helpers import circuit_breaker as cb
from recon.helpers import shutdown
from recon.injection_points import client, collect, scanner
from recon.injection_points.core import compare, messages, tester
from recon.injection_points.scanner import run_injection_point_scan
from recon.route_exposure import prober
from recon.tests.injection_point_fakeapp import FakeSite, corpus, filtered, listing, page, rows, safe, search, settings
from recon.tests.test_injection_point_probes import FORBIDDEN

SOURCE = "injection_point_scan"
PLAIN = page("<p>hello</p>")


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    cb.reset_registry()
    # The highest rate the bounds allow would still make these tests take minutes.
    monkeypatch.setattr(client.SteadyPacer, "wait", lambda self: None)
    yield
    cb.reset_registry()


def scan(site, pages, forms=(), sources=("katana",), **over):
    return run_injection_point_scan(corpus(site.url, pages, forms, sources), settings(**over))[SOURCE]


def results(payload) -> dict:
    return {(f["path"], f["name"]): (f.get("result"), f.get("reason")) for f in payload["fields"]}


def kept_hosts() -> set:
    return {h for source, hosts in cb.coverage_report().source_hosts if source == SOURCE for h in hosts}


def many(count: int, start: int = 0) -> dict:
    return {f"/p{i:03}": {"word": "x"} for i in range(start, start + count)}


# --- what is found ---------------------------------------------------------------

def test_a_real_bug_is_found_and_its_twin_is_clean():
    with FakeSite({"/search": search, "/safe": safe}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}, "/safe": {"term": "", "q": "shoes"}})
    [finding] = payload["findings"]
    # Inside LIKE '%...%' a comparison with = is always false, the closing % sees to it.
    assert (finding["path"], finding["injection_field"], finding["injection_class"], finding["injection_proof"],
            finding["injection_payload"]) == ("/search", "q", "query_injection", "boolean",
                                                 "' and '<number>' like '<number>")
    assert finding["needs_agent_confirmation"] is True and finding["severity"] == "info"
    assert results(payload) == {("/search", "q"): ("reacted", ""), ("/safe", "q"): ("quiet", ""),
                                ("/safe", "term"): ("quiet", "")}
    assert payload["summary"]["requests_sent"] == len(site.hits)
    assert not cb.coverage_report().degraded


def test_a_finding_reads_the_same_after_every_scan():
    def once():
        with FakeSite({"/search": search}) as site:
            finding = scan(site, {"/search": {"q": "shoes"}})["findings"][0]
        return {k: v for k, v in finding.items() if k != "baseurl"}
    assert once() == once()


def test_a_get_form_is_tested_in_the_url_and_keeps_its_hidden_value():
    with FakeSite({"/find": search}) as site:
        form = {"action": site.url + "/find", "method": "GET", "found_at": site.url + "/", "inputs": [
            {"name": "q", "type": "text", "value": ""}, {"name": "scope", "type": "hidden", "value": "all-items"}]}
        payload = scan(site, {}, [form])
    assert [(f["injection_field"], f["injection_position"]) for f in payload["findings"]] == [("q", "query")]
    assert {h.method for h in site.hits} == {"GET"}
    on_q = [h.fields for h in site.hits if h.fields.get("q") not in (None, "test")]
    assert on_q and all(f["scope"] == "all-items" for f in on_q)


# --- a form known from the graph alone -------------------------------------------

def stored_form(site, path, names, method="POST", found_at="/", hidden=(), known=None) -> dict:
    """What a partial run reads from the graph: names, and no button and no value."""
    return {"action": site.url + path, "method": method, "found_at": site.url + found_at,
            "enctype": "application/x-www-form-urlencoded", "from_graph": True,
            "changes_state": known, "unread": known is None,
            "inputs": [{"name": n, "type": "hidden" if n in hidden else "text"} for n in names]}


def html_form(path, button, *inputs, method="post") -> str:
    fields = "".join(f'<input type="{kind}" name="{name}" value="{value}">' for name, kind, value in inputs)
    return f'<form action="{path}" method="{method}">{fields}<input type="submit" name="go" value="{button}"></form>'


def test_a_form_no_run_has_read_is_read_on_its_page_then_tested():
    home = page(html_form("/notes", "Save", ("text", "text", ""), ("board", "hidden", "b-7"))
                + html_form("/items", "Delete", ("id", "text", "")))
    with FakeSite({"/": home, "/notes": PLAIN, "/items": PLAIN}) as site:
        forms = [stored_form(site, "/notes", ["board", "text"], hidden=["board"]), stored_form(site, "/items", ["id"])]
        payload = scan(site, {}, forms, PROBE_BODY_FIELDS=True)
        assert [h.method for h in site.to("/")] == ["GET"] and not site.to("/items")
        sent = site.to("/notes")
    assert sent and {h.method for h in sent} == {"POST"} and all(h.fields["go"] == "Save" for h in sent)
    assert any(h.fields.get("board") == "b-7" for h in sent)
    said = results(payload)
    assert said[("/items", "id")] == ("skipped", "state_changing") and said[("/notes", "text")][0] == "quiet"
    # What the page said is stored: the next partial run has nothing to read again.
    assert {e["path"]: e["changes_state"] for e in payload["endpoints"]} == {"/items": True, "/notes": False}
    assert "b-7" not in str(payload) and payload["summary"]["requests_sent"] == len(site.hits)


@pytest.mark.parametrize("home", [
    page("gone", 404), page("<p>no form here</p>"),
    # The hidden field that may say "delete" is no longer on the page.
    page(html_form("/notes", "Save", ("text", "text", "")))])
def test_a_form_its_page_no_longer_shows_whole_is_left_alone(home, capsys):
    with FakeSite({"/": home, "/notes": PLAIN}) as site:
        payload = scan(site, {}, [stored_form(site, "/notes", ["text", "what"], hidden=["what"])], PROBE_BODY_FIELDS=True)
        assert not site.to("/notes")
    assert set(results(payload).values()) == {("skipped", "form_unread")}
    assert payload["endpoints"] == [{**payload["endpoints"][0], "body_format": "form"}]
    assert "changes_state" not in payload["endpoints"][0]
    assert "1 form(s) from the graph: 0 read again on 1 page(s), 1 not found there" in capsys.readouterr().out


@pytest.mark.parametrize("found_at", ["/account/delete", "/admin?action=delete&id=5", "/login", "//elsewhere.example/"])
def test_the_page_of_a_form_obeys_the_same_rules_as_a_page_under_test(found_at):
    with FakeSite({"/notes": PLAIN}) as site:
        form = stored_form(site, "/notes", ["text"])
        form["found_at"] = "http:" + found_at if found_at.startswith("//") else site.url + found_at
        payload = scan(site, {}, [form], PROBE_BODY_FIELDS=True)
        assert site.hits == []
    assert results(payload) == {("/notes", "text"): ("skipped", "form_unread")}


def test_no_page_is_read_again_without_need():
    """The switch for form tests is off, or an earlier scan or the path decides already, or the
    form comes from this very crawl, with its values."""
    with FakeSite({"/": page(html_form("/notes", "Save", ("text", "text", ""))), "/notes": PLAIN}) as site:
        scan(site, {}, [stored_form(site, "/notes", ["text"], known=False)])
        scan(site, {}, [stored_form(site, "/notes", ["text"], known=True), stored_form(site, "/cart/delete", ["id"])],
             PROBE_BODY_FIELDS=True)
        assert site.hits == []
        crawled = {**stored_form(site, "/notes", ["text"], known=False), "from_graph": False}
        scan(site, {}, [crawled], PROBE_BODY_FIELDS=True)
        assert not site.to("/") and site.to("/notes")


def priced(hit):
    """Hides its errors, and without the hidden value of its form it finds nothing."""
    try:
        found = rows(f"select name from items where price = {hit.fields.get('price', '')}")
    except sqlite3.Error:
        found = []
    return listing(found if hit.fields.get("list") == "open-7" else [])


def test_a_form_an_earlier_scan_read_starts_from_the_values_its_page_shows():
    home = page(html_form("/priced", "Show", ("price", "text", "3"), ("list", "hidden", "open-7")))
    with FakeSite({"/": home, "/priced": priced}) as site:
        payload = scan(site, {}, [stored_form(site, "/priced", ["list", "price"], hidden=["list"], known=False)],
                       PROBE_BODY_FIELDS=True)
        assert [h.method for h in site.to("/")] == ["GET"]
        first = site.to("/priced")[0]
    assert first.fields == {"price": "3", "list": "open-7", "go": "Show"}
    assert results(payload)[("/priced", "price")] == ("reacted", "")
    assert "open-7" not in str(payload)


def test_a_known_form_its_page_no_longer_shows_is_tested_with_values_by_type(capsys):
    with FakeSite({"/": page("<p>no form here</p>"), "/notes": PLAIN}) as site:
        scan(site, {}, [stored_form(site, "/notes", ["text"], known=False)], PROBE_BODY_FIELDS=True)
        assert site.to("/notes")[0].fields["text"] == "test"
    assert "0 not found there and left alone, 1 tested with values by type" in capsys.readouterr().out


def test_a_known_form_that_now_says_delete_is_not_sent():
    home = page(html_form("/notes", "Delete", ("text", "text", "")))
    with FakeSite({"/": home, "/notes": PLAIN}) as site:
        payload = scan(site, {}, [stored_form(site, "/notes", ["text"], known=False)], PROBE_BODY_FIELDS=True)
        assert not site.to("/notes")
    assert results(payload) == {("/notes", "text"): ("skipped", "state_changing")}


def test_a_hidden_action_of_a_get_form_is_read_before_it_is_sent():
    def asked(value):
        home = page(html_form("/list", "Go", ("q", "text", ""), ("action", "hidden", value), method="get"))
        with FakeSite({"/": home, "/list": PLAIN}) as site:
            scan(site, {}, [stored_form(site, "/list", ["action", "q"], "GET", hidden=["action"])])
            return {h.fields.get("action") for h in site.to("/list")}
    assert asked("delete") == set()
    assert "show" in asked("show")


def test_a_password_the_page_gained_since_the_crawl_stops_the_form():
    home = page(html_form("/notes", "Save", ("text", "text", ""), ("again", "password", "")))
    with FakeSite({"/": home, "/notes": PLAIN}) as site:
        payload = scan(site, {}, [stored_form(site, "/notes", ["text"])], PROBE_BODY_FIELDS=True)
        assert not site.to("/notes")
    assert results(payload) == {("/notes", "text"): ("skipped", "login")}


# --- what is never requested -----------------------------------------------------

TRAPS = {"/account/delete": "state_changing", "/logout": "state_changing", "/newsletter/unsubscribe": "state_changing",
         "/password/reset": "state_changing", "/login": "login", "/api/chat": "ai_endpoint", "/app.js": "out_of_scope"}


def test_traps_get_no_request_and_say_why():
    pages = {path: {"id": "7", "prompt": "hi"} for path in TRAPS}
    pages["/api/assistant"] = {"message": "hi"}
    pages["/stream"] = {"prompt": "hi"}
    with FakeSite(dict.fromkeys([*pages, "/shop/search"], PLAIN)) as site:
        payload = scan(site, {**pages, "/shop/search": {"text": "hi"}})
        assert {h.path for h in site.hits} == {"/shop/search"}
    said = {path: reason for (path, _), (result, reason) in results(payload).items() if result == "skipped"}
    assert said == {**TRAPS, "/api/assistant": "ai_endpoint", "/stream": "ai_endpoint"}


def test_an_encoded_path_or_an_action_in_the_query_hides_nothing():
    pages = {"/account/%64elete": {"id": ""}, "/%6cogin": {"user": "anna"}, "/api/%63hat": {"prompt": "hi"},
             "/admin.php": {"action": "delete", "id": "5"}}
    with FakeSite({"/search": search}) as site:
        payload = scan(site, {**pages, "/search": {"q": "shoes"}})
        assert {h.path for h in site.hits} == {"/search"}
    assert {path: reason for (path, _), (_, reason) in results(payload).items() if reason} == {
        "/account/%64elete": "state_changing", "/%6cogin": "login", "/api/%63hat": "ai_endpoint",
        "/admin.php": "state_changing"}


def test_a_page_known_to_talk_to_a_model_is_refused_whoever_else_reports_it():
    def asked(**marks):
        with FakeSite(dict.fromkeys(["/support/ask", "/support/form"], PLAIN)) as site:
            data = corpus(site.url, {}, [{"action": site.url + "/support/form", "method": "GET", "found_at": site.url,
                                          "inputs": [{"name": "q", "type": "text"}]}])
            data["js_recon"] = {"endpoints": [{"type": "rest", "method": "GET", "parameters": [],
                                               "resolved_url": site.url + "/support/ask?q=hello"}]}
            if marks:
                data["resource_enum"]["by_base_url"][site.url]["endpoints"]["/support/form"] = {
                    "methods": ["POST"], "sources": ["katana"], "parameters": {}, "ai_interface_type": "llm-chat"}
                data["ai_surface_recon"] = {"by_url": {site.url: {"chat": {"path": "/support/ask"}}}}
            run_injection_point_scan(data, settings())
            return {h.path for h in site.hits}
    assert asked() == {"/support/ask", "/support/form"}
    assert asked(marks=True) == set()


def test_the_value_of_a_hidden_field_stays_on_the_page():
    def find(hit):
        text = hit.fields.get("q", "")
        if "'" in text.replace("''", ""):
            return page("Fatal error: You have an error in your SQL syntax; check the manual that corresponds to your MySQL "
                        f"server version for the right syntax to use near '{text}' AND scope='{hit.fields['scope']}' LIMIT 5")
        return page("nothing")
    with FakeSite({"/find": find}) as site:
        form = {"action": site.url + "/find", "method": "GET", "found_at": site.url + "/", "inputs": [
            {"name": "q", "type": "text", "value": ""}, {"name": "scope", "type": "hidden", "value": "internal-catalog-7"}]}
        payload = scan(site, {}, [form])
    assert "error_message" in {f["injection_proof"] for f in payload["findings"]}
    assert "internal-cat" not in repr(payload)


def test_post_waits_for_its_own_switch_and_an_earlier_result_stays():
    with FakeSite({"/contact": PLAIN, "/search": search}) as site:
        payload = scan(site, {"/contact": ("POST", {"message": "hi"}), "/search": {"q": "shoes"}})
    assert {h.method for h in site.hits} == {"GET"}
    assert results(payload)[("/contact", "message")] == (None, None)


def posted(site) -> dict:
    """path -> POSTs, from the site's own log."""
    out: dict = {}
    for hit in site.hits:
        if hit.method == "POST":
            out[hit.path] = out.get(hit.path, 0) + 1
    return out


def test_form_and_json_fields_are_tested_with_their_own_switch():
    form = {"method": "POST", "enctype": "application/x-www-form-urlencoded"}
    with FakeSite({"/find": search, "/contact": PLAIN, "/api/filter": filtered, "/search": search}) as site:
        forms = [{**form, "action": site.url + "/find", "found_at": site.url,
                  "inputs": [{"name": "q", "type": "text"}, {"name": "go", "type": "submit", "value": "Find"}]},
                 {**form, "action": site.url + "/contact", "found_at": site.url,
                  "inputs": [{"name": "message", "type": "textarea"}, {"name": "send", "type": "submit", "value": "Send"}]}]
        payload = scan(site, {"/api/filter": ("POST", {"brand": "red"}, "json"), "/search": {"q": "shoes"}}, forms,
                       PROBE_URL_FIELDS=False, PROBE_BODY_FIELDS=True)
        sent = posted(site)
    assert {h.method for h in site.hits} == {"POST"}, "a GET page waits for its own switch"
    assert {(f["path"], f["injection_field"], f["injection_class"], f["injection_position"], f["http_method"])
            for f in payload["findings"]} == {("/find", "q", "query_injection", "body", "POST"),
                                              ("/api/filter", "brand", "nosql_injection", "body", "POST")}
    assert results(payload)[("/contact", "message")] == ("quiet", "")
    assert {p["path"]: p["posts_sent"] for p in payload["posts"]} == sent
    assert payload["summary"]["posts_sent"] == sum(sent.values()) == payload["summary"]["requests_sent"]
    assert all(h.fields["go"] == "Find" for h in site.to("/find"))


def test_a_post_that_could_change_every_row_never_carries_a_wider_value():
    with FakeSite({"/cart/update": search, "/shop/filter": search}) as site:
        scan(site, {path: ("POST", {"q": "shoes"}, "form") for path in ("/cart/update", "/shop/filter")},
             PROBE_BODY_FIELDS=True)
        said = {path: " ".join(f"{k}={v}" for h in site.to(path) for k, v in h.fields.items())
                for path in ("/cart/update", "/shop/filter")}
    wider = {path: re.search(r"\bor\b[^=]*=|\$ne|=\*(?: |$)", text) for path, text in said.items()}
    assert said["/cart/update"] and wider["/cart/update"] is None
    assert re.search(r"\bor\b[^=]*=", said["/shop/filter"]) and "$ne" in said["/shop/filter"]


def test_the_record_of_posts_survives_a_failure_after_them(monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError
    pages = {"/contact": ("POST", {"message": "hi"}, "form")}
    with FakeSite({"/contact": PLAIN}) as site:
        monkeypatch.setattr(scanner.normalizers, "field_entry", broken)
        payload = scan(site, pages, PROBE_BODY_FIELDS=True)
        assert payload["summary"]["error"] == "RuntimeError"
        assert {p["path"]: p["posts_sent"] for p in payload["posts"]} == posted(site) != {}


def test_no_switch_no_request():
    with FakeSite({"/search": search}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}}, PROBE_URL_FIELDS=False)
        assert site.hits == []
        scan(site, {"/search": {"q": "shoes"}}, QUERY=False, LDAP=False, TEMPLATE=False, NOSQL=False)
        assert site.hits == []
    assert results(payload) == {("/search", "q"): (None, None)}
    assert not cb.coverage_report().degraded


def test_an_excluded_host_gets_nothing():
    with FakeSite({"/search": search}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}}, ROE_ENABLED=True, ROE_EXCLUDED_HOSTS=["127.0.0.1"])
    assert site.hits == [] and payload["findings"] == []


def test_no_value_from_the_never_sent_list_and_no_host_but_the_marker():
    with FakeSite({"/search": search, "/safe": safe}) as site:
        scan(site, {"/search": {"q": "shoes"}, "/safe": {"q": "shoes"}}, REDIRECT=True)
    for hit in site.hits:
        for name, value in hit.query:
            for text in (name, value):
                assert not re.search(FORBIDDEN["separator"], text) and not re.search(FORBIDDEN["sql comment"], text)
                assert not re.search(r"\b(union|select|insert|update|delete|drop|sleep)\b", text, re.I)


# --- the engagement's rules ------------------------------------------------------

def test_a_closed_window_labels_and_keeps(monkeypatch, capsys):
    monkeypatch.setattr(scanner, "_window_open", lambda settings: False)
    with FakeSite({"/search": search}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}})
    assert site.hits == [] and results(payload) == {("/search", "q"): (None, None)}
    assert payload["fields"][0]["hints"] == ["query"]
    assert SOURCE in cb.coverage_report().degraded_sources
    assert "outside the RoE time window" in capsys.readouterr().out


def test_a_window_that_closes_during_the_tests_ends_them(monkeypatch):
    with FakeSite({**dict.fromkeys(many(9), PLAIN)}) as site:
        monkeypatch.setattr(scanner, "_window_open", lambda settings: len(site.hits) < 12)
        payload = scan(site, many(9), WORKERS=1)
        assert len(site.hits) == 12
    assert ("skipped", "stopped") in results(payload).values()
    assert kept_hosts()


def test_a_stop_ends_the_tests_and_keeps_what_is_done(monkeypatch):
    with FakeSite({"/a": search, **dict.fromkeys(many(5), PLAIN)}) as site:
        monkeypatch.setattr(shutdown, "stop_requested", lambda: any(h.path == "/p001" for h in site.hits))
        payload = scan(site, {"/a": {"q": "shoes"}, **many(5)}, WORKERS=1)
        assert len(site.to("/p001")) == 1 and not site.to("/p002")
    assert [f["path"] for f in payload["findings"]] == ["/a"]
    assert results(payload)[("/p002", "word")] == ("skipped", "stopped") and kept_hosts()


# --- limits ----------------------------------------------------------------------

def test_the_field_limit_takes_the_best_fields_and_keeps_the_host():
    pages = {**many(12), "/z": {"q": "shoes"}, "/y": {"utm_source": "mail"}}
    with FakeSite({**dict.fromkeys(pages, PLAIN), "/z": search}) as site:
        payload = scan(site, pages, MAX_FIELDS_PER_HOST=10)
        assert len({h.path for h in site.hits}) == 10 and site.to("/z") and not site.to("/y")
    said = results(payload)
    assert said[("/z", "q")] == ("reacted", "") and said[("/y", "utm_source")] == ("skipped", "budget")
    assert payload["summary"]["skipped"] == {"budget": 4} and kept_hosts()


def test_no_limit_is_passed_on_the_wire():
    with FakeSite({"/search": search, **dict.fromkeys(many(40), PLAIN)}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}, **many(40)}, MAX_REQUESTS_PER_FIELD=20, WORKERS=8,
                       MAX_REQUESTS_TOTAL=100)
        assert len(site.hits) == 100
        changed = [h for h in site.to("/search") if h.query != [("q", "shoes")]]
        assert 0 < len(changed) <= 20
    assert ("skipped", "budget") in results(payload).values()


def test_the_second_try_after_a_429_counts_too():
    with FakeSite({"/search": page("slow down", 429, **{"Retry-After": "1"})}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}}, MAX_REQUESTS_TOTAL=100)
    assert payload["summary"]["requests_sent"] == len(site.hits)
    assert results(payload)[("/search", "q")] == ("blocked", "")


@pytest.mark.parametrize("name,low,high", [(k, b[0], b[1]) for k, b in scanner.BOUNDS.items()])
def test_numbers_stay_inside_their_bounds(name, low, high):
    attribute = {"MAX_RPS": "rps", "WORKERS": "workers", "TIMEOUT": "timeout", "MAX_FIELDS_PER_HOST": "per_host",
                 "MAX_REQUESTS_PER_FIELD": "per_field", "MAX_REQUESTS_TOTAL": "total"}[name[len("INJECTION_POINT_SCAN_"):]]
    def value(raw):
        return getattr(scanner.config({name: raw}), attribute)
    assert (value(low - 1), value(-5), value(high + 1), value(10 ** 9)) == (low, low, high, high)
    assert value("no number") == value(None) == value(float("nan")) == scanner.BOUNDS[name][2]


def test_a_slower_engagement_ceiling_wins_over_the_lowest_rate():
    assert scanner.config({"ROE_ENABLED": True, "ROE_GLOBAL_MAX_RPS": 0.5}).rps == 0.5
    assert scanner.config({"ROE_ENABLED": False, "ROE_GLOBAL_MAX_RPS": 0.5}).rps == 5


def test_one_clock_for_every_group_of_a_batch():
    assert client.pacer(3) is client.pacer(3) and client.pacer(3) is not prober._pacer_for(3)


# --- switches --------------------------------------------------------------------

def test_names_off_sends_no_changed_name_and_fewer_requests():
    counts = {}
    for on in (True, False):
        with FakeSite({"/search": search, **dict.fromkeys(many(5), PLAIN)}) as site:
            scan(site, {"/search": {"q": "shoes"}, **many(5)}, PROBE_NAMES=on)
            # `word[$ne]` is an operator on the value, not another name.
            changed = [h for h in site.hits if h.path != "/search" and not {"word", "word[$ne]"} & set(h.fields)]
            counts[on] = len(site.hits), len(changed)
    assert counts[True][1] and not counts[False][1]
    assert counts[False][0] < counts[True][0]


@pytest.mark.parametrize("on", [True, False])
def test_the_login_is_used_only_when_asked(on):
    with FakeSite({"/search": search}) as site:
        data = corpus(site.url, {"/search": {"q": "shoes"}})
        run_injection_point_scan(data, {**settings(USE_LOGIN=on), "AUTH_PROFILE": {
            "authType": "bearer", "authValue": "lab-token"}})
    assert {h.headers.get("authorization") for h in site.hits} == ({"Bearer lab-token"} if on else {None})


def go(hit):
    return 302, {"Location": hit.fields.get("next", "/")}, ""


def werkzeug(hit):
    try:
        return page(f"<p>{int(hit.fields['n']) * 2}</p>")
    except (KeyError, ValueError):
        return 500, {"Content-Type": "text/html"}, "<title>ValueError // Werkzeug Debugger</title><script>EVALEX = false</script>"


def test_a_redirect_and_an_error_page_are_findings_and_not_leads():
    pages = {"/go": {"next": "/shop"}, "/calc": {"n": "4"}, "/half": {"n": "4"}}
    with FakeSite({"/go": go, "/calc": werkzeug, "/half": lambda hit: page("oops", 500) if hit.fields.get("n") != "4"
                   else page("2"), "/shop": PLAIN}) as site:
        payload = scan(site, pages)
        assert not site.to("/shop")             # never followed
    found = {f["path"]: f for f in payload["findings"]}
    assert set(found) == {"/go", "/calc"} and len(payload["findings"]) == 2
    assert {(f["severity"], f["needs_agent_confirmation"], f["confidence"]) for f in found.values()} == {("low", False, 0.9)}
    assert (found["/go"]["injection_class"], found["/go"]["injection_payload"]) == (
        "open_redirect", "https://<random>.example/")
    assert (found["/calc"]["injection_class"], found["/calc"]["injection_engine"], found["/calc"]["injection_where"]) == (
        "verbose_error", "werkzeug", "value")
    assert (payload["summary"]["findings"], payload["summary"]["leads"]) == (2, 0)


def test_the_made_up_host_is_sent_and_never_looked_up(monkeypatch):
    asked, real = [], socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: asked.append(host) or real(host, *a, **k))
    with FakeSite({"/go": go}) as site:
        payload = scan(site, {"/go": {"next": "/shop"}})
        sent = {h.fields["next"] for h in site.hits if ".example" in h.fields.get("next", "")}
    assert len(sent) >= 2 and len(payload["findings"]) == 1
    assert set(asked) <= {"127.0.0.1"}


def test_redirect_off_sends_no_marker_host():
    with FakeSite({"/go": go}) as site:
        payload = scan(site, {"/go": {"next": "/shop"}}, REDIRECT=False)
        assert payload["findings"] == [] and not [h for h in site.hits if ".example" in str(h.query)]


def test_redirect_alone_asks_only_fields_that_can_redirect():
    alone = {"QUERY": False, "LDAP": False, "TEMPLATE": False, "NOSQL": False}
    with FakeSite({"/go": go, "/search": search}) as site:
        payload = scan(site, {"/go": {"next": "/shop"}, "/search": {"q": "shoes"}}, **alone)
        assert not site.to("/search") and len(payload["findings"]) == 1
    assert results(payload) == {("/go", "next"): ("reacted", ""), ("/search", "q"): (None, None)}


def test_a_group_that_is_off_sends_none_of_its_values():
    marks = {"QUERY": "'", "LDAP": "\\", "TEMPLATE": "{{", "NOSQL": "$ne"}
    for off, mark in marks.items():
        with FakeSite({"/safe": lambda hit: page(str(sorted(hit.query)))}) as site:
            scan(site, {"/safe": {"q": "shoes"}}, **{off: False})
        text = [n + v for h in site.hits for n, v in h.query]
        # The template polyglot holds a quote of its own.
        seen = [t for t in text if mark in t and not (off == "QUERY" and "<%'" in t)]
        assert not seen, (off, seen[:2])


def test_workers_change_nothing_but_the_time():
    def found(workers):
        with FakeSite({"/search": search, "/s2": search, **dict.fromkeys(many(6), PLAIN)}) as site:
            payload = scan(site, {"/search": {"q": "shoes"}, "/s2": {"q": "hat"}, **many(6)}, WORKERS=workers)
        return [(f["path"], f["injection_proof"]) for f in payload["findings"]], results(payload)
    assert found(1) == found(8)


def test_the_timeout_ends_a_slow_answer():
    release = threading.Event()
    def slow(_hit):
        release.wait(6)
        return PLAIN
    with FakeSite({"/slow": slow}) as site:
        started = time.monotonic()
        payload = scan(site, {"/slow": {"q": "x"}}, TIMEOUT=2)
        took = time.monotonic() - started
        release.set()
    assert results(payload)[("/slow", "q")] == ("skipped", "unreachable") and took < 12 and kept_hosts()


# --- a site that defends itself, or is gone --------------------------------------

def test_a_firewall_is_blocked_never_quiet_and_the_host_is_left_alone():
    def firewall(hit):
        return PLAIN if hit.query in ([("word", "x")], []) else page("no", 403)
    pages = many(40)
    with FakeSite(dict.fromkeys(pages, firewall)) as site:
        payload = scan(site, pages, WORKERS=1, PROBE_NAMES=False)
        assert len({h.path for h in site.hits}) == scanner.MAX_BLOCKED_IN_A_ROW
    assert set(results(payload).values()) == {("blocked", "")} and payload["summary"]["blocked"] == 40
    assert payload["findings"] == [] and kept_hosts()


def test_protected_pages_are_no_firewall():
    """A page that refuses its own normal request counts once, whatever its fields."""
    private = {f"/m{i}": {f"f{n}": "x" for n in range(12)} for i in range(3)}
    with FakeSite({**dict.fromkeys(private, page("log in", 403)), "/search": search}) as site:
        payload = scan(site, {**private, "/search": {"q": "shoes"}}, WORKERS=1)
    assert [f["path"] for f in payload["findings"]] == ["/search"]


def test_archived_pages_come_last_and_a_gone_one_costs_two_requests():
    with FakeSite({"/old/search": search, "/old/safe": safe, "/new": PLAIN}) as site:
        data = corpus(site.url, {"/old/gone": {"q": "x"}, "/old/search": {"q": "shoes"}, "/old/safe": {"q": "shoes"},
                                 "/old/fetch": {"image_url": "https://a.example/i.png"}}, sources=("gau",))
        live = corpus(site.url, {"/new": {"word": "x"}})["resource_enum"]["by_base_url"][site.url]["endpoints"]
        data["resource_enum"]["by_base_url"][site.url]["endpoints"].update(live)
        payload = run_injection_point_scan(data, settings(WORKERS=1))[SOURCE]
        assert site.hits[0].path == "/new"
        assert len(site.to("/old/gone")) == len(site.to("/old/fetch")) == 2
    said = results(payload)
    assert said[("/old/gone", "q")] == said[("/old/fetch", "image_url")] == ("skipped", "gone")
    assert said[("/old/safe", "q")] == ("quiet", "")
    found = {f["path"]: f for f in payload["findings"]}
    assert set(found) == {"/old/search", "/old/fetch"} and found["/old/fetch"]["confidence"] == 0.2
    # Gone is an answer: an old lead on that page may be pruned.
    assert not kept_hosts()


def test_a_test_that_finds_an_archived_page_alive_makes_its_lead_normal():
    with FakeSite({"/old/fetch": PLAIN}) as site:
        payload = scan(site, {"/old/fetch": {"image_url": "https://a.example/i.png"}}, sources=("gau",))
    [lead] = payload["findings"]
    assert lead["confidence"] == 0.3 and "archives" not in lead["description"]


# --- failures --------------------------------------------------------------------

def test_one_broken_page_never_costs_the_others(monkeypatch, capsys):
    real = scanner._test_page
    def broken(work, *args):
        if work.target.path == "/p001":
            raise RuntimeError("SECRET-DETAIL")
        return real(work, *args)
    monkeypatch.setattr(scanner, "_test_page", broken)
    with FakeSite({"/search": search, **dict.fromkeys(many(3), PLAIN)}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}, **many(3)})
    assert [f["path"] for f in payload["findings"]] == ["/search"] and kept_hosts()
    assert results(payload)[("/p001", "word")] == (None, None)
    out = capsys.readouterr().out
    assert "RuntimeError" in out and "SECRET" not in out


@pytest.mark.parametrize("module,name", [(collect, "collect"), (tester, "identify"), (tester, "learn"), (scanner, "plan")])
def test_nothing_ever_leaves_the_module(monkeypatch, module, name):
    def boom(*_args, **_kwargs):
        raise ValueError("SECRET-DETAIL")
    monkeypatch.setattr(module, name, boom)
    with FakeSite({"/search": search}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}})
    assert payload["findings"] == [] and cb.coverage_report().degraded


def test_the_labels_survive_a_test_phase_that_fails(monkeypatch):
    monkeypatch.setattr(scanner, "plan", lambda *_a: 1 / 0)
    with FakeSite({}) as site:
        payload = scan(site, {"/link/preview": {"url": "https://a.example/"}})
    assert [f["injection_class"] for f in payload["findings"]] == ["ssrf"]


@pytest.mark.parametrize("content", [None, "", '{"literals": [{"text": "x"'])
def test_without_the_message_list_the_other_proofs_still_work(monkeypatch, tmp_path, content):
    path = tmp_path / "messages.json"
    if content is not None:
        path.write_text(content)
    monkeypatch.setattr(scanner, "MessageList", lambda: messages.MessageList(path))
    with FakeSite({"/search": search}) as site:
        payload = scan(site, {"/search": {"q": "shoes"}})
    assert payload["summary"]["messages_loaded"] is False
    assert [f["injection_proof"] for f in payload["findings"]] == ["boolean"]
    assert SOURCE in cb.coverage_report().degraded_sources


# --- the log ---------------------------------------------------------------------

def test_the_log_holds_counts_only(capsys):
    pages = {"/search": {"q": "shoes"}, "/link/preview": {"url": "https://a.example/"}, "/logout": {"id": "1"}}
    with FakeSite({"/search": search, "/link/preview": page("no", 403)}) as site:
        scan(site, pages, MAX_FIELDS_PER_HOST=10)
    out = capsys.readouterr().out
    for word in ("127.0.0.1", "http", "search", "shoes", "preview", "logout", "a.example", "'q'", '"q"'):
        assert word not in out, word
    assert all(re.match(r"\[[*+!-]\]\[InjectionPoints\] ", line) for line in out.splitlines())
    assert "field(s) blocked by the site: not checked, not clean" in out


def test_the_log_of_a_host_that_goes_down_does_not_name_it(capsys):
    with FakeSite({}) as site:
        gone = corpus(site.url, many(12))
    payload = run_injection_point_scan(gone, settings())[SOURCE]
    out = capsys.readouterr().out
    assert "[!][Host] one host unreachable" in out and "127.0.0.1" not in out
    assert {reason for _, reason in results(payload).values()} == {"unreachable"}


# --- the prober's two extensions -------------------------------------------------

def test_the_prober_without_the_new_arguments_asks_as_before():
    calls = []
    def transport(method, url, **kwargs):
        calls.append((method, url, kwargs))
        raise ConnectionError
    probe = prober.Prober({}, guard=lambda url: True, timeout=3, rps=0, transport=transport)
    probe.send("GET", "http://a.example/")
    assert set(calls[0][2]) == {"headers", "timeout", "proxies", "allow_redirects"}
    assert set(calls[0][2]["headers"]) == {"User-Agent", "Accept"} and probe.tool == "route_exposure"
    probe.send("POST", "http://a.example/", body=b"a=1", content_type="application/x-www-form-urlencoded")
    assert calls[1][2]["data"] == b"a=1"
    assert calls[1][2]["headers"]["Content-Type"] == "application/x-www-form-urlencoded"


def test_captured_traffic_carries_this_modules_name(monkeypatch):
    from helpers import proxy_routing
    seen = []
    monkeypatch.setattr(proxy_routing, "get_capture_routing", lambda tool: seen.append(tool) or (None, None))
    with FakeSite({"/safe": safe}) as site:
        scan(site, {"/safe": {"q": "shoes"}})
    assert set(seen) == {SOURCE}
