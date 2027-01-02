"""script_calls.py: what a page's own scripts write out, and what they do not."""
from __future__ import annotations

import time

import pytest

from recon.helpers.resource_enum import merge_script_calls
from recon.helpers.resource_enum.script_calls import MAX_CALLS, read_scripts

PAGE = "https://shop.example/stock/"
FIELDS = """<form><input id="town" value="Oslo"><input id="secret" type="password" value="s3cret">
<input id="mark" type="hidden" value="h1dden"><textarea id="note"></textarea></form>"""


def page(js, html=FIELDS):
    return read_scripts(f"<html><body>{html}<script>{js}</script></body></html>", PAGE)


def calls(js):
    return page(js)["calls"]


def one(js):
    [call] = calls(js)
    return call["method"], call["url"].removeprefix("https://shop.example"), call["body_format"], \
        [(p["name"], p["position"], p["value"]) for p in call["params"]]


@pytest.mark.parametrize("js", [
    """fetch("/api/find", {method: "POST", headers: {"Content-Type": "application/json"},
                           body: JSON.stringify({"city": document.getElementById("town").value})})""",
    """const box = document.querySelector('#town');
       async function send() { await window.fetch(`/api/find`, { method: 'post', body: JSON.stringify({ city: box.value.trim() }) }); }""",
    """const API = "/api"; const city = document.getElementById("town").value; const payload = { city };
       fetch(API + "/find", { "method": "POST", body: JSON.stringify(payload) });""",
    """const API = "/api"; const body = JSON.stringify({city: $("#town").val()});
       fetch(`${API}/find`, {method: "POST", body});""",
    """axios.post("/api/find", {city: document.getElementById("town").value}).then(show)""",
    """axios({url: "/api/find", method: "post", data: {city: $('#town').val()}})""",
    """$.ajax({url: "/api/find", type: "POST", contentType: "application/json", data: JSON.stringify({city: $("#town").val()})})""",
    """const x = new XMLHttpRequest(); x.open("POST", "/api/find"); // the "old" way
       x.setRequestHeader("Content-Type", "application/json"); x.send(JSON.stringify({city: "Oslo"}));""",
    """fetch("../api/find", {method: "POST", body: JSON.stringify({city: "Oslo", ...rest, [key]: 1, go() { return 1 }})})""",
])
def test_one_call_in_nine_spellings(js):
    assert one(js) == ("POST", "/api/find", "json", [("city", "body", "Oslo")])


@pytest.mark.parametrize("js, expected", [
    ("""$.post("/find", {city: "Oslo", page: 2})""", ("POST", "/find", "form", [("city", "body", "Oslo"), ("page", "body", "2")])),
    ("""fetch("/find", {method: "POST", body: new URLSearchParams({city: "Oslo"})})""", ("POST", "/find", "form", [("city", "body", "Oslo")])),
    ("""fetch("/find?q=" + encodeURIComponent(text) + "&sort=name")""", ("GET", "/find", "", [("q", "query", ""), ("sort", "query", "name")])),
    ("""fetch(`/find?q=${encodeURIComponent(box.value)}`)""", ("GET", "/find", "", [("q", "query", "")])),
    ("""fetch("/find?" + new URLSearchParams({q: text}))""", ("GET", "/find", "", [("q", "query", "")])),
    ("""axios.get("/find", {params: {q: "lamp"}})""", ("GET", "/find", "", [("q", "query", "lamp")])),
    ("""$.getJSON("/find", {q: "lamp"})""", ("GET", "/find", "form", [("q", "query", "lamp")])),
    ("""fetch("https://api.shop.example:8443/x", {method: "PATCH", body: JSON.stringify({n: true})})""",
     ("PATCH", "https://api.shop.example:8443/x", "json", [("n", "body", "true")])),
])
def test_other_calls(js, expected):
    method, url, kind, params = one(js)
    assert (method, url, "" if method == "GET" else kind, params) == (expected[0], expected[1], "" if method == "GET" else expected[2], expected[3])


@pytest.mark.parametrize("js", [
    "fetch(address, {method: 'POST', body: JSON.stringify({a: 1})})",               # only the script knows it
    "fetch('/item/' + id + '/x', {method: 'POST', body: JSON.stringify({a: 1})})",
    "fetch(`/item/${id}`, {method: 'POST', body: JSON.stringify({a: 1})})",
    "fetch('/news')",                                                                # carries no field
    "fetch('/save', {method: 'POST', body: data})",
    "fetch('/save', {method: 'POST', body: new FormData(form)})",
    "prefetch('/x?a=1')", "api.fetch('/x?a=1')", "popup.open('/help', 'Help')",
    "// fetch('/x', {method: 'POST', body: JSON.stringify({a: 1}",                   # never closed
    "fetch('javascript:alert(1)?a=1')", "fetch('mailto:a@site.example?subject=x')",
    "let u = '/a'; let u = '/b'; fetch(u + '?a=1')",                                 # which of the two?
    "const a = b; const b = a; fetch(a, {method: 'POST', body: JSON.stringify({x: a})})",
])
def test_what_is_not_written_out_is_left_alone(js):
    assert calls(js) == []


def test_what_a_hidden_or_password_field_holds_stays_out():
    [call] = calls("""fetch("/x", {method: "POST", body: JSON.stringify({
        p: document.getElementById("secret").value, m: document.getElementById("mark").value})})""")
    assert [(p["name"], p["value"], p["input_type"]) for p in call["params"]] == [("p", "", "password"), ("m", "", "hidden")]


def test_only_scripts_of_the_page_are_read():
    call = "fetch('/x?a=1')"
    read = read_scripts(f"<pre>{call}</pre><script type='text/template'>{call}</script>"
                        f"<script src='/app.js?v=3'>{call}</script><p onclick=\"{call}\">", PAGE)
    assert read["calls"] == [] and read["files"] == ["https://shop.example/app.js"]
    assert len(read_scripts(f"<script type='module'>{call}</script>", PAGE)["calls"]) == 1


def test_the_types_json_needs():
    [call] = calls("fetch('/x', {method: 'POST', body: JSON.stringify({n: 3, f: 1.5, b: false, l: [], o: {}, s: 'a', c: Number(v)})})")
    assert [p["type"] for p in call["params"]] == ["integer", "number", "boolean", "array", "object", "", "number"]


@pytest.mark.parametrize("js", [
    "fetch(" * 60000, "fetch('/x', {" * 30000, "const a = " * 40000 + "fetch(a)", "'" * 400000, "fetch('/a?b=1');" * 30000,
])
def test_a_hostile_page_costs_no_time(js):
    begun = time.process_time()  # what it costs, not how long a busy machine takes for it
    assert len(calls(js)) <= MAX_CALLS
    assert time.process_time() - begun < 5


# --- merging ------------------------------------------------------------------

BASE = "https://shop.example"


def corpus(**endpoints):
    return {BASE: {"base_url": BASE, "summary": {"total_endpoints": len(endpoints), "total_parameters": 0},
                   "endpoints": {"/" + path: entry for path, entry in endpoints.items()}}}


def merged(js, by_base):
    return merge_script_calls([page(js)], by_base), by_base[BASE]["endpoints"]


SEND = "fetch('/find', {method: 'POST', body: JSON.stringify({city: 'Oslo'})})"


def test_a_new_endpoint():
    count, endpoints = merged(SEND, corpus())
    entry = endpoints["/find"]
    assert count == 1 and entry["methods"] == ["POST"] and entry["body_format"] == "json"
    assert entry["sources"] == ["page_script"] and entry["parameter_count"]["total"] == 1
    assert entry["parameters"]["body"] == [{"name": "city", "type": "string", "sample_values": ["Oslo"], "category": "other"}]


def test_a_page_the_crawler_saw_as_a_link_learns_its_method_and_field():
    seen = {"methods": ["GET"], "sources": ["katana"], "parameters": {"query": [], "body": [], "path": []}}
    _, endpoints = merged(SEND, corpus(find=seen))
    assert endpoints["/find"]["methods"] == ["GET", "POST"] and endpoints["/find"]["sources"] == ["katana", "page_script"]


def test_a_declared_route_the_page_calls_is_observed():
    seen = {"methods": ["POST"], "sources": ["openapi"], "declared_only": True,
            "parameters": {"query": [], "body": [{"name": "city", "type": "string"}], "path": []}}
    _, endpoints = merged(SEND, corpus(find=seen))
    assert endpoints["/find"]["declared_only"] is False
    assert endpoints["/find"]["parameters"]["body"] == [{"name": "city", "type": "string", "sample_values": ["Oslo"]}]


def test_a_form_to_the_same_address_keeps_its_format():
    seen = {"methods": ["POST"], "sources": ["katana"], "parameters": {"query": [], "body": [{"name": "city"}], "path": []}}
    _, endpoints = merged(SEND, corpus(find=seen))
    assert "body_format" not in endpoints["/find"]


def test_a_host_the_run_did_not_reach_is_not_added():
    by_base = corpus()
    assert merge_script_calls([page("fetch('https://other.example/x?a=1')")], by_base) == 0
    assert list(by_base) == [BASE]


FILE = "fetch('../find', {method: 'POST', body: JSON.stringify({city: document.getElementById('town').value})})"


def test_a_script_file_is_read_with_the_page_that_loads_it():
    """The address counts from the page, and the element is the page's."""
    loading = read_scripts(FIELDS + "<script src='/static/js/app.js?v=3'></script>", PAGE)
    by_base = corpus()
    assert merge_script_calls([loading], by_base, {"https://shop.example/static/js/app.js?v=3": FILE}) == 1
    [field] = by_base[BASE]["endpoints"]["/find"]["parameters"]["body"]
    assert (field["name"], field["sample_values"]) == ("city", ["Oslo"])


def test_a_script_file_no_read_page_loads_still_names_its_fields():
    by_base = corpus()
    assert merge_script_calls([], by_base, {"https://shop.example/static/app.js": FILE.replace("../", "/")}) == 1
    [field] = by_base[BASE]["endpoints"]["/find"]["parameters"]["body"]
    assert (field["name"], field["sample_values"]) == ("city", [])
