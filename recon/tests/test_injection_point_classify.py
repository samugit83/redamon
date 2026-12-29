"""Labels: which field is probably an address the server opens, a query, a template."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from recon.helpers.resource_enum.classification import classify_parameter, infer_parameter_type
from recon.injection_points import classify
from recon.injection_points.collect import BODY, QUERY, Field, Target

LABELLED = json.loads((Path(__file__).parent / "fixtures" / "injection_point_field_names.json").read_text())


def labelled(method, path, name, value="", *, body_format="form", declared_url=False, type=None):
    position = BODY if method == "POST" else QUERY
    field = Field(name=name, position=position, value=value, declared_url=declared_url,
                  type=type or infer_parameter_type(name, [value] if value else []), category=classify_parameter(name))
    target = Target("https://site.example", path, method, body_format=body_format if method == "POST" else "")
    target.fields[(name, position)] = field
    classify.classify(target)
    return field, target


def fetched(row):
    return "url_fetch" in labelled(*row)[0].hints


def test_there_are_150_labelled_names():
    assert sum(len(v) for v in LABELLED.values()) >= 150


@pytest.mark.parametrize("row", LABELLED["traps"], ids=lambda r: f"{r[2]}={r[3]}")
def test_no_trap_is_taken_for_an_address_the_server_opens(row):
    assert not fetched(row)


def test_nine_of_ten_labelled_names_are_right():
    rows = [(r, True) for r in LABELLED["fetched"]] + [(r, False) for r in LABELLED["not_fetched"]]
    wrong = [r for r, expected in rows if fetched(r) is not expected]
    assert len(wrong) <= len(rows) // 10, wrong


@pytest.mark.parametrize("method, path, name, value, extra, reasons, subtype", [
    ("POST", "/settings/webhook", "callback_url", "", {}, ["name", "route"], "webhook"),
    ("POST", "/profile/avatar", "avatar_url", "", {}, ["name", "route"], "media"),
    ("POST", "/export/pdf", "url", "", {}, ["name", "route"], "document_render"),
    ("GET", "/link/preview", "url", "https://site.example/a", {}, ["name", "value_is_url", "route"], "link_preview"),
    ("POST", "/import/feed", "feed", "", {}, ["name", "route"], "import_feed"),
    ("POST", "/api/v1/partners", "site_link", "", {"declared_url": True}, ["name", "declared_url"], "link_preview"),
    ("POST", "/jobs", "image", "https://site.example/a.png", {}, ["name", "value_is_url"], "media"),
    ("GET", "/screenshot", "target", "https://site.example/", {}, ["value_is_url", "route"], "document_render"),
    ("GET", "/proxy", "url", "", {}, ["name", "route"], "generic"),
])
def test_two_reasons_make_a_lead(method, path, name, value, extra, reasons, subtype):
    field, target = labelled(method, path, name, value, **extra)
    assert field.hint_reasons == reasons and classify.is_ssrf_lead(field)
    assert classify.subtype(field, target) == subtype


@pytest.mark.parametrize("row", [
    ("POST", "/jobs", "image_url", ""),                       # one reason: a hint
    ("GET", "/login", "next", "https://site.example/home"),   # a redirect, whatever its value
    ("GET", "/login", "return_url", "https://site.example/"),
    ("GET", "/embed/login", "next", "https://site.example/home"),
    ("GET", "/pdf/login", "return_url", "https://site.example/home"),
    ("GET", "/api/feed.js", "callback", "jsonp123"),
])
def test_one_reason_or_a_redirect_is_no_lead(row):
    assert not classify.is_ssrf_lead(labelled(*row)[0])


@pytest.mark.parametrize("row", [
    ("POST", "/api/monitors", "target_url", "https://a.example/health"),
    ("POST", "/api/jobs", "destination_url", "https://a.example/in"),
    ("GET", "/screenshot", "target", "https://a.example/"),
])
def test_what_the_server_works_on_is_a_lead(row):
    assert classify.is_ssrf_lead(labelled(*row)[0])


@pytest.mark.parametrize("path, reasons", [
    ("/tools/url-test", ["value_is_url", "route"]),
    ("/validate/links", ["value_is_url", "route"]),
    ("/link", ["value_is_url"]),                    # as often the way out of the site
    ("/status", ["value_is_url"]),
])
def test_a_route_that_checks_an_address_is_a_reason(path, reasons):
    assert labelled("GET", path, "u", "https://a.example/")[0].hint_reasons == reasons


@pytest.mark.parametrize("value, lead", [
    ("", True), ("https://a.example/x.png", True), ("/img/a.png", True), ("a.example", True), ("[::1]", True),
    ("katana", True),                               # a crawler typed it
    ("front-door", False), ("NEWS", False),
])
def test_a_value_that_is_no_address_outweighs_the_name(value, lead):
    assert classify.is_ssrf_lead(labelled("POST", "/import/gallery", "image", value)[0]) is lead


@pytest.mark.parametrize("name, value, body_format, lead", [
    ("destination", "https://a.example/in", "json", True),
    ("destination", "https://a.example/in", "form", False),     # a browser may be sent there
    ("destination", "WAREHOUSE-7", "json", False),
    ("next", "https://a.example/in", "json", False),
])
def test_no_browser_follows_an_address_in_a_json_body(name, value, body_format, lead):
    assert classify.is_ssrf_lead(labelled("POST", "/api/v1/jobs", name, value, body_format=body_format)[0]) is lead


@pytest.mark.parametrize("row, hints", [
    (("GET", "/login", "next", "/home"), ["redirect"]),
    (("GET", "/api/feed.js", "callback", "jsonp123"), []),
    (("GET", "/shop", "q", "shoes"), ["query"]),
    (("GET", "/shop", "id", "7"), ["query"]),
    (("GET", "/shop", "utm_source", "news"), []),
    (("GET", "/shop", "filter[price]", "7"), ["query", "nosql"]),
    (("POST", "/mail", "subject", ""), ["template"]),
    (("GET", "/staff/directory", "name", "ada"), ["ldap"]),
    (("GET", "/staff", "uid", "7"), ["query", "ldap"]),
    (("GET", "/shop", "curl_version", "8"), []),
])
def test_hints(row, hints):
    assert labelled(*row)[0].hints == hints


def test_every_field_of_a_json_body_may_be_an_operator():
    assert "nosql" in labelled("POST", "/api/products", "brand", "acme", body_format="json")[0].hints
    assert "nosql" not in labelled("POST", "/api/products", "brand", "acme")[0].hints


def test_the_shared_classifier_still_calls_a_url_a_redirect_parameter():
    # agentic/prompts/ssrf_prompts.py and others read that category.
    assert classify_parameter("url") == "redirect_params"


@pytest.mark.parametrize("value, reasons", [
    ("", ["name", "value_is_url"]),                 # the graph keeps the fact, not the value
    ("https://cdn.example/a.png", ["name", "value_is_url"]),
    ("me.png", ["name"]),                           # a value seen now wins over what was held
])
def test_a_web_address_an_earlier_scan_saw_still_counts(value, reasons):
    target = Target("http://shop.example", "/account", "POST", "form")
    target.fields[("photo", BODY)] = Field("photo", BODY, value=value, held_url=True)
    classify.classify(target)
    assert target.fields[("photo", BODY)].hint_reasons == reasons
