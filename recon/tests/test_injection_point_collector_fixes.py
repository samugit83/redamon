"""What the injection point scan added to the collectors, and that nobody else
sees a difference: every key other readers use is byte for byte what it was."""
from __future__ import annotations

import copy

import pytest

from recon.helpers.resource_enum import merge_openapi_into_by_base_url
from recon.helpers.resource_enum.form_helpers import parse_forms_from_html

BASE = "https://api.example"
NEW_KEYS = ("declared_value", "declared_url")


def _merge(operation, method="POST", by_base=None):
    payload = {"operations": [{"baseurl": BASE, "path": "/hook", "method": method, "source_url": BASE + "/spec",
                               "operation": operation}], "documents": []}
    merged, _ = merge_openapi_into_by_base_url(payload, by_base if by_base is not None else {})
    return merged[BASE]["endpoints"]["/hook"]


def _query(**schema):
    return {"parameters": [{"name": "f", "in": "query", "schema": schema}]}


def test_a_url_example_is_kept_beside_the_encoded_sample():
    [param] = _merge(_query(type="string", example="https://site.example/a"), "GET")["parameters"]["query"]
    assert param["declared_value"] == "https://site.example/a"
    assert param["sample_values"] == ["1"]


@pytest.mark.parametrize("schema, expected", [
    ({"default": 5}, "5"), ({"enum": ["asc", "desc"]}, "asc"), ({"default": True}, "true"),
    ({"example": "x" * 257}, None), ({"example": "a\nb"}, None), ({"example": {"a": 1}}, None), ({}, None),
])
def test_declared_value_is_one_short_line_or_absent(schema, expected):
    [param] = _merge(_query(**schema), "GET")["parameters"]["query"]
    assert param.get("declared_value") == expected


def test_format_uri_is_told_apart_from_a_name_that_only_sounds_like_one():
    [param] = _merge(_query(type="string", format="uri"), "GET")["parameters"]["query"]
    assert param["declared_url"] is True
    [param] = _merge(_query(type="string"), "GET")["parameters"]["query"]
    assert "declared_url" not in param


def test_a_crawled_field_learns_the_declaration_and_keeps_everything_else():
    crawled = {"name": "f", "type": "string", "sample_values": ["seen"], "category": "other"}
    by_base = {BASE: {"base_url": BASE, "summary": {"total_endpoints": 1, "total_parameters": 1, "methods": {},
                                                    "categories": {}},
                      "endpoints": {"/hook": {"methods": ["GET"], "sources": ["katana"],
                                              "parameters": {"query": [copy.deepcopy(crawled)], "body": [], "path": []}}}}}
    [param] = _merge(_query(type="string", format="uri", example="https://site.example/a"), "GET",
                     by_base)["parameters"]["query"]
    assert {k: v for k, v in param.items() if k not in NEW_KEYS} == crawled
    assert param["declared_value"] == "https://site.example/a" and param["declared_url"] is True


@pytest.mark.parametrize("operation, formats", [
    ({"requestBody": {"content": {"application/json": {}, "application/x-www-form-urlencoded": {}}}}, ["json", "form"]),
    ({"requestBody": {"content": {"multipart/form-data": {}}}}, ["multipart"]),
    ({"parameters": [{"name": "a", "in": "formData"}]}, ["form"]),
    ({"parameters": [{"name": "a", "in": "formData"}], "consumes": ["multipart/form-data"]}, ["multipart"]),
    ({"parameters": [{"name": "a", "in": "body", "schema": {}}]}, ["json"]),
    ({"parameters": [{"name": "a", "in": "body", "schema": {}}], "consumes": ["application/xml"]}, None),
    ({}, None),
])
def test_body_formats_of_an_operation(operation, formats):
    assert _merge(operation)["openapi"]["POST"].get("body_formats") == formats


def test_the_old_keys_of_a_declared_parameter_are_unchanged():
    [param] = _merge({"requestBody": {"content": {"application/json": {"schema": {
        "required": ["link"], "properties": {"link": {"type": "string", "format": "uri",
                                                      "example": "https://site.example/a"}}}}}}})["parameters"]["body"]
    assert {k: v for k, v in param.items() if k not in NEW_KEYS} == {
        "name": "link", "type": "url", "category": "other", "required": True}


FORM = """<form action="/s" method="post"><select name="sort"><option value="">Choose</option>
<option value="price">Price</option><option value="name">Name</option></select>
<select name="lang"><option value="en">EN</option><option value="it" selected>IT</option><option value="fr"></select>
<select name="empty"></select>
<textarea name="note">Dear
all</textarea> loose text <input name="q" value="shoes"><input type="hidden" name="scope" value="public"></form>
<option value="outside">"""


def test_select_and_textarea_say_what_a_browser_would_send():
    inputs = {i["name"]: i for i in parse_forms_from_html(FORM, "https://site.example/")[0]["inputs"]}
    assert {n: i.get("default_value") for n, i in inputs.items()} == {
        "sort": "price", "lang": "it", "empty": "", "note": "Dear\nall", "q": None, "scope": None}


def test_the_form_keys_other_readers_use_are_unchanged():
    # The serialized scan reads `value`: a new text there would be a new input for it.
    inputs = [{k: v for k, v in i.items() if k != "default_value"}
              for i in parse_forms_from_html(FORM, "https://site.example/")[0]["inputs"]]
    empty = {"value": "", "required": False}
    assert inputs == [
        {"name": "sort", "type": "select", **empty}, {"name": "lang", "type": "select", **empty},
        {"name": "empty", "type": "select", **empty}, {"name": "note", "type": "textarea", **empty},
        {"name": "q", "type": "text", "value": "shoes", "required": False, "placeholder": ""},
        {"name": "scope", "type": "hidden", "value": "public", "required": False, "placeholder": ""}]


def test_a_huge_textarea_does_not_grow_the_recon_file():
    [form] = parse_forms_from_html(f"<form><textarea name=a>{'x' * 9000}</textarea></form>", "https://site.example/")
    assert len(form["inputs"][0]["default_value"]) == 256
