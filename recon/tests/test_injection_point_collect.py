"""Fields out of the recon corpus: one per page, method, position and name."""
from __future__ import annotations

import copy

import pytest

from recon.injection_points import collect as collect_module
from recon.injection_points.collect import archive_only, collect, route_shape

BASE = "https://site.example"


def corpus(endpoints=None, forms=(), js=(), probe=None, chat=None):
    return {
        "resource_enum": {"by_base_url": {BASE: {"endpoints": endpoints or {}}}, "forms": list(forms)},
        "js_recon": {"endpoints": list(js)},
        "http_probe": {"by_url": probe or {}},
        "ai_surface_recon": {"by_url": {BASE: {"chat": chat}} if chat else {}},
    }


def endpoint(methods=("GET",), query=(), body=(), **extra):
    return {"methods": list(methods), "parameters": {"query": list(query), "body": list(body), "path": []}, **extra}


def param(name, *values, **extra):
    return {"name": name, "type": "string", "category": "other", "sample_values": list(values), **extra}


def form(action, method="GET", inputs=(), **extra):
    return {"action": BASE + action, "method": method, "found_at": BASE + "/", "inputs": list(inputs), **extra}


def text(name, value="", kind="text"):
    return {"name": name, "type": kind, "value": value, "required": False}


def one(data):
    [target] = collect(data).targets
    return target


def names(target):
    return [(f.name, f.position) for f in target.fields.values()]


def test_a_crawled_url_field_keeps_its_observed_value_as_it_is():
    # The crawler decoded it already: a second decode would turn 50%25 into 50%.
    [f] = one(corpus({"/s": endpoint(query=[param("q", "a%20b", "c")])})).fields.values()
    assert (f.name, f.position, f.value, f.value_from) == ("q", "query", "a%20b", "observed")


def test_a_declared_sample_is_decoded_once():
    [f] = one(corpus({"/s": endpoint(query=[param("q", "a%20b")], declared_only=True)})).fields.values()
    assert (f.value, f.value_from) == ("a b", "declared")


@pytest.mark.parametrize("samples, value, value_from", [
    (["seen"], "seen", "observed"),
    (["1"], "https://site.example/a", "declared"),   # the specification's own sample, encoded
    ([], "https://site.example/a", "declared"),
])
def test_an_observed_value_beats_the_declared_one(samples, value, value_from):
    p = param("u", *samples, declared_value="https://site.example/a", declared_url=True)
    [f] = one(corpus({"/s": endpoint(query=[p])})).fields.values()
    assert (f.value, f.value_from, f.declared_url) == (value, value_from, True)


def test_a_get_form_field_is_a_url_field_and_the_same_one_as_in_a_link():
    data = corpus({"/shop/search": endpoint(query=[param("q", "boots")], body=[param("q", input_type="text")]),
                   "/catalog/find": endpoint(body=[param("term", input_type="text")])},
                  forms=[form("/shop/search", inputs=[text("q", "shoes")]),
                         form("/catalog/find", inputs=[text("term", "jacket"), text("scope", "public", "hidden"),
                                                       text("go", "Find", "submit")])])
    catalog, shop = collect(data).targets
    assert names(shop) == [("q", "query")] and shop.fields[("q", "query")].value == "boots"
    assert names(catalog) == [("term", "query"), ("scope", "query")]
    assert (catalog.method, catalog.is_form, catalog.buttons) == ("GET", True, [("go", "Find")])
    assert [f.hidden for f in catalog.fields.values()] == [False, True]
    assert catalog.fields[("scope", "query")].value == "public"


def test_a_get_form_known_only_from_the_graph_is_a_url_form_too():
    target = one(corpus({"/find": endpoint(body=[param("term", input_type="text")])}))
    assert (target.method, names(target)) == ("GET", [("term", "query")])


def test_the_same_field_in_a_get_and_a_post_form_is_two_fields():
    data = corpus({"/x": endpoint(["GET", "POST"], body=[param("a", input_type="text")])},
                  forms=[form("/x", "GET", [text("a", "1")]), form("/x", "POST", [text("a", "2")])])
    assert [(t.method, names(t)) for t in collect(data).targets] == [("GET", [("a", "query")]), ("POST", [("a", "body")])]


@pytest.mark.parametrize("endpoint_extra, form_enctype, expected", [
    ({"openapi": {"POST": {"body_formats": ["form", "json"]}}}, None, "json"),
    ({"openapi": {"POST": {"body_formats": ["form"]}}, "body_format": "json"}, None, "form"),
    ({"body_format": "json", "form_enctype": "application/x-www-form-urlencoded"}, None, "json"),
    ({"form_enctype": "application/x-www-form-urlencoded"}, None, "form"),
    ({"form_enctype": "multipart/form-data"}, None, "multipart"),
    ({}, "application/x-www-form-urlencoded", "form"),
    ({}, "multipart/form-data; boundary=x", "multipart"),
    ({}, "text/plain", ""),
    ({}, None, ""),
])
def test_body_format_first_match_wins(endpoint_extra, form_enctype, expected):
    forms = [form("/x", "POST", [text("a")], enctype=form_enctype)] if form_enctype else []
    assert one(corpus({"/x": endpoint(["POST"], body=[param("a")], **endpoint_extra)}, forms)).body_format == expected


def test_an_upload_form_decides_for_the_whole_page():
    forms = [form("/x", "POST", [text("a")]), form("/x", "POST", [text("b", kind="file")], enctype="multipart/form-data")]
    target = one(corpus(forms=forms))
    assert target.body_format == "multipart" and target.fields[("b", "body")].input_type == "file"


def test_a_field_one_form_shows_is_not_hidden():
    forms = [form("/x", inputs=[text("a", "1", "hidden")]), form("/x", inputs=[text("a")])]
    [f] = one(corpus(forms=forms)).fields.values()
    assert (f.hidden, f.value) == (False, "1")


def test_js_recon_and_http_probe_add_fields_and_a_prefix_does_not():
    js = [{"type": "rest", "method": "GET", "resolved_url": BASE + "/api/items?kind=new", "parameters": ["kind"]},
          {"type": "rest", "method": "GET", "resolved_url": BASE + "/api/u/?id=1", "parameters": ["id"], "parameterized": True},
          {"type": "route", "method": "GET", "resolved_url": BASE + "/page?a=1", "parameters": ["a"]}]
    found = collect(corpus(js=js, probe={BASE: {"url": BASE + "/home?ref=x", "technologies": ["PHP"]}}))
    assert [(t.path, names(t)) for t in found.targets] == [("/api/items", [("kind", "query")]), ("/home", [("ref", "query")])]
    assert found.technologies == {BASE: {"PHP"}}


def test_pages_that_differ_only_in_an_id_open_each_field_once():
    data = corpus({"/item/1": endpoint(query=[param("tab")]),
                   "/item/2": endpoint(query=[param("tab"), param("ref")]),
                   "/item/9f8b1c2d-0000-4000-8000-000000000000": endpoint(query=[param("tab")])})
    assert {t.path: [f.name for f in t.open_fields()] for t in collect(data).targets} == {
        "/item/1": ["tab"], "/item/2": ["ref"], "/item/9f8b1c2d-0000-4000-8000-000000000000": []}


@pytest.mark.parametrize("path, shape", [
    ("/a/12/b", "/a/{}/b"), ("/a/0123456789abcdef", "/a/{}"), ("/a/v2/b", "/a/v2/b"), ("/a/decade", "/a/decade"), ("/", "/")])
def test_route_shape(path, shape):
    assert route_shape(path) == shape


@pytest.mark.parametrize("bad", ["", "a\x00b", "a\nb", "x" * 129, None, 7])
def test_a_name_that_is_not_one_short_line_is_dropped_and_counted(bad):
    found = collect(corpus({"/s": endpoint(query=[param("ok"), {"name": bad}])}))
    assert (names(found.targets[0]), found.dropped_names) == ([("ok", "query")], 1)


@pytest.mark.parametrize("sources, expected", [
    ({}, False), ({"sources": []}, False), ({"sources": ["gau"]}, True), ({"source": "urlscan"}, True),
    ({"sources": ["GAU", "paramspider"]}, True), ({"sources": ["gau", "katana"]}, False),
])
def test_archive_only(sources, expected):
    assert archive_only(sources) is expected


def test_a_live_source_makes_an_archived_page_live():
    pages = {"/old": endpoint(query=[param("q")], sources=["gau"]), "/also": endpoint(query=[param("q")], sources=["gau"])}
    found = collect(corpus(pages, forms=[form("/also", inputs=[text("q")])]))
    assert {t.path: t.archive_only for t in found.targets} == {"/old": True, "/also": False}


def test_the_archive_rule_is_the_partial_builders_one():
    from recon.injection_points.collect import ARCHIVES
    from recon.partial_recon_modules.graph_builders import ARCHIVE_ONLY
    listed = ARCHIVE_ONLY.rsplit("WHERE s IN [", 1)[1].split("]")[0]
    assert {s.strip(" '") for s in listed.split(",")} == ARCHIVES


def test_ai_marks_are_carried_and_a_quarantined_page_is_not_read():
    data = corpus({"/api/chat": endpoint(["POST"], body=[param("prompt")], ai_interface_type="llm-chat"),
                   "/ask": endpoint(["POST"], body=[param("text")], is_ai_rag_ingest=True),
                   "/bot": endpoint(["POST"], body=[param("text")]),
                   "/leak": endpoint(query=[param("token")], quarantined=True)}, chat={"path": "/bot"})
    found = {t.path: (t.ai_interface_type, t.ai_rag, t.ai_chat) for t in collect(data).targets}
    assert found == {"/api/chat": ("llm-chat", False, False), "/ask": ("", True, False), "/bot": ("", False, True)}


def test_a_put_route_is_read_with_its_own_method():
    target = one(corpus({"/u": endpoint(["GET", "PUT"], body=[param("site")])}))
    assert (target.method, names(target)) == ("PUT", [("site", "body")])


@pytest.mark.parametrize("junk", [{}, {"resource_enum": None}, {"resource_enum": {"by_base_url": {"x": 1}, "forms": [None, 3]}},
                                  {"js_recon": {"endpoints": {"a": 1}}, "http_probe": {"by_url": {"u": None}}}])
def test_a_corpus_with_holes_gives_no_field_and_no_error(junk):
    assert collect(junk).targets == []


def test_the_corpus_is_not_changed():
    data = corpus({"/s": endpoint(query=[param("q", "x")])}, forms=[form("/s", inputs=[text("q", "y")])])
    before = copy.deepcopy(data)
    collect(data)
    assert data == before


def test_half_a_surrogate_pair_is_no_name_and_no_value():
    assert not collect_module.valid_name("a\ud800b")
    assert collect_module._clean_value("a\ud800b") == ""


ADDRESS = "https://cdn.example/x.png"


@pytest.mark.parametrize("first, second", [((), (ADDRESS,)), ((ADDRESS,), ()), (("me.png",), (ADDRESS,))])
def test_a_page_of_the_same_shape_teaches_the_open_one_what_the_field_holds(first, second):
    found = collect(corpus({"/user/1/photo": endpoint(query=[param("photo", *first)]),
                            "/user/2/photo": endpoint(query=[param("photo", *second)])}))
    [field] = [f for t in found.targets for f in t.open_fields()]
    assert (field.value, field.value_from) == (ADDRESS, "observed")


def test_one_address_among_the_values_says_what_the_field_takes():
    assert one(corpus({"/a": endpoint(query=[param("image", "default", ADDRESS)])})).open_fields()[0].value == ADDRESS


def test_an_address_too_long_to_send_is_still_an_address():
    long = ADDRESS + "?" + "a" * 300
    for data in (corpus({"/a": endpoint(query=[param("image", long)])}),
                 corpus(forms=[form("/a", inputs=[text("image", long)])])):
        [field] = one(data).open_fields()
        assert (field.value, field.held_url) == ("", True)


def test_the_placeholder_of_a_specification_is_not_a_value_seen_now():
    # The graph stores a declared address as "1", next to the fact that it was one.
    [field] = one(corpus({"/a": endpoint(query=[param("mirror_url", "1", held_url=True)])})).open_fields()
    assert (field.value, field.held_url) == ("", True)
    [field] = one(corpus({"/a": endpoint(query=[param("page", "1")])})).open_fields()
    assert field.value == "1"


def test_the_page_the_redirects_end_on_is_read_too():
    found = collect(corpus(probe={BASE: {"url": BASE + "/", "technologies": ["PHP"],
                                         "final_url": BASE + "/welcome?image_url=" + ADDRESS}}))
    [target] = found.targets
    assert (target.path, target.open_fields()[0].value) == ("/welcome", ADDRESS)
    assert found.technologies == {BASE: {"PHP"}}


def test_a_leaked_link_is_never_a_page_whichever_tool_found_it():
    data = corpus({"/invite": endpoint(query=[param("image_url", ADDRESS)])},
                  forms=[form("/invite", "POST", [text("image_url", ADDRESS)]), form("/join", inputs=[text("q")])])
    data["urlscan"] = {"quarantined_urls": [{"base_url": BASE, "path": "/invite"}, None, {"path": "/x"}]}
    assert [t.path for t in collect(data).targets] == ["/join"]
