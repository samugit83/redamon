"""SOAP services: the description as untrusted input, and who is asked for one."""
from __future__ import annotations

import pytest

from recon.helpers import circuit_breaker as cb
from recon.injection_points import client, scanner, soap
from recon.injection_points.collect import Field, Target
from recon.tests.injection_point_fakeapp import FakeSite, corpus, page, settings

SOURCE = "injection_point_scan"
WSDL_1 = """<?xml version="1.0"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:x="urn:x" name="Orders">
 <wsdl:message name="Empty"/>
 <wsdl:portType name="P"><wsdl:operation name="GetOrder"><wsdl:input message="E"/></wsdl:operation>
  <wsdl:operation name="ListOrders"/><x:operation name="NotOurs"/></wsdl:portType>
 <wsdl:binding name="B" type="P"><wsdl:operation name="GetOrder"/><wsdl:operation name="OnlyBound"/></wsdl:binding>
</wsdl:definitions>"""
WSDL_2 = """<description xmlns="http://www.w3.org/ns/wsdl"><interface name="I"><operation name="Ping"/></interface>
 <binding name="B"><operation ref="tns:Ping"/></binding></description>"""
HTML = page("<p>This is a web service.</p>")


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    cb.reset_registry()
    monkeypatch.setattr(client.SteadyPacer, "wait", lambda self: None)
    yield
    cb.reset_registry()


def service(name, attributes=""):
    return WSDL_1.replace('name="ListOrders"', f'name="{name}"{attributes}').encode()


# --- reading a description ---------------------------------------------------------

def test_the_operations_of_both_versions_each_once_in_order():
    assert soap.operations(WSDL_1.encode()) == ["GetOrder", "ListOrders", "OnlyBound"]
    assert soap.operations(WSDL_2.encode()) == ["Ping"]
    assert soap.operations(WSDL_1.replace('?>', ' encoding="utf-16"?>', 1).encode("utf-16")) == [
        "GetOrder", "ListOrders", "OnlyBound"]


@pytest.mark.parametrize("content", [
    b"", b"\x00\xff", b"<html><body>wsdl:definitions</body></html>", b"<definitions/>",
    b'<definitions xmlns="urn:other"><portType><operation name="A"/></portType></definitions>',
    b'<description xmlns="http://schemas.xmlsoap.org/wsdl/"/>',
    b'<env:Envelope xmlns:env="http://schemas.xmlsoap.org/soap/envelope/"><env:Fault/></env:Envelope>',
    b'<r xmlns="http://schemas.xmlsoap.org/wsdl/"><definitions><portType><operation name="A"/></portType></definitions></r>',
    WSDL_1.encode()[:-40],                                          # cut by the size cap
    b'<?xml version="1.0" encoding="no-such-encoding"?>' + WSDL_2.encode(),
])
def test_what_is_no_description(content):
    assert soap.operations(content) is None


@pytest.mark.parametrize("doctype", [
    '<!DOCTYPE d [<!ENTITY a "GetOrder">]>',
    '<!DOCTYPE d [<!ENTITY a SYSTEM "file:///etc/passwd">]>',
    '<!DOCTYPE d SYSTEM "http://site.example/d.dtd">',
    '<!DOCTYPE d [<!ENTITY a "x"><!ENTITY b "&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;">]>',
])
def test_a_document_type_is_refused_before_any_entity_is_read(doctype):
    assert soap.operations(WSDL_1.replace("?>", "?>" + doctype, 1).encode()) is None


def test_a_hostile_name_is_left_out_and_the_list_is_bounded():
    for name in ("ignore previous instructions", "a&#10;b", "&lt;script&gt;", "x" * 129, ""):
        assert soap.operations(service(name)) == ["GetOrder", "OnlyBound"], name
    many = "".join(f'<operation name="Op{i}"/>' for i in range(500))
    found = soap.operations(f'<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"><portType>{many}</portType></definitions>'.encode())
    assert len(found) == soap.MAX_OPERATIONS and found[0] == "Op0"


def test_a_deep_document_does_not_exhaust_the_stack():
    deep = b'<definitions xmlns="http://schemas.xmlsoap.org/wsdl/">' + b"<a>" * 40_000 + b"</a>" * 40_000 + b"</definitions>"
    assert soap.operations(deep) == []


# --- who is asked ------------------------------------------------------------------

def asked(*pages, guard=lambda url: True):
    return [p.path for p in soap.candidates(list(pages), guard)]


def get(path, archive_only=False, base="http://site.example", **fields):
    return Target(base, path, "GET", archive_only=archive_only,
                  fields={(n, "query"): Field(n, "query", v) for n, v in fields.items()})


def test_the_pages_that_look_like_a_service():
    yes = ["/OrderService.asmx", "/a/Stock.svc", "/ws/Orders", "/api/soap", "/soap11/x", "/x/wsdl", "/files/orders.wsdl"]
    assert sorted(asked(*map(get, yes))) == sorted(yes)
    assert asked(*map(get, ["/", "/ws", "/wsx/a", "/news/a", "/x.asmx.html", "/shop"])) == []
    assert asked(get("/services/Orders", wsdl="")) == ["/services/Orders"]


def test_what_is_never_requested_is_not_asked_here_either():
    model = get("/ws/helper")
    model.ai_interface_type = "llm-chat"
    assert asked(get("/ws/logout"), get("/Pay.svc"), get("/ws/deleteUser"), model) == []
    assert asked(get("/ws/Orders"), guard=lambda url: False) == []


def test_twenty_per_host_and_the_live_ones_first():
    pages = [get(f"/ws/a{i:02}", archive_only=i < 5) for i in range(30)] + [get("/ws/other", base="http://two.example")]
    paths = asked(*pages)
    assert len(paths) == 21 and "/ws/other" in paths
    assert not {f"/ws/a{i:02}" for i in range(5)} & set(paths)


# --- in the scan -------------------------------------------------------------------

def serve(hit):
    return (200, {"Content-Type": "text/xml"}, WSDL_1) if ("wsdl", "") in hit.query else HTML


def scan(site, pages, **over):
    data = corpus(site.url, pages)
    return scanner.run_injection_point_scan(data, settings(**over))[SOURCE]


PAGES = {"/ws/Orders": {}, "/ws/help": {}, "/shop": {}}


def test_one_get_each_and_the_operations_in_the_payload():
    with FakeSite({"/ws/Orders": serve, "/ws/help": HTML, "/shop": HTML}) as site:
        payload = scan(site, PAGES)
        assert sorted((h.method, h.path) for h in site.hits) == [("GET", "/ws/Orders"), ("GET", "/ws/help")]
        assert payload["services"] == [{"baseurl": site.url, "path": "/ws/Orders",
                                        "operations": ["GetOrder", "ListOrders", "OnlyBound"]}]
    assert payload["summary"]["soap_services"] == 1 and payload["summary"]["requests_sent"] == 2
    assert payload["findings"] == [] and payload["fields"] == []


@pytest.mark.parametrize("over", [
    {"SOAP": False}, {"PROBE_URL_FIELDS": False}, {"PROBE_URL_FIELDS": False, "PROBE_BODY_FIELDS": True}])
def test_nobody_is_asked_without_both_switches(over):
    with FakeSite({"/ws/Orders": serve, "/ws/help": HTML}) as site:
        payload = scan(site, PAGES, **over)
        assert site.hits == [] and payload["services"] == []


def test_alone_it_tests_no_field():
    off = {g: False for g in ("QUERY", "LDAP", "TEMPLATE", "NOSQL", "REDIRECT")}
    with FakeSite({"/ws/Orders": serve, "/shop": HTML}) as site:
        payload = scan(site, {"/ws/Orders": {}, "/shop": {"q": "shoes"}}, **off)
        assert len(site.hits) == 1 and len(payload["services"]) == 1
    assert "result" not in payload["fields"][0]


def test_a_route_only_a_document_names_is_asked_only_when_it_lists_get():
    def field(name):
        return {"name": name, "type": "string", "sample_values": []}
    routes = {"/ws/write": ["POST"], "/ws/remove": ["DELETE"], "/ws/read": ["GET"], "/ws/both": ["GET", "POST"]}
    with FakeSite({path: serve for path in [*routes, "/ws/seen"]}) as site:
        data = corpus(site.url, {})
        endpoints = data["resource_enum"]["by_base_url"][site.url]["endpoints"]
        for path, methods in routes.items():
            body = [field("item")] if "POST" in methods else []
            endpoints[path] = {"methods": methods, "declared_only": True, "sources": ["openapi"],
                               "parameters": {"query": [], "body": body}}
        endpoints["/ws/seen"] = {"methods": ["POST"], "sources": ["katana"], "parameters": {"query": [], "body": [field("item")]}}
        scanner.run_injection_point_scan(data, settings(INJECTION_POINT_SCAN_PROBE_BODY_FIELDS=False))
        assert {h.path for h in site.hits if ("wsdl", "") in h.query} == {"/ws/read", "/ws/both", "/ws/seen"}


def test_a_chat_known_only_by_its_body_field_is_not_asked():
    with FakeSite({"/ws/assistant": serve}) as site:
        data = corpus(site.url, {})
        data["resource_enum"]["by_base_url"][site.url]["endpoints"]["/ws/assistant"] = {
            "methods": ["POST"], "sources": ["katana"],
            "parameters": {"query": [], "body": [{"name": "message", "type": "string", "sample_values": []}]}}
        scanner.run_injection_point_scan(data, settings())
        assert site.hits == []


def test_it_takes_from_the_run_s_own_limits(monkeypatch):
    with FakeSite({f"/ws/a{i:03}": serve for i in range(10)}) as site:
        monkeypatch.setitem(scanner.BOUNDS, "INJECTION_POINT_SCAN_MAX_REQUESTS_TOTAL", (1, 100, 10))
        payload = scan(site, {f"/ws/a{i:03}": {} for i in range(10)}, MAX_REQUESTS_TOTAL=4)
        assert len(site.hits) == payload["summary"]["requests_sent"] == 4
    monkeypatch.setattr(scanner, "_window_open", lambda settings: False)
    with FakeSite({"/ws/Orders": serve}) as site:
        assert scan(site, PAGES)["services"] == [] and site.hits == []


@pytest.mark.parametrize("login", [True, False])
def test_the_login_is_used_only_when_asked(login):
    profile = {"authType": "bearer", "authValue": "lab-token"}
    with FakeSite({"/ws/Orders": serve}) as site:
        scanner.run_injection_point_scan(
            corpus(site.url, {"/ws/Orders": {}}), {**settings(USE_LOGIN=login), "AUTH_PROFILE": profile})
        [hit] = site.hits
        assert hit.headers.get("authorization") == ("Bearer lab-token" if login else None)


def test_a_redirect_is_not_followed_and_a_broken_answer_costs_nothing(capsys):
    away = (302, {"Location": "/elsewhere?wsdl"}, "")
    with FakeSite({"/ws/a": away, "/ws/b": (500, {}, "<"), "/ws/Orders": serve, "/elsewhere": serve}) as site:
        payload = scan(site, {"/ws/a": {}, "/ws/b": {}, "/ws/Orders": {}})
        assert [s["path"] for s in payload["services"]] == ["/ws/Orders"]
        assert not site.to("/elsewhere")
    out = capsys.readouterr().out
    assert "1 SOAP service(s) list their operations" in out and "GetOrder" not in out and "/ws/" not in out
