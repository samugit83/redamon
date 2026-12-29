"""LIVE-Neo4j: what a partial run reads back is what the full scan had, and no other
partial tool sees a hidden form field. In a throwaway tenant; run as in
test_injection_point_graph_live.py, with the redamon-recon image.
"""
import os
import sys
import uuid

import pytest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

neo4j = pytest.importorskip("neo4j")
pytest.importorskip("dns")          # the recon image
_PASSWORD = os.getenv("NEO4J_PASSWORD")


def _alive():
    if not _PASSWORD:
        return False
    try:
        with neo4j.GraphDatabase.driver(os.getenv("NEO4J_URI", "bolt://localhost:7687"),
                                        auth=(os.getenv("NEO4J_USER", "neo4j"), _PASSWORD)) as driver:
            driver.verify_connectivity()
        return True
    except Exception:  # noqa: BLE001
        return False


pytestmark = pytest.mark.skipif(not _alive(), reason="no Neo4j reachable")

BASE = "http://shop.example"
ROOTS = ["shop.example"]
SETTINGS = {"INJECTION_POINT_SCAN_ENABLED": True, "SUBDOMAIN_LIST": ["."]}      # "." keeps the root itself


def entry(name, kind="text", value="", **over):
    return {"name": name, "type": kind, "value": value, **over}


def param(name, **over):
    return {"name": name, "type": "string", "category": "other", "sample_values": [], **over}


def endpoint(methods, query=(), body=(), **over):
    return {"methods": list(methods), "category": "other", "sources": ["katana"],
            "parameters": {"query": list(query), "body": list(body), "path": []},
            "parameter_count": {"query": len(query), "body": len(body), "path": 0, "total": len(query) + len(body)},
            **over}


def recon_data():
    form = "application/x-www-form-urlencoded"
    return {
        "domain": "shop.example", "domains": ROOTS, "subdomains": ["shop.example"],
        "metadata": {"include_root_domain": True, "filtered_mode": True},
        "http_probe": {"by_url": {BASE: {"url": BASE, "host": "shop.example", "technologies": []}}},
        "resource_enum": {
            "by_base_url": {BASE: {"endpoints": {
                "/search": endpoint(["GET"], [param("q", category="search_params", sample_values=["shoes"])]),
                "/api/orders": endpoint(["GET", "POST"], [param("page", type="integer", sample_values=["2"])],
                                        [param("note", type="string"), param("webhook_url", type="url")],
                                        body_format="json", sources=["openapi", "katana"]),
                "/old/fetch": endpoint(["GET"], [param("image_url", type="url",
                                                      sample_values=["https://cdn.example/a.png"])], sources=["gau"]),
                "/api/copy": endpoint(["GET"], [param("mirror_url", type="url", sample_values=["1"],
                                                     declared_value="https://mirror.example/a")], sources=["openapi"]),
                "/finder": endpoint(["GET"], (), [param("term", input_type="text")]),
                "/account": endpoint(["POST"], (), [param("email", input_type="email"),
                                                    param("nick", input_type="text"),
                                                    param("photo", input_type="text")]),
            }}},
            "forms": [
                {"action": BASE + "/finder", "method": "GET", "enctype": form, "found_at": BASE + "/",
                 "inputs": [entry("term"), entry("lang", "hidden", "en")]},
                {"action": BASE + "/account", "method": "POST", "enctype": form, "found_at": BASE + "/profile",
                 "inputs": [entry("email", "email"), entry("nick"), entry("query", "hidden", "x"),
                            entry("return_url", "hidden", "/home"),
                            entry("photo", "text", "https://cdn.example/me.png")]},
            ]},
    }


@pytest.fixture
def tenant():
    from graph_db import Neo4jClient
    run = uuid.uuid4().hex[:8]
    uid, pid = f"ip-{run}", f"IP_{run}"
    with Neo4jClient() as client:
        yield client, uid, pid
        with client.driver.session() as s:
            s.run("MATCH (n {user_id: $u, project_id: $p}) DETACH DELETE n", u=uid, p=pid)


def full_scan(client, uid, pid, module=True):
    from recon.injection_points.scanner import run_injection_point_scan
    data = recon_data()
    client.update_graph_from_resource_enum(data, uid, pid)
    if module:
        run_injection_point_scan(data, SETTINGS)
        assert client.update_graph_from_injection_point_scan(data, uid, pid)["errors"] == []
    return data


def shape(data):
    """Per page and method: format, archive rule, and the names with what decides about them."""
    from recon.injection_points import classify, collect
    found = collect.collect(data)
    for target in found.targets:
        classify.classify(target)
    return {(t.path, t.method): (t.body_format, t.archive_only, t.is_form,
                                 {(f.name, f.position, f.hidden, tuple(f.hints), tuple(f.hint_reasons))
                                  for f in t.open_fields()})
            for t in found.targets}


def read_back(uid, pid):
    from recon.partial_recon_modules.graph_builders import _build_injection_point_data_from_graph
    return _build_injection_point_data_from_graph(ROOTS, uid, pid, settings=SETTINGS)


def test_a_partial_run_reads_back_the_fields_of_the_full_scan(tenant):
    full = full_scan(*tenant)
    client, uid, pid = tenant
    back = read_back(uid, pid)
    assert shape(back) == shape(full)
    from recon.injection_points import collect
    values = {f.name: f.value for t in collect.collect(back).targets for f in t.open_fields()}
    assert values["q"] == "shoes" and values["page"] == "2"
    assert values["lang"] == "" and values["return_url"] == ""      # no hidden value is ever stored
    assert values["photo"] == ""                                    # nor a form's default, only what it was


def reasons(data):
    from recon.injection_points import collect, safety
    return {(t.path, t.method): safety.skip_reason(t, lambda url: True) for t in collect.collect(data).targets}


def with_buttons():
    data = recon_data()
    form = "application/x-www-form-urlencoded"
    for path, button in (("/items", "Delete"), ("/notes", "Save")):
        data["resource_enum"]["by_base_url"][BASE]["endpoints"][path] = endpoint(
            ["POST"], (), [param("id", input_type="text")])
        data["resource_enum"]["forms"].append(
            {"action": BASE + path, "method": "POST", "enctype": form, "found_at": BASE + "/",
             "inputs": [entry("id"), entry("go", "submit", button)]})
    return data


def test_a_partial_run_posts_to_no_form_the_full_scan_would_refuse(tenant):
    """The graph holds no button text: the full scan's decision is stored instead."""
    from recon.injection_points.scanner import run_injection_point_scan
    client, uid, pid = tenant
    data = with_buttons()
    client.update_graph_from_resource_enum(data, uid, pid)
    # The module was off in the full scan: nobody read the buttons, and a run that sends nothing cannot.
    for _ in range(2):
        back = read_back(uid, pid)
        assert [reasons(back)[(p, "POST")] for p in ("/items", "/notes")] == ["form_unread"] * 2
        run_injection_point_scan(back, SETTINGS)
        assert client.update_graph_from_injection_point_scan(back, uid, pid)["errors"] == []
    run_injection_point_scan(data, SETTINGS)
    client.update_graph_from_injection_point_scan(data, uid, pid)
    for _ in range(2):
        back = read_back(uid, pid)
        assert reasons(back) == reasons(data)
        assert (reasons(back)[("/items", "POST")], reasons(back)[("/notes", "POST")]) == ("state_changing", "")
        run_injection_point_scan(back, SETTINGS)
        client.update_graph_from_injection_point_scan(back, uid, pid)


def test_a_second_run_writes_the_same_graph(tenant):
    from recon.injection_points.scanner import run_injection_point_scan
    full_scan(*tenant)
    client, uid, pid = tenant

    def graph():
        times = {"updated_at", "last_seen", "first_seen", "injection_tested_at"}
        with client.driver.session() as s:
            rows = s.run("MATCH (n {user_id: $u, project_id: $p}) WHERE n:Parameter OR n:Vulnerability OR n:Endpoint "
                         "OPTIONAL MATCH (n)-[r]-() RETURN labels(n)[0] AS label, count(r) AS edges, "
                         "properties(n) AS props", u=uid, p=pid)
            return sorted(repr((r["label"], r["edges"], sorted((k, str(v)) for k, v in r["props"].items()
                                                              if k not in times))) for r in rows)
    before = graph()
    again = run_injection_point_scan(read_back(uid, pid), SETTINGS)
    client.update_graph_from_injection_point_scan(again, uid, pid)
    assert graph() == before


def in_order(value):
    """The older queries collect names in no fixed order."""
    if isinstance(value, dict):
        return {k: in_order(v) for k, v in value.items()}
    return sorted((in_order(v) for v in value), key=repr) if isinstance(value, list) else value


def other_partial_inputs(uid, pid):
    from recon.partial_recon_modules import graph_builders as gb
    from recon.partial_recon_modules.graph_builders import form_hidden
    nuclei = gb._build_vuln_scan_data_from_graph(ROOTS, uid, pid)
    graphql = gb._build_graphql_data_from_graph(ROOTS, uid, pid, settings=SETTINGS)
    from graph_db import Neo4jClient
    with Neo4jClient() as client, client.driver.session() as s:
        classifier = sorted((r["path"], r["name"], r["position"]) for r in s.run(
            "MATCH (e:Endpoint {user_id:$u, project_id:$p})-[:HAS_PARAMETER]->(p:Parameter) WHERE NOT "
            + form_hidden("p") + " RETURN DISTINCT e.path AS path, p.name AS name, p.position AS position", u=uid, p=pid))
    return in_order(nuclei), in_order(graphql), classifier


def test_ut13_other_partial_tools_see_no_hidden_field(tenant):
    client, uid, pid = tenant
    full_scan(client, uid, pid)
    with_hidden = other_partial_inputs(uid, pid)
    with client.driver.session() as s:
        gone = {r["n"] for r in s.run("MATCH (p:Parameter {user_id: $u, project_id: $p, form_hidden: true}) "
                                      "WITH p, p.name AS n DETACH DELETE p RETURN n", u=uid, p=pid)}
    assert gone == {"lang", "query", "return_url"}
    assert other_partial_inputs(uid, pid) == with_hidden
    # The visible field of a GET form is linked to its page now: a partial GraphQL run sees
    # the names a full run reads from the crawl, no more.
    graphql = with_hidden[1]["resource_enum"]["by_base_url"][BASE]["endpoints"]
    crawl = recon_data()["resource_enum"]["by_base_url"][BASE]["endpoints"]
    assert {path: {p["name"] for p in e["parameters"]["query"]} for path, e in graphql.items()} == {
        path: {p["name"] for kind in ("query", "body") for p in e["parameters"][kind]} for path, e in crawl.items()}


def test_ut13_a_field_a_crawler_reports_as_visible_comes_back(tenant):
    client, uid, pid = tenant
    full_scan(client, uid, pid)
    assert ("/account", "return_url", "body") not in {tuple(r) for r in other_partial_inputs(uid, pid)[2]}
    seen = recon_data()
    seen["resource_enum"] = {"forms": [], "by_base_url": {BASE: {"endpoints": {
        "/account": endpoint(["POST"], (), [param("return_url", input_type="text")])}}}}
    client.update_graph_from_resource_enum(seen, uid, pid)
    assert ("/account", "return_url", "body") in {tuple(r) for r in other_partial_inputs(uid, pid)[2]}


@pytest.mark.parametrize("sources", [[], ["gau"], ["urlscan", "GAU"], ["paramspider", "katana"], ["katana"], None])
@pytest.mark.parametrize("source", [None, "gau", "resource_enum"])
def test_ut16_the_archive_rule_is_the_partial_builders(tenant, sources, source):
    from recon.injection_points.collect import archive_only
    from recon.partial_recon_modules.graph_builders import ARCHIVE_ONLY
    client, uid, pid = tenant
    with client.driver.session() as s:
        s.run("CREATE (e:Endpoint {path: '/a', method: 'GET', baseurl: $b, user_id: $u, project_id: $p}) "
              "SET e.sources = $sources, e.source = $source", b=BASE, u=uid, p=pid, sources=sources, source=source)
        in_cypher = s.run("MATCH (e:Endpoint {user_id: $u, project_id: $p}) RETURN " + ARCHIVE_ONLY + " AS a",
                          u=uid, p=pid).single()["a"]
    assert archive_only({"sources": sources, "source": source}) is in_cypher
