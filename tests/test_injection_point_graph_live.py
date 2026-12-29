"""LIVE-Neo4j: the injection point writer, its links and the prune, in a throwaway tenant.

Self-skips unless the neo4j driver imports AND a database answers. To run it:

  docker run --rm --network redamon-network -v "$PWD:/repo" -w /repo \\
    -e PYTHONPATH=/repo:/repo/agentic -e NEO4J_URI=bolt://neo4j:7687 \\
    -e NEO4J_USER -e NEO4J_PASSWORD \\
    redamon-agent python -m pytest tests/test_injection_point_graph_live.py -v
"""
import os
import sys
import time
import uuid
from datetime import datetime, timezone

import pytest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

neo4j = pytest.importorskip("neo4j")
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
BASE = "http://10.0.0.5"


def finding(field="url", **over):
    return {"source": "injection_point_scan", "family": "ssrf", "name": f'Possible SSRF in field "{field}" (GET)',
            "description": "d", "injection_class": "ssrf", "severity": "info", "needs_agent_confirmation": True,
            "confidence": 0.3, "injection_engine": "", "injection_proof": "name_only", "injection_payload": "",
            "injection_field": field, "injection_position": "query", "injection_where": "value",
            "injection_subtype": "url", "evidence_snippet": "", "baseurl": BASE, "path": "/fetch",
            "http_method": "GET", **over}


def field(name, method="GET", position="query", path="/fetch", **over):
    return {"baseurl": BASE, "path": path, "method": method, "position": position, "name": name, "type": "string",
            "category": "other", "hidden": False, "hints": [], "hint_reasons": [], **over}


class Graph:
    def __init__(self):
        from graph_db.mixins.base_mixin import BaseMixin
        from graph_db.mixins.recon.injection_point_mixin import InjectionPointMixin
        run = uuid.uuid4().hex[:8]
        self.uid, self.pid = f"ip-{run}", f"IP_{run}"
        self.driver = neo4j.GraphDatabase.driver(os.getenv("NEO4J_URI", "bolt://localhost:7687"),
                                                 auth=(os.getenv("NEO4J_USER", "neo4j"), _PASSWORD))
        client = type("Client", (InjectionPointMixin, BaseMixin), {"__init__": lambda s, d: setattr(s, "driver", d)})
        self.client = client(self.driver)
        self.assets()

    def assets(self):
        self.q("MERGE (b:BaseURL {url: $b, user_id: $u, project_id: $p}) "
               "MERGE (g:Endpoint {path: '/fetch', method: 'GET', baseurl: $b, user_id: $u, project_id: $p}) "
               "MERGE (o:Endpoint {path: '/fetch', method: 'POST', baseurl: $b, user_id: $u, project_id: $p}) "
               "MERGE (b)-[:HAS_ENDPOINT]->(g) MERGE (b)-[:HAS_ENDPOINT]->(o)")

    def q(self, query, **params):
        with self.driver.session() as s:
            return [r.data() for r in s.run(query, b=BASE, u=self.uid, p=self.pid, **params)]

    def write(self, partial=False, **data):
        stats = self.client.update_graph_from_injection_point_scan(
            {"injection_point_scan": data}, self.uid, self.pid, partial=partial)
        assert stats["errors"] == []
        return stats

    def parameters(self):
        return self.q("MATCH (p:Parameter) WHERE p.user_id=$u AND p.project_id=$p "
                      "RETURN p.name AS name, p.position AS position, p.form_hidden AS hidden, "
                      "p.injection_result AS result, p.injection_reason AS reason, p.injection_hints AS hints, "
                      "p.source AS source, "
                      "[(e:Endpoint)-[:HAS_PARAMETER]->(p) | e.method] AS methods ORDER BY name, position")


@pytest.fixture
def graph():
    g = Graph()
    yield g
    g.q("MATCH (n) WHERE n.user_id = $u AND n.project_id = $p DETACH DELETE n")
    g.driver.close()


def test_a_finding_is_one_node_with_one_parent_and_its_parameter(graph):
    data = dict(findings=[finding()], fields=[field("url", hints=["url_fetch"], hint_reasons=["name"])],
                endpoints=[{"baseurl": BASE, "path": "/fetch", "method": "POST", "body_format": "json"}])
    graph.write(**data)
    graph.write(**data)
    rows = graph.q("MATCH (v:Vulnerability) WHERE v.user_id=$u AND v.project_id=$p "
                   "RETURN v.source AS source, [(e)-[:HAS_VULNERABILITY]->(v) | labels(e)[0]] AS parents, "
                   "[(v)-[:AFFECTS_PARAMETER]->(p) | p.name] AS fields")
    assert rows == [{"source": "injection_point_scan", "parents": ["Endpoint"], "fields": ["url"]}]
    assert graph.q("MATCH (e:Endpoint {method: 'POST'}) WHERE e.user_id=$u AND e.project_id=$p "
                   "RETURN e.body_format AS f") == [{"f": "json"}]


def test_operations_go_on_every_method_of_the_page_and_make_no_node(graph):
    graph.write(services=[{"baseurl": BASE, "path": "/fetch", "operations": ["GetOrder", "ListOrders"]},
                          {"baseurl": BASE, "path": "/not-there", "operations": ["X"]}])
    rows = graph.q("MATCH (e:Endpoint) WHERE e.user_id=$u AND e.project_id=$p "
                   "RETURN e.path AS path, e.soap_operations AS ops ORDER BY path")
    assert {tuple(r["ops"] or ()) for r in rows if r["path"] == "/fetch"} == {("GetOrder", "ListOrders")}
    assert not [r for r in rows if r["path"] == "/not-there"]
    assert not [r for r in rows if r["ops"] and r["path"] != "/fetch"]


def test_a_finding_without_an_endpoint_hangs_on_its_base_url(graph):
    graph.write(findings=[finding(path="/typed")])
    assert graph.q("MATCH (b)-[:HAS_VULNERABILITY]->(v) WHERE v.user_id=$u RETURN labels(b)[0] AS l") == [{"l": "BaseURL"}]
    assert not graph.q("MATCH (e:Endpoint {path: '/typed'}) WHERE e.user_id=$u RETURN e")


def test_hidden_fields_get_a_node_and_a_visible_one_loses_the_mark(graph):
    graph.write(fields=[field("token", hidden=True, method="POST", position="body")])
    assert graph.parameters() == [{"name": "token", "position": "body", "hidden": True, "result": None, "reason": None,
                                   "hints": None, "source": "injection_point_scan", "methods": ["POST"]}]
    graph.write(fields=[field("token", hidden=False, method="POST", position="body")])
    assert graph.parameters()[0]["hidden"] is None


def test_a_get_form_uses_the_body_node_the_crawler_wrote(graph):
    graph.q("CREATE (:Parameter {name: 'q', position: 'body', endpoint_path: '/fetch', baseurl: $b, "
            "source: 'resource_enum', user_id: $u, project_id: $p})")
    graph.write(findings=[finding("q")], fields=[
        field("q", hints=["query"], result="quiet", reason="", tested_at="t"),
        field("q", method="POST", position="body", hints=["template"], result="reacted", reason="", tested_at="t")])
    [node] = graph.parameters()
    assert (node["position"], node["source"], node["result"]) == ("body", "resource_enum", "reacted")
    assert sorted(node["hints"]) == ["query", "template"] and sorted(node["methods"]) == ["GET", "POST"]
    assert graph.q("MATCH (v)-[:AFFECTS_PARAMETER]->(p) WHERE v.user_id=$u RETURN p.position AS l") == [{"l": "body"}]


def test_results_survive_labels_and_skips_that_did_not_ask(graph):
    graph.write(fields=[field("q", result="reacted", reason="unexplained_break", tested_at="t1")])
    graph.write(fields=[field("q", hints=["query"])])
    graph.write(fields=[field("q", result="skipped", reason="budget", tested_at="t2")])
    [node] = graph.parameters()
    assert (node["result"], node["reason"]) == ("reacted", "unexplained_break")
    graph.write(fields=[field("q", result="skipped", reason="gone", tested_at="t3")])
    assert graph.parameters()[0]["result"] == "skipped"
    graph.write(fields=[field("q", result="quiet", reason="", tested_at="t4")])
    assert (graph.parameters()[0]["result"], graph.parameters()[0]["reason"]) == ("quiet", None)


def test_the_note_on_a_broken_field_lives_as_long_as_the_test_result_it_reads(graph):
    def note():
        return graph.q("MATCH (p:Parameter {name: 'q'}) WHERE p.user_id=$u AND p.project_id=$p "
                       "RETURN p.injection_result AS result, p.injection_jev_error AS kind, "
                       "p.injection_jev_error_confidence AS confidence, p.injection_jev_source AS source")
    noted = {"result": "reacted", "kind": "database_error", "confidence": 88, "source": "jev_classifier"}
    graph.write(fields=[field("q", result="reacted", tested_at="t1", jev_error="database_error",
                              jev_error_confidence=88)])
    assert note() == [noted]
    # A labels-only run asked nobody, and a skipped field was not read again: both leave the note.
    graph.write(partial=True, fields=[field("q", hints=["query"])])
    graph.write(partial=True, fields=[field("q", result="skipped", reason="budget", tested_at="t2")])
    assert note() == [noted]
    # A new test result without a note replaces the pair: the old note was about another answer.
    graph.write(partial=True, fields=[field("q", result="reacted", tested_at="t3")])
    assert note() == [{"result": "reacted", "kind": None, "confidence": None, "source": None}]


def test_jevs_number_leaves_a_lead_the_next_scan_did_not_ask_about(graph):
    def number():
        return graph.q("MATCH (v:Vulnerability) WHERE v.user_id=$u AND v.project_id=$p "
                       "RETURN v.injection_jev_fetch AS fetch, v.injection_jev_source AS source, "
                       "v.confidence AS confidence")
    graph.write(findings=[finding(injection_jev_fetch=0, injection_jev_source="jev_classifier")])
    [first] = number()
    assert first["fetch"] == 0 and first["source"] == "jev_classifier"
    graph.write(findings=[finding()])
    assert number() == [{"fetch": None, "source": None, "confidence": first["confidence"]}]


def test_the_record_of_posts_grows_with_a_partial_run_and_starts_again_with_a_full_one(graph):
    def post(sent, first, last):
        return [{"baseurl": BASE, "path": "/fetch", "posts_sent": sent, "first_at": first, "last_at": last}]

    def record():
        return graph.q("MATCH (e:Endpoint) WHERE e.user_id=$u AND e.project_id=$p AND e.injection_posts_sent IS NOT NULL "
                       "RETURN e.method AS method, e.injection_posts_sent AS sent, e.injection_posts_first_at AS first, "
                       "e.injection_posts_last_at AS last")
    graph.write(posts=post(40, "t1", "t2"))
    assert record() == [{"method": "POST", "sent": 40, "first": "t1", "last": "t2"}]
    graph.write(partial=True, posts=post(2, "t3", "t4"))
    graph.write(partial=True, fields=[field("q")])
    assert record() == [{"method": "POST", "sent": 42, "first": "t1", "last": "t4"}]
    graph.write(posts=post(7, "t5", "t6"))
    assert record() == [{"method": "POST", "sent": 7, "first": "t5", "last": "t6"}]


def test_a_kept_finding_is_linked_again_and_not_read_as_seen(graph):
    graph.write(findings=[finding()], fields=[field("url")])
    # A full scan deletes the assets and keeps the finding.
    graph.q("MATCH (n) WHERE n.user_id=$u AND (n:Endpoint OR n:Parameter OR n:BaseURL) DETACH DELETE n")
    before = graph.q("MATCH (v:Vulnerability) WHERE v.user_id=$u RETURN toString(v.updated_at) AS t")
    graph.assets()
    time.sleep(1.1)
    since = datetime.now(timezone.utc).isoformat()
    graph.write(fields=[field("url")])
    assert graph.q("MATCH (:Endpoint)-[:HAS_VULNERABILITY]->(v)-[:AFFECTS_PARAMETER]->(p) WHERE v.user_id=$u "
                   "RETURN p.name AS n") == [{"n": "url"}]
    assert graph.q("MATCH (v:Vulnerability) WHERE v.user_id=$u RETURN toString(v.updated_at) AS t") == before
    pruned = graph.client.prune_unseen_findings(graph.uid, graph.pid, ["injection_point_scan"], since)
    assert pruned["pruned"] == 1


def test_a_run_without_the_module_links_the_kept_findings_too(graph):
    graph.write(findings=[finding()], fields=[field("url")])
    read = ("MATCH (v:Vulnerability) WHERE v.user_id=$u RETURN toString(v.updated_at) AS t, "
            "[(e:Endpoint)-[:HAS_VULNERABILITY]->(v) | e.path] AS pages, "
            "[(v)-[:AFFECTS_PARAMETER]->(p) | p.name] AS fields")
    before = graph.q(read)
    graph.q("MATCH (n) WHERE n.user_id=$u AND (n:Endpoint OR n:Parameter OR n:BaseURL) DETACH DELETE n")
    graph.assets()
    graph.q("MATCH (e:Endpoint {path: '/fetch', method: 'GET', user_id: $u, project_id: $p}) "
            "MERGE (e)-[:HAS_PARAMETER]->(:Parameter {name: 'url', position: 'query', endpoint_path: '/fetch', "
            "baseurl: $b, user_id: $u, project_id: $p})")
    assert graph.client.relink_injection_findings(graph.uid, graph.pid) == 1
    assert graph.q(read) == before and before[0]["pages"] == ["/fetch"] and before[0]["fields"] == ["url"]
    assert graph.client.relink_injection_findings(graph.uid, graph.pid) == 0


def test_a_lead_whose_class_gets_known_stays_the_same_finding(graph):
    lead = finding("q", family="injection", injection_class="query_injection", injection_proof="error_message")
    graph.write(findings=[lead], fields=[field("q")])
    graph.q("MATCH (v:Vulnerability) WHERE v.user_id=$u SET v.triage_state = 'false_positive', v.triage_source = 'human'")
    read = ("MATCH (v:Vulnerability) WHERE v.user_id=$u RETURN v.id AS id, v.injection_class AS cls, "
            "v.injection_engine AS engine, v.triage_state AS state, v.triage_source AS source")
    before = graph.q(read)
    graph.write(findings=[{**lead, "injection_class": "sql_injection", "injection_engine": "postgresql"}], fields=[field("q")])
    assert graph.q(read) == [{**before[0], "cls": "sql_injection", "engine": "postgresql"}]
    assert before[0]["state"] == "false_positive"


def test_another_tenant_is_never_touched(graph):
    other = Graph()
    try:
        other.write(findings=[finding()], fields=[field("url", result="reacted", tested_at="t")])
        graph.write(findings=[finding()], fields=[field("url", result="quiet", tested_at="t")])
        assert other.parameters()[0]["result"] == "reacted"
        assert len(other.q("MATCH (v:Vulnerability) WHERE v.user_id=$u RETURN v.id AS id")) == 1
    finally:
        other.q("MATCH (n) WHERE n.user_id = $u AND n.project_id = $p DETACH DELETE n")
        other.driver.close()


def test_typed_urls_are_kept_with_what_they_found(graph):
    graph.write(findings=[finding()])
    graph.q("CREATE (:UserInput {id: 'ui-1', user_id: $u, project_id: $p})")
    assert graph.client.link_injection_point_user_input("ui-1", [finding()], graph.uid, graph.pid) == 1
    assert graph.q("MATCH (:UserInput)-[:PRODUCED]->(v) WHERE v.user_id=$u RETURN count(v) AS n") == [{"n": 1}]


def lead(name, **over):
    return finding(name, family="query", injection_class="query_injection", injection_proof="pair",
                   injection_subtype="", **over)


def test_a_field_found_quiet_loses_its_unproven_lead_even_on_a_host_that_is_kept(graph):
    names = ("fixed", "proven", "muted", "ruled", "blocked", "still", "elsewhere")
    graph.write(findings=[lead(n) for n in names] + [finding("fixed")], fields=[field(n) for n in names])
    graph.q("MATCH (v:Vulnerability {injection_field: 'proven'}) WHERE v.user_id=$u SET v.triage_status = 'confirmed'")
    graph.q("MATCH (v:Vulnerability {injection_field: 'muted'}) WHERE v.user_id=$u SET v:Muted, v.muted_by = 'ann'")
    graph.q("MATCH (v:Vulnerability {injection_field: 'ruled'}) WHERE v.user_id=$u SET v:Muted, v.muted_by = 'rule:x'")

    # What recon proves by itself goes the same way: a repaired redirect must leave the report.
    recon_s_own = dict(needs_agent_confirmation=False, severity="low")
    graph.write(findings=[finding("next", family="redirect", injection_class="open_redirect", **recon_s_own),
                          finding("n", family="error", injection_class="verbose_error", **recon_s_own),
                          finding("goto", family="redirect", injection_class="open_redirect", **recon_s_own)],
                fields=[field("next"), field("n"), field("goto")])

    quiet = [field(n, result="quiet", tested_at="t") for n in ("fixed", "proven", "muted", "ruled", "still", "next", "n")]
    data = dict(findings=[lead("still")], fields=quiet + [
        field("blocked", result="blocked", tested_at="t"), field("elsewhere", path="/other", result="quiet", tested_at="t")])

    def left():
        return {(r["f"], r["c"]): r["stale"] for r in graph.q(
            "MATCH (v:Vulnerability) WHERE v.user_id=$u RETURN v.injection_field AS f, v.injection_class AS c, "
            "v.stale_since IS NOT NULL AS stale")}

    before = left()
    graph.client.update_graph_from_injection_point_scan({"injection_point_scan": data}, graph.uid, graph.pid, partial=True)
    assert left() == before
    assert graph.write(**data)["leads_removed"] == 4
    query = "query_injection"
    assert left() == {("proven", query): True, ("muted", query): True, ("blocked", query): False,
                      ("still", query): False, ("elsewhere", query): False, ("fixed", "ssrf"): False,
                      ("goto", "open_redirect"): False}
