"""InjectionPointMixin without a database: the id, the rows it sends and the tenant keys."""
import os
import re
import sys
from unittest.mock import MagicMock

import pytest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from graph_db.mixins.recon import injection_point_mixin as mod  # noqa: E402

BASE = "http://10.0.0.5"


def finding(**over):
    return {"source": "injection_point_scan", "family": "query", "name": "n", "description": "d",
            "injection_class": "query_injection", "severity": "info", "needs_agent_confirmation": True,
            "confidence": 0.6, "injection_engine": "", "injection_proof": "pair", "injection_payload": "<random>'",
            "injection_field": "q", "injection_position": "query", "injection_where": "value",
            "injection_subtype": "", "evidence_snippet": "", "baseurl": BASE, "path": "/search",
            "http_method": "GET", **over}


class Client(mod.InjectionPointMixin):
    def __init__(self, fail=None):
        self.calls, self.fail, self.written = [], fail, 1
        self.driver = MagicMock()
        self.driver.session.return_value.__enter__.return_value.run = self._run

    def _run(self, query, **params):
        if self.fail and self.fail in query:
            raise RuntimeError("neo4j says no")
        self.calls.append((query, params))
        if "RETURN r.i AS i" in query:
            return [{"i": r["i"], "position": r["position"]} for r in params["rows"]]
        return MagicMock(single=lambda: {"linked": 0, "removed": 0, "written": self.written})

    def write(self, **data):
        return self.update_graph_from_injection_point_scan({"injection_point_scan": data}, "u1", "p1")


def test_the_id_holds_what_the_field_is_and_nothing_a_run_can_change():
    one = mod._vuln_id("u", "p", finding())
    for over in ({"injection_class": "sql_injection"}, {"injection_engine": "mysql"}, {"injection_proof": "boolean"},
                 {"confidence": 0.9}, {"injection_payload": "x"}, {"severity": "low"}, {"name": "x"}):
        assert mod._vuln_id("u", "p", finding(**over)) == one, over
    for over in ({"path": "/other"}, {"http_method": "POST"}, {"injection_field": "r"}, {"injection_where": "name"},
                 {"injection_position": "body"}, {"family": "ldap"}, {"baseurl": BASE + ":8080"}):
        assert mod._vuln_id("u", "p", finding(**over)) != one, over
    assert mod._vuln_id("u2", "p", finding()) != one != mod._vuln_id("u", "p2", finding())
    assert re.fullmatch(r"injection_point_[0-9a-f]{24}", one)
    # The parts are kept apart: a field "b" of page "/a" is no field "" of "/ab".
    assert mod._vuln_id("u", "p", finding(path="/a", injection_field="b")) != \
        mod._vuln_id("u", "p", finding(path="/ab", injection_field=""))


def post(path="/a", sent=3, first="2026-01-02T03:04:05.000+00:00", last="2026-01-02T03:05:00.000+00:00"):
    return {"baseurl": BASE, "path": path, "posts_sent": sent, "first_at": first, "last_at": last}


def test_posts_to_two_spellings_of_one_page_are_one_row():
    client = Client()
    client.write(posts=[post("/a"), post("/a/", 4, "2026-01-02T03:00:00.000+00:00", "2026-01-02T03:01:00.000+00:00")])
    [(_, params)] = [c for c in client.calls if "injection_posts_sent" in c[0]]
    assert params["rows"] == [{"baseurl": BASE, "path": "/a", "sent": 7, "first_at": "2026-01-02T03:00:00.000+00:00",
                               "last_at": "2026-01-02T03:05:00.000+00:00"}]


def test_a_posted_page_the_graph_does_not_hold_is_an_error_and_not_lost_in_silence():
    client = Client()
    client.written = 0
    assert client.write(posts=[post()])["errors"] == ["1 page(s) that received a POST are not in the graph"]


def test_every_statement_carries_the_tenant():
    client = Client()
    client.write(findings=[finding()], posts=[post()],
                 endpoints=[{"baseurl": BASE, "path": "/a", "method": "POST", "body_format": "json"}],
                 services=[{"baseurl": BASE, "path": "/ws/a/", "operations": ["GetOrder"]}],
                 fields=[{"baseurl": BASE, "path": "/a", "method": "GET", "position": "query", "name": "q",
                          "hints": [], "hint_reasons": [], "result": "quiet", "reason": "", "tested_at": "t"}])
    client.link_injection_point_user_input("ui", [finding()], "u1", "p1")
    assert len(client.calls) == 11
    for query, params in client.calls:
        assert (params["user_id"], params["project_id"]) == ("u1", "p1")
        for node in re.findall(r"\((?:\w+):(\w+) \{([^}]*)\}", query):
            assert "user_id: $user_id" in node[1] and "project_id: $project_id" in node[1], node


def test_a_finding_node_is_flat_and_says_type_and_place():
    client = Client()
    client.write(findings=[finding(path="/search/")])
    [(_query, params)] = [c for c in client.calls if "MERGE (v:Vulnerability" in c[0]]
    props = params["props"]
    assert (props["type"], props["category"], props["host"]) == ("query_injection", "query_injection", "10.0.0.5")
    assert props["matched_at"] == BASE + props["path"]
    assert all(not isinstance(v, (dict, list)) for v in props.values())
    assert "family" not in props and "source" not in props


def test_no_statement_but_the_finding_itself_touches_updated_at_of_a_finding():
    client = Client()
    client.write(findings=[finding()])
    links = [q for q, _ in client.calls if "[:HAS_VULNERABILITY]" in q or "[:AFFECTS_PARAMETER]" in q]
    assert len(links) == 2 and not any("updated_at" in q for q in links)


def test_links_are_repaired_without_a_new_finding_and_not_without_a_payload():
    client = Client()
    client.write(summary={})
    assert any("[:AFFECTS_PARAMETER]" in q for q, _ in client.calls)
    client = Client()
    assert client.update_graph_from_injection_point_scan({}, "u1", "p1")["errors"] == [] and client.calls == []


def test_a_lead_goes_only_when_every_way_to_its_field_was_quiet():
    row = {"baseurl": BASE, "path": "/shop", "method": "GET", "position": "query", "name": "q", "result": "quiet"}

    def dropped(*fields, **kwargs):
        client = Client()
        client.update_graph_from_injection_point_scan({"injection_point_scan": {"fields": list(fields)}},
                                                      "u1", "p1", **kwargs)
        return [r["name"] for q, p in client.calls if "DETACH DELETE" in q for r in p["rows"]]

    assert dropped(row) == ["q"]
    assert dropped(row, {**row, "path": "/shop/"}) == ["q"]
    assert dropped(row, {**row, "path": "/shop/", "result": "blocked"}) == []
    assert dropped({**row, "result": "skipped"}) == [] == dropped({**row, "result": ""})
    assert dropped(row, partial=True) == []


@pytest.mark.parametrize("fail, kept", [
    ("p.injection_hints", "MERGE (v:Vulnerability"), ("MERGE (v:Vulnerability", "p.injection_hints")])
def test_one_part_that_fails_is_reported_and_costs_no_other(fail, kept):
    client = Client(fail)
    stats = client.write(findings=[finding()], fields=[
        {"baseurl": BASE, "path": "/a", "method": "GET", "position": "query", "name": "q"}])
    assert len(stats["errors"]) == 1 and any(kept in q for q, _ in client.calls)


def test_two_forms_on_one_node_keep_every_hint_and_the_strongest_result():
    row = {"baseurl": BASE, "path": "/a", "method": "GET", "position": "query", "name": "q", "hints": ["query"],
           "hint_reasons": [], "hidden": True, "result": "quiet", "reason": "", "tested_at": "t1"}
    other = {**row, "method": "POST", "position": "body", "hints": ["template"], "hidden": False,
             "result": "reacted", "tested_at": "t2"}
    weaker = {**other, "result": "skipped", "reason": "budget"}
    [one] = mod._one_row_per_node([row, other, weaker], ["body", "body", "body"])
    assert one["hints"] == ["query", "template"] and one["result"] == "reacted" and one["tested_at"] == "t2"
    assert one["methods"] == ["GET", "POST"] and one["hidden"] is False
    assert len(mod._one_row_per_node([row, other], ["query", "body"])) == 2


def test_the_rows_of_one_node_are_never_written_in_two_batches(monkeypatch):
    # The GET and the POST form of a page share one `body` node; a second batch would clear the first one's labels.
    monkeypatch.setattr(mod, "_BATCH", 3)
    row = {"baseurl": BASE, "path": "/a", "position": "body", "hint_reasons": [], "result": ""}
    fields = [{**row, "method": "POST", "name": n, "hints": []} for n in ("a", "b")]
    fields += [{**row, "method": "GET", "name": "url", "hints": ["url_fetch"]}]
    fields += [{**row, "method": "POST", "name": "c", "hints": []}]
    fields += [{**row, "method": "POST", "name": "url", "hints": ["template"]}]
    client = Client()
    client.write(fields=fields)
    written = [r for q, p in client.calls if "SET p.injection_hints" in q for r in p["rows"]]
    assert sorted(r["name"] for r in written) == ["a", "b", "c", "url"]
    assert [r["hints"] for r in written if r["name"] == "url"] == [["url_fetch", "template"]]
