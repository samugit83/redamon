"""Partial-recon graph builders over several project roots.

Every builder used to MATCH one Domain by name, so a Domain-batch project fed a
partial run the targets of one arbitrary root. They now take the run's roots and
each root's group scope:

  - every root's Subdomains are loaded;
  - a root's apex is a target only when its group includes it ('.' prefix);
  - a LITERAL batch group loads only its listed hosts. Writers hang other names
    under a root (certificate SANs, urlscan), and a literal group's contract is
    "scan exactly what was uploaded";
  - a wildcard group, and a single-domain project, keep every Subdomain.

The fake graph applies the same `IN $list` filters Neo4j would, so a builder that
passes the wrong list loads the wrong rows here too.

Fixture roots are alpha.test / beta.test / gamma.test only.
"""
import sys
from pathlib import Path
from unittest import mock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from recon.partial_recon_modules import graph_builders as gb  # noqa: E402

APEX_IPS = {"alpha.test": "10.0.0.1", "beta.test": "10.0.0.2", "gamma.test": "10.0.0.3"}
SUBDOMAINS = [
    # (root, subdomain, ip)
    ("alpha.test", "www.alpha.test", "10.0.1.1"),
    ("alpha.test", "san-only.alpha.test", "10.0.1.2"),   # hung there by a writer
    ("beta.test", "api.beta.test", "10.0.2.1"),
    ("beta.test", "san-only.beta.test", "10.0.2.2"),
    ("gamma.test", "mail.gamma.test", "10.0.3.1"),
    ("old.test", "www.old.test", "10.0.9.1"),             # a stale root's host
]
PORTS = {"10.0.0.1": [443], "10.0.0.2": [8443], "10.0.1.1": [443, 993], "10.0.2.1": [443]}

# alpha: literal, www + apex. beta: wildcard. gamma: wildcard + apex.
GROUPS = [
    {"rootDomain": "alpha.test", "prefixes": ["www.", "."], "batch": True},
    {"rootDomain": "beta.test", "prefixes": ["*"], "batch": True},
    {"rootDomain": "gamma.test", "prefixes": ["*", "."], "batch": True},
]


def _ports(ip):
    nums = PORTS.get(ip)
    if not nums:
        return [{"number": None, "protocol": None}]
    return [{"number": n, "protocol": "tcp"} for n in nums]


BASEURLS = [
    # (url, host)
    ("https://www.alpha.test", "www.alpha.test"),
    ("https://san-only.alpha.test", "san-only.alpha.test"),   # literal group never listed it
    ("https://alpha.test", "alpha.test"),                     # apex, included
    ("https://beta.test", "beta.test"),                       # apex, excluded
    ("https://api.beta.test:8443", ""),                       # host only in the URL
    ("https://www.old.test", "www.old.test"),                 # a stale root's host
    ("http://10.0.9.9:8080", "10.0.9.9"),                     # an IP: under no root
    ("https://cdn.thirdparty.example", "cdn.thirdparty.example"),
]
GRAPH_DOMAINS = ["alpha.test", "beta.test", "gamma.test", "old.test"]

# Serialized builder rows. "rO0ABXNy" is the inert Java-stream marker the scanner's
# own tests use (base64 of the AC ED 00 05 stream magic): a detection fixture only.
SER_HEADERS = [
    # (response url, host, name, value)
    ("https://www.alpha.test/app", "www.alpha.test", "set_cookie", "sess=rO0ABXNy; Path=/"),
    ("https://www.alpha.test/app", "www.alpha.test", "set_cookie", "theme=dark; Path=/"),
    ("https://www.alpha.test", "www.alpha.test", "server", "nginx"),
    ("https://beta.test/x", "beta.test", "set_cookie", "sess=rO0ABXNy"),        # excluded apex
    ("https://www.old.test/y", "www.old.test", "set_cookie", "sess=rO0ABXNy"),  # a stale root
]
SER_FORM_NAMES = ["__VIEWSTATE", "data"]


def _field_row(base, path, position, name, **over):
    return {"base": base, "path": path, "position": position, "name": name, "type": "string", "category": "other",
            "sample_values": [], "input_type": None, "required": None, "form_hidden": False,
            "declared_url": False, "held_url": False, **over}


class _Result(list):
    def single(self):
        return self[0] if self else None


class _Session:
    def __init__(self, calls):
        self.calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, cypher, **params):
        self.calls.append((cypher, params))
        rows = _Result()
        if "collect(DISTINCT s.name)" in cypher:
            rows.append({"subdomains": [sub for root, sub, _ in SUBDOMAINS if root in params["domains"]]})
        elif "HAS_SUBDOMAIN" in cypher:
            for root, sub, ip in SUBDOMAINS:
                if root in params["domains"]:
                    rows.append({"root": root, "subdomain": sub, "address": ip, "ip": ip,
                                 "version": "ipv4", "ports": _ports(ip),
                                 "is_cdn": None, "cdn_name": None, "asn": None})
        elif "RESOLVES_TO" in cypher:
            for root in params["apex_roots"]:
                ip = APEX_IPS[root]
                rows.append({"root": root, "address": ip, "ip": ip, "version": "ipv4",
                             "ports": _ports(ip), "is_cdn": None, "cdn_name": None, "asn": None})
        elif "RETURN d.name AS name" in cypher:
            rows.extend({"name": name} for name in GRAPH_DOMAINS)
        elif "MATCH (b:BaseURL" in cypher and "AS status_code" in cypher:
            for url, host in BASEURLS:
                rows.append({"url": url, "host": host, "status_code": 200,
                             "content_type": "text/html", "is_cdn": False, "cdn": None, "asn": None})
        elif "HAS_HEADER" in cypher:
            for url, host, name, value in SER_HEADERS:
                rows.append({"url": url, "host": host, "name": name, "value": value})
        # the vuln-scan builder's parameter query reads sample_values too, so
        # match the serialized builder's map key, not the bare property name
        elif "sample_values: coalesce" in cypher:
            for url, host in BASEURLS:
                rows.append({"base": url, "host": host, "path": "/api/load", "method": "GET",
                             # the OPTIONAL MATCH yields one null-name row for an
                             # endpoint with no Parameter; the builder must skip it
                             "params": [{"name": "data", "sample_values": ["rO0ABXNy"]},
                                        {"name": None, "sample_values": []}]})
        # The injection point builder: the hosts, fields by path, then the endpoints.
        elif cypher.endswith("RETURN b.url AS url, b.host AS host"):
            rows.extend({"url": url, "host": host} for url, host in BASEURLS)
        elif "p.position IN ['query', 'body']" in cypher:
            for url, _ in BASEURLS:
                rows += [_field_row(url, "/fetch", "query", "image_url", type="url",
                                    sample_values=["https://cdn.test/a.png"]),
                         _field_row(url, "/account", "body", "email", input_type="email"),
                         _field_row(url, "/account", "body", "return_url", form_hidden=True, held_url=True)]
        elif "e.body_format AS body_format" in cypher:
            for url, host in BASEURLS:
                endpoint = {"base": url, "host": host, "declared_only": False, "body_format": None,
                            "form_enctype": None, "form_input_names": None, "form_pages": None,
                            "full_url": None, "changes_state": None, "ai_interface_type": None, "is_ai_rag_ingest": None}
                rows += [{**endpoint, "path": "/fetch", "method": "GET", "sources": ["gau"],
                          "full_url": f"{url}/fetch?image_url=https://cdn.test/a.png"},
                         {**endpoint, "path": "/account", "method": "POST", "sources": ["katana"],
                          "form_enctype": "application/x-www-form-urlencoded",
                          "form_input_names": ["email", "return_url", "csrf"], "form_pages": [f"{url}/profile"]},
                         *({**endpoint, "path": path, "method": "POST", "sources": ["katana"], "changes_state": read,
                            "form_input_names": ["q"], "form_pages": [f"{url}/"]}
                           for path, read in (("/find", False), ("/orders/close", True)))]
        elif "openapi_security AS openapi_security" in cypher:
            for url, host in BASEURLS:
                rows.append({"base": url, "host": host, "path": "/api/v2/orders/1", "method": "GET",
                             "category": "api", "sources": ["openapi"], "openapi_security": ["bearer"],
                             "openapi_tags": ["internal"], "declared_only": True,
                             "discovery_status": 401})
                rows.append({"base": url, "host": host, "path": "/api/v2/orders/1", "method": "HEAD",
                             "category": "api", "sources": ["openapi"], "openapi_security": None,
                             "openapi_tags": None, "declared_only": True, "discovery_status": 200})
                # What a previous route exposure run wrote: a route it generated
                # (created by it, listed by nobody else), and one a crawler found
                # that it only enriched.
                rows.append({"base": url, "host": host, "path": "/api/v1/orders/1", "method": "GET",
                             "category": "api", "sources": ["route_exposure"], "creator": "route_exposure",
                             "openapi_security": None, "openapi_tags": None, "declared_only": None,
                             "discovery_status": None})
                rows.append({"base": url, "host": host, "path": "/api/admin/export", "method": "GET",
                             "category": "api", "sources": ["route_exposure"], "creator": "resource_enum",
                             "openapi_security": None, "openapi_tags": None, "declared_only": None,
                             "discovery_status": None})
        elif "finding_type: 'js_file'" in cypher:
            bundle = "https://www.alpha.test/static/app.js"
            for kind, path in (("route", "/admin/dashboard"), ("rest", "/api/admin/stats"),
                               ("rest", "/api/public/news"), ("graphql", "/graphql")):
                rows.append({"source_js": bundle, "base": "https://www.alpha.test", "path": path,
                             "method": "GET", "kind": kind, "category": "api", "template": None})
            rows.append({"source_js": "https://www.old.test/x.js", "base": "https://www.old.test",
                         "path": "/api/stale", "method": "GET", "kind": "rest", "category": "api",
                         "template": None})
            rows.append({"source_js": "upload://bundle.js", "base": "upload", "path": "/api/up",
                         "method": "GET", "kind": "rest", "category": "api", "template": None})
        elif "USES_TECHNOLOGY" in cypher:
            rows.append({"url": "https://www.alpha.test", "technologies": ["Spring Boot", "Java:17"]})
        elif "form_input_names" in cypher:
            for url, host in BASEURLS:
                rows.append({"base": url, "host": host, "path": "/forms/aspnet",
                             "method": "POST", "names": SER_FORM_NAMES})
        # The GraphQL builder: JS Recon's GraphQL Endpoint nodes, then every
        # endpoint with its parameter names (plan 12.12's shapes).
        elif "endpoint_type IN" in cypher:
            for url, _ in BASEURLS:
                rows.append({"base_url": url, "path": "/graphql", "type": "graphql", "full_url": ""})
        elif "HAS_ENDPOINT" in cypher and "base_url" in cypher:
            for url, _ in BASEURLS:
                rows.append({"base_url": url, "path": "/x", "method": "GET", "parameters": ["q"]})
        elif "HAS_ENDPOINT" in cypher and "e.full_url" in cypher:
            for url, _ in BASEURLS:
                rows.append({"url": url + "/e?a=1", "baseurl": url})
        return rows


class _Client:
    calls = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def verify_connection(self):
        return True

    @property
    def driver(self):
        driver = mock.MagicMock()
        driver.session.side_effect = lambda: _Session(_Client.calls)
        return driver


@pytest.fixture
def graph(monkeypatch):
    _Client.calls = []
    monkeypatch.setattr("graph_db.Neo4jClient", _Client)
    return _Client.calls


ROOTS = ["alpha.test", "beta.test", "gamma.test"]


class TestPortScanBuilder:
    def build(self, **kw):
        return gb._build_port_scan_data_from_graph(ROOTS, "u1", "p1", domain_groups=GROUPS, **kw)

    def test_every_root_is_loaded_and_a_stale_one_is_not(self, graph):
        by_host = self.build()["port_scan"]["by_host"]
        assert "api.beta.test" in by_host and "mail.gamma.test" in by_host
        assert "www.old.test" not in by_host
        sub_query = next(p for c, p in graph if "HAS_SUBDOMAIN" in c)
        assert sub_query["domains"] == ROOTS

    def test_the_apex_follows_each_group(self, graph):
        data = self.build()
        apex_query = next(p for c, p in graph if "HAS_SUBDOMAIN" not in c)
        assert apex_query["apex_roots"] == ["alpha.test", "gamma.test"]
        assert "beta.test" not in data["port_scan"]["by_host"]
        assert data["port_scan"]["by_ip"]["10.0.0.3"]["hostnames"] == ["gamma.test"]

    def test_the_first_root_apex_fills_dns_domain_and_others_are_hosts(self, graph):
        data = self.build()
        assert data["domain"] == "alpha.test" and data["domains"] == ROOTS
        assert data["dns"]["domain"]["ips"]["ipv4"] == ["10.0.0.1"]
        assert data["dns"]["subdomains"]["gamma.test"]["ips"]["ipv4"] == ["10.0.0.3"]
        assert data["metadata"]["include_root_domain"] is True

    def test_a_literal_group_excludes_a_host_it_never_listed(self, graph):
        by_host = self.build()["port_scan"]["by_host"]
        assert "www.alpha.test" in by_host
        assert "san-only.alpha.test" not in by_host
        assert "10.0.1.2" not in self.build()["port_scan"]["by_ip"]

    def test_a_wildcard_group_keeps_it(self, graph):
        assert "san-only.beta.test" in self.build()["port_scan"]["by_host"]

    def test_ports_come_through(self, graph):
        data = self.build()
        assert sorted(data["port_scan"]["by_host"]["www.alpha.test"]["ports"]) == [443, 993]
        # 8443 is only open on beta.test's apex, which its group does not include.
        assert data["port_scan"]["all_ports"] == [443, 993]

    def test_a_legacy_single_root_call_is_unchanged(self, graph):
        # No domain_groups: the single flag rules and nothing is narrowed.
        data = gb._build_port_scan_data_from_graph("alpha.test", "u1", "p1", include_root_domain=False)
        assert data["domain"] == "alpha.test" and data["domains"] == ["alpha.test"]
        assert set(data["port_scan"]["by_host"]) == {"www.alpha.test", "san-only.alpha.test"}
        assert not any("apex_roots" in p for _, p in graph)
        assert data["metadata"]["include_root_domain"] is False

    def test_a_single_project_keeps_every_subdomain(self, graph):
        single = [{"rootDomain": "alpha.test", "prefixes": ["www."], "batch": False}]
        data = gb._build_port_scan_data_from_graph(["alpha.test"], "u1", "p1", domain_groups=single)
        assert set(data["port_scan"]["by_host"]) == {"www.alpha.test", "san-only.alpha.test"}

    def test_no_roots_queries_nothing(self, graph):
        data = gb._build_port_scan_data_from_graph([], "u1", "p1", domain_groups=GROUPS)
        assert data["port_scan"]["by_ip"] == {} and graph == []


class TestReconDataBuilder:
    """_build_recon_data_from_graph: Naabu, Masscan, Shodan, OsintEnrichment."""

    def build(self, roots=ROOTS, **kw):
        return gb._build_recon_data_from_graph(roots, "u1", "p1", domain_groups=GROUPS, **kw)

    def test_every_root_is_loaded(self, graph):
        subs = self.build()["dns"]["subdomains"]
        assert "api.beta.test" in subs and "mail.gamma.test" in subs
        assert "www.old.test" not in subs

    def test_the_apex_follows_each_group(self, graph):
        data = self.build()
        assert data["dns"]["domain"]["ips"]["ipv4"] == ["10.0.0.1"]
        assert data["dns"]["domain"]["has_records"] is True
        assert data["dns"]["subdomains"]["gamma.test"]["ips"]["ipv4"] == ["10.0.0.3"]
        assert "beta.test" not in data["dns"]["subdomains"]

    def test_a_literal_group_excludes_an_unlisted_host(self, graph):
        subs = self.build()["dns"]["subdomains"]
        assert "www.alpha.test" in subs and "san-only.alpha.test" not in subs
        assert "san-only.beta.test" in subs

    def test_a_single_root_per_root_call(self, graph):
        # Shodan and OsintEnrichment build one root at a time.
        data = self.build(roots=["beta.test"])
        assert data["domain"] == "beta.test" and data["domains"] == ["beta.test"]
        assert set(data["dns"]["subdomains"]) == {"api.beta.test", "san-only.beta.test"}
        assert data["dns"]["domain"]["ips"]["ipv4"] == []   # beta's apex is out of scope

    def test_the_legacy_call_is_unchanged(self, graph):
        data = gb._build_recon_data_from_graph("alpha.test", "u1", "p1", include_root_domain=True)
        assert data["dns"]["domain"]["ips"]["ipv4"] == ["10.0.0.1"]
        assert set(data["dns"]["subdomains"]) == {"www.alpha.test", "san-only.alpha.test"}
        assert data["metadata"]["include_root_domain"] is True


class TestHttpProbeBuilder:
    """_build_http_probe_data_from_graph: Katana, Hakrawler, ZAP, Ffuf, Kiterunner."""

    def build(self, **kw):
        return gb._build_http_probe_data_from_graph(ROOTS, "u1", "p1", domain_groups=GROUPS, **kw)

    def test_baseurls_are_scoped_to_the_run(self, graph):
        urls = set(self.build()["http_probe"]["by_url"])
        assert urls == {
            "https://www.alpha.test",       # listed
            "https://alpha.test",           # an included apex
            "https://api.beta.test:8443",   # wildcard group; host parsed from the URL
            "http://10.0.9.9:8080",         # under no root: kept, as before
            "https://cdn.thirdparty.example",
        }

    def test_a_stale_roots_baseurl_is_dropped(self, graph):
        assert "https://www.old.test" not in self.build()["http_probe"]["by_url"]

    def test_a_literal_groups_unlisted_host_is_dropped(self, graph):
        assert "https://san-only.alpha.test" not in self.build()["http_probe"]["by_url"]

    def test_an_excluded_apex_is_dropped(self, graph):
        assert "https://beta.test" not in self.build()["http_probe"]["by_url"]

    def test_the_subdomain_scope_list_is_literal_aware(self, graph):
        subs = self.build()["subdomains"]
        assert "san-only.alpha.test" not in subs
        assert {"www.alpha.test", "api.beta.test", "san-only.beta.test", "mail.gamma.test"} <= set(subs)

    def test_a_legacy_call_keeps_the_single_apex_rule_only(self, graph):
        data = gb._build_http_probe_data_from_graph("alpha.test", "u1", "p1", include_root_domain=False)
        urls = set(data["http_probe"]["by_url"])
        assert "https://alpha.test" not in urls                 # its apex is excluded
        assert "https://www.old.test" in urls                   # no stale filter without groups
        assert not any("RETURN d.name AS name" in c for c, _ in graph)


class TestGraphqlBuilder:
    """_build_graphql_data_from_graph: GraphqlScan, WebCachePoison."""

    def build(self, groups=GROUPS):
        return gb._build_graphql_data_from_graph(ROOTS, "u1", "p1", settings={}, domain_groups=groups)

    def test_a_stale_host_is_dropped_everywhere(self, graph):
        data = self.build()
        assert "https://www.old.test" not in data["http_probe"]["by_url"]
        assert "https://www.old.test" not in data["resource_enum"]["by_base_url"]
        assert not [e for e in data["js_recon"]["endpoints"] if "old.test" in e["source_js"]]
        assert "https://www.alpha.test" in data["resource_enum"]["by_base_url"]

    def test_no_apex_rule_is_added(self, graph):
        # GraphQL scanning never honoured Include Root Domain; it still does not.
        assert "https://beta.test" in self.build()["http_probe"]["by_url"]

    def test_the_roots_are_recorded(self, graph):
        data = self.build()
        assert data["domain"] == "alpha.test" and data["domains"] == ROOTS

    def test_a_legacy_call_is_unfiltered(self, graph):
        data = gb._build_graphql_data_from_graph("alpha.test", "u1", "p1", settings={})
        assert "https://www.old.test" in data["http_probe"]["by_url"]


class TestSerializedBuilder:
    """_build_serialized_data_from_graph: the partial serialized-object scan.

    The first E2E found the partial re-detecting 0 candidates: it reused the
    GraphQL builder, which zeroes response headers and drops every parameter.
    This builder rebuilds the three sections the scanner reads.
    """

    def build(self, groups=GROUPS):
        return gb._build_serialized_data_from_graph(ROOTS, "u1", "p1", settings={},
                                                    domain_groups=groups)

    def test_a_stale_host_is_dropped_everywhere(self, graph):
        data = self.build()
        assert not any("old.test" in u for u in data["http_probe"]["by_url"])
        assert not any("old.test" in b for b in data["resource_enum"]["by_base_url"])
        assert not any("old.test" in f["found_at"] for f in data["resource_enum"]["forms"])

    def test_the_apex_rule_is_honoured(self, graph):
        # Unlike the GraphQL builder, the serialized partial always honoured
        # Include Root Domain: beta's group has no "." prefix.
        by_url = self.build()["http_probe"]["by_url"]
        assert "https://beta.test" not in by_url
        assert "https://beta.test/x" not in by_url
        assert "https://alpha.test" in by_url

    def test_response_headers_are_rebuilt_per_response_url(self, graph):
        by_url = self.build()["http_probe"]["by_url"]
        # an endpoint URL that is not a BaseURL still gets its own entry, and a
        # repeated header name (two Set-Cookie) keeps every value
        assert by_url["https://www.alpha.test/app"]["headers"]["set_cookie"] == [
            "sess=rO0ABXNy; Path=/", "theme=dark; Path=/"]
        assert by_url["https://www.alpha.test"]["headers"] == {"server": ["nginx"]}

    def test_parameters_keep_their_sample_values(self, graph):
        eps = self.build()["resource_enum"]["by_base_url"]["https://www.alpha.test"]["endpoints"]
        assert eps["/api/load"] == {"method": "GET",
                                    "parameters": {"data": {"sample_values": ["rO0ABXNy"]}}}

    def test_forms_carry_field_names_only(self, graph):
        forms = [f for f in self.build()["resource_enum"]["forms"]
                 if f["found_at"].startswith("https://www.alpha.test/")]
        assert forms == [{"found_at": "https://www.alpha.test/forms/aspnet",
                          "action": "https://www.alpha.test/forms/aspnet", "method": "POST",
                          "inputs": [{"name": "__VIEWSTATE", "value": ""},
                                     {"name": "data", "value": ""}]}]

    def test_a_legacy_call_follows_the_subdomain_list_apex_rule(self, graph):
        without = gb._build_serialized_data_from_graph(
            "alpha.test", "u1", "p1", settings={"SUBDOMAIN_LIST": ["www."]})
        assert "https://alpha.test" not in without["http_probe"]["by_url"]
        assert "https://www.alpha.test" in without["http_probe"]["by_url"]
        with_apex = gb._build_serialized_data_from_graph(
            "alpha.test", "u1", "p1", settings={"SUBDOMAIN_LIST": ["www.", "."]})
        assert "https://alpha.test" in with_apex["http_probe"]["by_url"]

    def test_the_rebuilt_corpus_is_what_the_scanner_reads(self, graph):
        from recon.serialized_scan import run_serialized_scan
        data = self.build()
        run_serialized_scan(data, {"SERIALIZED_SCAN_ENABLED": True})
        found = {(f["deser_format"], f["deser_transport"], f["endpoint_url"])
                 for f in data["serialized_scan"]["findings"]}
        assert ("native_java", "cookie", "https://www.alpha.test/app") in found
        assert ("native_java", "param", "https://www.alpha.test/api/load") in found
        assert not any("old.test" in url or url.startswith("https://beta.test/")
                       for _, _, url in found)


class TestRouteExposureBuilder:
    """_build_route_exposure_data_from_graph: the partial route exposure scan."""

    def build(self, groups=GROUPS, settings=None):
        return gb._build_route_exposure_data_from_graph(ROOTS, "u1", "p1", settings=settings or {},
                                                        domain_groups=groups)

    def test_a_stale_host_and_an_excluded_apex_are_dropped(self, graph):
        data = self.build()
        for section in (data["http_probe"]["by_url"], data["resource_enum"]["by_base_url"]):
            assert not any("old.test" in u for u in section)
            assert "https://beta.test" not in section
        assert "https://alpha.test" in data["http_probe"]["by_url"]

    def test_routes_keep_methods_openapi_and_the_denied_hint(self, graph):
        eps = self.build()["resource_enum"]["by_base_url"]["https://www.alpha.test"]["endpoints"]
        assert eps["/api/v2/orders/1"] == {
            "methods": ["GET", "HEAD"], "category": "api", "sources": ["openapi"],
            "declared_only": True,
            "openapi": {"GET": {"security": ["bearer"], "tags": ["internal"]}},
            "status_code": 401,
        }

    def test_technologies_and_ip_mode_targets(self, graph):
        data = self.build(settings={"IP_MODE": True, "TARGET_IPS": ["10.0.0.1"]})
        assert data["http_probe"]["by_url"]["https://www.alpha.test"]["technologies"] == ["Spring Boot", "Java:17"]
        assert data["metadata"]["expanded_ips"] == ["10.0.0.1"]
        assert data["subdomains"] == []

    def test_the_rebuilt_corpus_is_what_the_scanner_reads(self, graph):
        from recon.route_exposure import harvest, ranking
        corpus = harvest.harvest(self.build())
        route = corpus.routes[("https://www.alpha.test", "/api/v2/orders/1", "GET")]
        ranking.score(route)
        assert {"openapi", "openapi_tag", "declared_only", "seen_denied"} <= set(route.hints)
        assert corpus.technologies["https://www.alpha.test"] == {"Spring Boot", "Java:17"}

    def test_a_route_only_the_scan_created_is_not_read_back(self, graph):
        eps = self.build()["resource_enum"]["by_base_url"]["https://www.alpha.test"]["endpoints"]
        assert "/api/v1/orders/1" not in eps
        # Created by a crawler: the scan's enrichment replaced its null sources,
        # but it is still recon's route.
        assert "/api/admin/export" in eps

    def test_a_route_the_scan_wrote_is_generated_again_with_its_provenance(self, graph):
        from recon.route_exposure import generators, harvest
        corpus = harvest.harvest(self.build())
        generators.generate(corpus, {"version_variants": True})
        route = corpus.routes[("https://www.alpha.test", "/api/v1/orders/1", "GET")]
        assert route.generated_by == "version"
        assert route.variant_of == "/api/v2/orders/1"

    def test_js_recon_endpoints_come_back_with_their_bundle_in_scope_only(self, graph):
        eps = self.build()["js_recon"]["endpoints"]
        assert {(e["type"], e["path"]) for e in eps} == {
            ("route", "/admin/dashboard"), ("rest", "/api/admin/stats"), ("rest", "/api/public/news")}
        assert all(e["source_js"] == "https://www.alpha.test/static/app.js" for e in eps)
        assert eps[1]["resolved_url"] == "https://www.alpha.test/api/admin/stats"

    def test_a_partial_run_tags_the_client_gated_api_as_a_full_run_does(self, graph):
        from recon.route_exposure import harvest
        corpus = harvest.harvest(self.build(), routers=True)     # as the scanner calls it
        assert corpus.routes[("https://www.alpha.test", "/api/admin/stats", "GET")].client_gated
        assert not corpus.routes[("https://www.alpha.test", "/api/public/news", "GET")].client_gated

    def test_no_roots_reads_nothing(self, graph):
        data = gb._build_route_exposure_data_from_graph([], "u1", "p1", settings={})
        assert data["http_probe"]["by_url"] == {} and graph == []


class TestInjectionPointBuilder:
    """_build_injection_point_data_from_graph: the partial Injection Point Scan."""

    def build(self, groups=GROUPS, settings=None):
        return gb._build_injection_point_data_from_graph(ROOTS, "u1", "p1", settings=settings or {},
                                                         domain_groups=groups)

    def test_a_stale_host_and_an_excluded_apex_are_dropped(self, graph):
        data = self.build()
        for section in (data["http_probe"]["by_url"], data["resource_enum"]["by_base_url"]):
            assert not any("old.test" in u for u in section)
            assert "https://beta.test" not in section
        assert not any("old.test" in f["action"] for f in data["resource_enum"]["forms"])
        assert "https://alpha.test" in data["http_probe"]["by_url"]

    def test_the_rebuilt_corpus_is_what_the_collector_reads(self, graph):
        from recon.injection_points import collect
        data = self.build()
        assert data["http_probe"]["by_url"]["https://www.alpha.test"]["technologies"] == ["Spring Boot", "Java:17"]
        targets = {(t.path, t.method): t for t in collect.collect(data).targets
                   if t.baseurl == "https://www.alpha.test"}
        account = targets[("/account", "POST")]
        assert account.body_format == "form" and not account.archive_only
        # A name with no Parameter node, or one this scan wrote as hidden, is hidden.
        assert {f.name: f.hidden for f in account.open_fields()} == {
            "email": False, "return_url": True, "csrf": True}
        # What a full scan read in the buttons, and that nobody has read them yet.
        read = {path: (targets[(path, "POST")].changes_state, targets[(path, "POST")].unread)
                for path in ("/account", "/find", "/orders/close")}
        assert read == {"/account": (False, True), "/find": (False, False), "/orders/close": (True, False)}
        # The graph keeps that a value was an address, not the value.
        assert {f.name for f in account.open_fields() if f.held_url} == {"return_url"}

    def test_an_archives_full_address_does_not_make_its_page_live(self, graph):
        from recon.injection_points import collect
        fetch = next(t for t in collect.collect(self.build()).targets
                     if t.path == "/fetch" and t.baseurl == "https://www.alpha.test")
        assert fetch.archive_only
        assert [f.value for f in fetch.open_fields()] == ["https://cdn.test/a.png"]

    def test_ip_mode_targets(self, graph):
        data = self.build(settings={"IP_MODE": True, "TARGET_IPS": ["10.0.0.1"]})
        assert data["metadata"]["expanded_ips"] == ["10.0.0.1"] and data["subdomains"] == []

    def test_no_roots_reads_nothing(self, graph):
        data = gb._build_injection_point_data_from_graph([], "u1", "p1", settings={})
        assert data["http_probe"]["by_url"] == {} and graph == []


class TestGraphUrlScope:
    def keep(self, graph, **kw):
        session = _Session(graph)
        return gb.graph_url_scope(session, "u1", "p1", ROOTS, GROUPS, **kw)

    def test_rules(self, graph):
        keep = self.keep(graph)
        assert keep("www.alpha.test") and keep("api.beta.test") and keep("10.0.0.1")
        assert not keep("www.old.test")          # stale
        assert not keep("san-only.alpha.test")   # literal, unlisted
        assert not keep("beta.test")             # excluded apex
        assert keep("")                          # unattributable: kept

    def test_without_the_apex_rule(self, graph):
        assert self.keep(graph, apex_filter=False)("beta.test")


class TestVulnScanBuilder:
    """_build_vuln_scan_data_from_graph: Nuclei, SecurityChecks, SubdomainTakeover,
    VhostSni, OriginDiscovery."""

    def build(self, **kw):
        return gb._build_vuln_scan_data_from_graph(ROOTS, "u1", "p1", domain_groups=GROUPS, **kw)

    def test_every_root_and_the_apex_per_group(self, graph):
        data = self.build()
        assert data["dns"]["domain"]["ips"]["ipv4"] == ["10.0.0.1"]          # alpha apex included
        assert data["dns"]["subdomains"]["gamma.test"]["ips"]["ipv4"] == ["10.0.0.3"]
        assert "beta.test" not in data["dns"]["subdomains"]                  # beta apex excluded
        assert {"www.alpha.test", "api.beta.test", "mail.gamma.test"} <= set(data["dns"]["subdomains"])

    def test_a_literal_group_excludes_its_unlisted_host(self, graph):
        data = self.build()
        assert "san-only.alpha.test" not in data["dns"]["subdomains"]
        assert "san-only.alpha.test" not in data["subdomains"]

    def test_baseurls_and_discovered_urls_are_scoped(self, graph):
        data = self.build()
        assert "https://www.old.test" not in data["http_probe"]["by_url"]
        assert "https://beta.test" not in data["http_probe"]["by_url"]        # excluded apex
        assert "https://api.beta.test:8443" in data["http_probe"]["by_url"]
        assert not any("old.test" in u for u in data["resource_enum"]["discovered_urls"])

    def test_the_roots_are_recorded(self, graph):
        data = self.build()
        assert data["domain"] == "alpha.test" and data["domains"] == ROOTS
        assert data["metadata"]["include_root_domain"] is True               # alpha (primary) apex in scope
