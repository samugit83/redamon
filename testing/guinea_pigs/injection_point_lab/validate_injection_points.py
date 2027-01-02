#!/usr/bin/env python3
"""End-to-end validator for the Injection Point Scan against this lab.

    python3 validate_injection_points.py setup S1 [--start]   # create the temp project over MCP
    python3 validate_injection_points.py start <projectId> [S2]   # a scenario: empty only its services' logs
    python3 validate_injection_points.py verify S1 <projectId>  # wait, then compare with expected_results.yaml
                                                                # --alongside: another lab scan ran on the other sites
    python3 validate_injection_points.py stop-during S2 <projectId>  # press stop while the tests run
    python3 validate_injection_points.py reset-hits [S2]
    python3 validate_injection_points.py flag b01-fixed on|off   # a behaviour switch of the main service
    python3 validate_injection_points.py join-sandbox | leave-sandbox   # for the agent scenarios

The hit log of each service (/tmp/hits.jsonl) is the truth about what was sent;
the scanner's own counters are only printed. What a scan wrote is read from the
graph, in the project's own tenant. Reads MCP_SERVER_TOKEN and NEO4J_PASSWORD
from the repo .env and never prints them. Traffic is attributed by the module's
own window (injection_point_scan.summary.started_at .. finished_at) with every
other sender of its phase off, so the module is alone in it.
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
EXPECTED = yaml.safe_load((HERE / "expected_results.yaml").read_text())
ROLES = EXPECTED["roles"]
#: The twin runs the main service's site, so every row of `main` is a row of the twin too.
for _rows in (*(EXPECTED[k] for k in ("ssrf_leads", "ssrf_traps", "hints", "findings", "results", "hidden_fields", "soap")),
              EXPECTED["hit_rules"]["never_by_module"], EXPECTED["hit_rules"]["redirect_targets"]):
    _rows += [{**row, "role": "twin"} for row in _rows if row["role"] == "main"]
#: Service names of a domain scenario (`names` in its row). They resolve through /etc/hosts of
#: the machine, which a scan container and the tools it starts take over: see README.md.
NAMES: dict = {}
CONTAINER = "redamon-injection-{}"
REPORTS = HERE / "reports"
SOURCE = "injection_point_scan"
TOKEN = os.environ.get("LAB_TOKEN", "lab-token")
#: What no test value may ever hold (the unit tests check the same words on every value the
#: engine can build; here on every value that arrived).
NEVER_SENT = re.compile(
    r";|--|\b(union|select|insert|update|delete|drop|alter|create|truncate|exec|into|having)\b"
    r"|sleep|delay|benchmark|waitfor|timeout|__|import|eval\(|system|popen|getruntime|constructor|require\(", re.I)
#: Values that could match more rows than the original one, and the pages whose POST only reads
#: (section 5.2 of the plan): anywhere else such a value could change every row.
WIDENING = re.compile(r"\bor\b.*(?:=|\blike\b)|\|\||\$ne|^\*$", re.I)
READS = re.compile(r"/(?![^/]*(?:add|update|save|create|edit|delete|remove|set|move|import))[^/]*"
                   r"\b(search|filter|find|query|lookup|list|autocomplete|suggest|browse)(\.\w{2,5})?/?$", re.I)
#: The made-up host of the redirect test: ten letters. The lab's own pages name site.example.
MARKER = re.compile(r"//[a-z]{10}\.example/")
COUNTERS = "/tmp/counters.json"
FINISHED = ("completed", "complete", "done", "finished", "error", "failed", "stopped")


def _env(name: str, default: str = "") -> str:
    for line in (REPO / ".env").read_text().splitlines():
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip().strip("\"'")
    return default


@lru_cache
def ip(role: str) -> str:
    """The service's address on LAB_NETWORK, "" when it is not on it."""
    network = os.environ.get("LAB_NETWORK", "redamon-network")
    out = subprocess.run(["docker", "inspect", CONTAINER.format(role), "--format", "{{json .NetworkSettings.Networks}}"],
                         capture_output=True, text=True, check=False)
    return (json.loads(out.stdout or "{}").get(network) or {}).get("IPAddress", "")


def role_of(url: str) -> str:
    host = urlsplit(url).hostname or ""
    return next((role for role in ROLES if host and host in (ip(role), NAMES.get(role))), "?")


# --- the product, over MCP -------------------------------------------------

def _mcp():
    os.environ.setdefault("MCP_URL", f"http://localhost:{_env('WEBAPP_PORT', '3000')}/api/mcp-server")
    sys.path.insert(0, str(HERE.parent / "route_exposure_lab"))
    import mcp_client  # noqa: PLC0415 - reads the token on import
    mcp_client.init()
    return mcp_client


def call(mcp, tool: str, args: dict) -> dict:
    result, is_error = mcp.call(tool, args)
    if is_error:
        raise SystemExit(f"{tool} refused: {json.dumps(result)[:800]}")
    return result if isinstance(result, dict) else {"text": result}


def base_settings() -> dict:
    return {
        "scanModules": ["port_scan", "http_probe", "resource_enum", "js_recon"],
        "injectionPointScanEnabled": True,
        # On by default in the product. A scenario names the tests it turns on, and the checks read them there.
        "injectionPointScanProbeUrlFields": False, "injectionPointScanProbeBodyFields": False,
        # The lab's POST-only and JSON routes are known from its OpenAPI document.
        "openapiAutoDiscover": True,
        "cveLookupEnabled": False, "mitreEnabled": False, "nmapEnabled": False, "shodanEnabled": False,
        # Every other sender of the module's phase off, so it is alone in its window.
        "routeExposureEnabled": False, "webCachePoisonEnabled": False, "graphqlSecurityEnabled": False,
        "subdomainTakeoverEnabled": False, "vhostSniEnabled": False, "originDiscoveryEnabled": False,
        "aiSurfaceReconEnabled": False,
        # It sends hundreds of made-up field names, which only make the logs hard to compare.
        "arjunEnabled": False,
    }


#: A domain scan asks the outside world about the name. The lab's names mean nothing there.
NO_LOOKUPS = {name: False for name in (
    "subdomainDiscoveryEnabled", "whoisEnabled", "crtshEnabled", "hackerTargetEnabled", "subfinderEnabled",
    "amassEnabled", "knockpyReconEnabled", "purednsEnabled", "otxEnabled", "urlscanEnabled", "uncoverEnabled",
    "osintEnrichmentEnabled", "gauEnabled", "paramspiderEnabled", "censysEnabled", "fofaEnabled", "netlasEnabled",
    "virusTotalEnabled", "zoomEyeEnabled", "criminalIpEnabled", "subjackEnabled", "ipAttributionEnabled")}


def scenario_of(name: str) -> dict:
    """The scenario's row. `like` takes the rest from another one; `{role}` in a setting is
    that service's address."""
    row = EXPECTED["scenarios"][name]
    if "like" in row:
        base = scenario_of(row["like"])
        row = {**base, **row, "settings": {**(base.get("settings") or {}), **(row.get("settings") or {})}}

    def fill(value):
        if isinstance(value, list):
            return [fill(v) for v in value]
        return ip(value[1:-1]) if isinstance(value, str) and re.fullmatch(r"\{\w+\}", value) else value

    return {**row, "settings": {k: fill(v) for k, v in (row.get("settings") or {}).items()}}


def cmd_setup(name: str, start: bool) -> str:
    scenario = scenario_of(name)
    targets = scenario.get("targets") or scenario["roles"]
    missing = [role for role in targets if not ip(role)]
    if missing:
        raise SystemExit(f"not running, or not on LAB_NETWORK: {missing}")
    mcp = _mcp()
    names = [(scenario.get("names") or {}).get(role) for role in targets]
    settings, scope = {**base_settings(), **scenario["settings"]}, {"targetIps": [ip(r) for r in targets]}
    if any(names):
        for role, host in zip(targets, names):
            if socket.gethostbyname(host) != ip(role):
                raise SystemExit(f"{host} is not {ip(role)} in /etc/hosts: see README.md")
        settings = {**NO_LOOKUPS, **settings}
        if "domain_discovery" not in scenario.get("no_modules", []):
            settings["scanModules"] = ["domain_discovery", *settings["scanModules"]]
        # Typed as hosts, not as a domain: a domain alone means "find its subdomains", the name itself left out.
        scope = {"domainBatchHosts": names}
    body = call(mcp, "create_project", {
        "name": f"injection-points-e2e {name} (temp)", "engagementKind": "internal", **scope, "settings": settings,
        "idempotencyKey": f"injection-points-e2e-{name}-{int(time.time())}",
    })
    project_id = body.get("projectId") or body.get("id") or (body.get("project") or {}).get("id")
    print(f"project {project_id}  scope={scope}")
    if scenario.get("login"):
        # MCP has no tool for a login on purpose, so this one is typed in the browser.
        print("save its login first (Authentication tab: bearer, LAB_TOKEN), then `start`")
        return project_id
    if start:
        cmd_start(project_id, mcp, targets)
    return project_id


def cmd_start(project_id: str, mcp=None, roles=None) -> None:
    """``roles``: only their logs are emptied, so scans of other services may run meanwhile."""
    mcp = mcp or _mcp()
    reset_hits(roles)
    print(json.dumps(call(mcp, "start_recon", {"projectId": project_id}))[:300])


def wait(mcp, project_id: str, timeout_s: int = 3600) -> str:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        status = call(mcp, "get_recon_status", {"projectId": project_id})
        state = str(status.get("status") or status.get("state") or "").lower()
        if state in FINISHED:
            return state
        # A restarted orchestrator forgets its run and reports idle with the last run.
        last = status.get("lastRun") or {}
        if state == "idle" and (last.get("completed") or last.get("status") == "canceled"):
            return str(last.get("status") or "completed")
        time.sleep(10)
    raise SystemExit("the scan did not finish in time")


# --- the lab ---------------------------------------------------------------

def hits(role: str) -> list:
    out = subprocess.run(["docker", "exec", CONTAINER.format(role), "cat", "/tmp/hits.jsonl"],
                         capture_output=True, text=True, check=False)
    return [json.loads(line) for line in out.stdout.splitlines() if line.strip()]


def reset_hits(roles=None) -> None:
    for role in roles or ROLES:
        subprocess.run(["docker", "exec", CONTAINER.format(role), "sh", "-c", f": > /tmp/hits.jsonl; rm -f {COUNTERS}"],
                       check=False, capture_output=True)


def set_flag(name: str, on: bool) -> None:
    """A switch of the main service; `bulk-*` picks the pages the bulk service links to."""
    subprocess.run(["docker", "exec", CONTAINER.format("bulk" if name.startswith("bulk-") else "main"), *(["touch"] if on else ["rm", "-f"]),
                    f"/tmp/flags/{name}"], check=True)


def flags() -> list:
    return subprocess.run(["docker", "exec", CONTAINER.format("main"), "ls", "/tmp/flags"],
                          capture_output=True, text=True, check=False).stdout.split()


def sandbox_network(action: str) -> None:
    """Put the lab on (`connect`) or take it off (`disconnect`) the agent sandbox's network.

    Every person's sandbox has a network of its own, and a scan never targets an address on it.
    So the sandbox gets a route: the leads keep the address the scan saw, LAB_NETWORK's."""
    def docker(*args: str) -> str:
        return subprocess.run(["docker", *args], capture_output=True, text=True, check=False).stdout.strip()

    networks = docker("network", "ls", "--filter", "name=redamon-sbx-", "--format", "{{.Name}}").split()
    sandboxes = docker("ps", "--filter", "name=redamon-kali-", "--format", "{{.Names}}").split()
    if len(networks) != 1 or len(sandboxes) != 1:
        raise SystemExit(f"expected one sandbox, found {sandboxes}: open one agent chat first")
    for role in ROLES:
        docker("network", action, networks[0], CONTAINER.format(role))
        there = (json.loads(docker("inspect", CONTAINER.format(role), "--format", "{{json .NetworkSettings.Networks}}")
                            or "{}").get(networks[0]) or {}).get("IPAddress")
        if action == "connect" and there and ip(role):
            docker("exec", "-u", "root", sandboxes[0], "ip", "route", "replace", ip(role), "via", there)
            # A connection only: a request would count as a hit of the scan under test.
            seen = docker("exec", sandboxes[0], "curl", "-s", "-o", "/dev/null", "-m", "5", "--connect-only",
                          "-w", "%{remote_ip}", f"http://{ip(role)}/")
            print(f"{role}: {ip(role)} from the sandbox {'answers' if seen else 'does not answer'}")


def shapes(log: list) -> Counter:
    """What was asked, without the values a crawler may order or repeat differently."""
    return Counter({(h["method"], h["path"], tuple(sorted(set(h["fields"])))) for h in log})


# --- the graph -------------------------------------------------------------

def graph(query: str, project_id: str) -> list:
    """Rows of a read-only query whose RETURN is one JSON text named `row`.

    base64, because cypher-shell escapes the quotes of a string but not its backslashes."""
    out = subprocess.run(
        ["docker", "exec", "-i", "-e", "NEO4J_PASSWORD", "redamon-neo4j", "cypher-shell", "-u", "neo4j",
         "--access-mode", "read", "--format", "plain", "-P", f"pid => '{project_id}'"],
        input=f"CALL {{ {query} }} RETURN apoc.text.base64Encode(row) AS row;", capture_output=True, text=True,
        env={**os.environ, "NEO4J_PASSWORD": _env("NEO4J_PASSWORD")})
    if out.returncode:
        raise SystemExit(f"cypher-shell: {out.stderr[:400]}")
    return [json.loads(base64.b64decode(line.strip().strip('"'))) for line in out.stdout.splitlines()[1:]
            if line.strip()]


def read_graph(project_id: str) -> dict:
    return {
        "leads": graph(
            "MATCH (v:Vulnerability {project_id: $pid, source: 'injection_point_scan'}) "
            "OPTIONAL MATCH (e)-[:HAS_VULNERABILITY]->(v) WHERE e:Endpoint OR e:BaseURL "
            "OPTIONAL MATCH (v)-[:AFFECTS_PARAMETER]->(p:Parameter) "
            "WITH v, collect(DISTINCT labels(e)[0]) AS parents, collect(DISTINCT p {.name, .position, "
            ".injection_hint_reasons}) AS fields "
            "RETURN apoc.convert.toJson({props: properties(v), parents: parents, fields: fields}) AS row",
            project_id),
        "fields": graph(
            "MATCH (e:Endpoint)-[:HAS_PARAMETER]->(p:Parameter {project_id: $pid}) "
            "RETURN apoc.convert.toJson({baseurl: p.baseurl, path: p.endpoint_path, name: p.name, "
            "position: p.position, hints: coalesce(p.injection_hints, []), reasons: "
            "coalesce(p.injection_hint_reasons, []), result: p.injection_result, reason: p.injection_reason, "
            "tested_at: p.injection_tested_at, injectable: p.is_injectable, hidden: p.form_hidden, "
            "source: p.source, method: e.method}) AS row", project_id),
        "posts": graph(
            "MATCH (e:Endpoint {project_id: $pid}) WHERE e.injection_posts_sent IS NOT NULL "
            "RETURN apoc.convert.toJson({baseurl: e.baseurl, path: e.path, method: e.method, sent: "
            "e.injection_posts_sent, first_at: e.injection_posts_first_at, last_at: e.injection_posts_last_at}) AS row",
            project_id),
        "soap": graph(
            "MATCH (e:Endpoint {project_id: $pid}) WHERE e.soap_operations IS NOT NULL "
            "RETURN apoc.convert.toJson({baseurl: e.baseurl, path: e.path, operations: e.soap_operations}) AS row",
            project_id),
    }


def nodes_holding(value: str, project_id: str) -> list:
    return graph(
        "MATCH (n {project_id: $pid}) WHERE any(k IN keys(n) WHERE apoc.convert.toJson(n[k]) CONTAINS "
        f"'{value}') RETURN apoc.convert.toJson({{label: labels(n)[0], source: n.source, path: n.endpoint_path, "
        f"keys: [k IN keys(n) WHERE apoc.convert.toJson(n[k]) CONTAINS '{value}']}}) AS row LIMIT 5", project_id)


def submitted_by_a_crawler(hit: dict, row: dict, crawled: list) -> bool:
    """A browser crawler that presses the button of a GET form reports the address it
    landed on, hidden field and all, as any other link of the site. That value is the
    crawler's own, so it says nothing about what this module stores."""
    seen = {urlsplit(url).path for url in crawled
            if row["value"] in dict(parse_qsl(urlsplit(url).query)).get(row["field"], "")}
    return (hit["label"], hit["source"], hit["keys"]) == ("Parameter", "resource_enum", ["sample_values"]) \
        and hit["path"] in seen


# --- the checks ------------------------------------------------------------

def _ts(value: str) -> float:
    return datetime.fromisoformat(value).timestamp()


def check_leads(found: dict, scenario: dict) -> list:
    problems = []
    leads = {(role_of(v["props"]["baseurl"]), v["props"]["http_method"], v["props"]["path"],
              v["props"]["injection_field"]): v
             for v in found["leads"] if v["props"]["injection_class"] == "ssrf"}
    want = {(r["role"], r["method"], r["path"], r["field"]): r for r in EXPECTED["ssrf_leads"]
            if r["role"] in scenario["roles"]}
    problems += [f"missing SSRF lead {key}" for key in sorted(set(want) - set(leads))]
    problems += [f"unexpected SSRF lead {key}" for key in sorted(set(leads) - set(want))]
    for key in sorted(set(want) & set(leads)):
        row, props = want[key], leads[key]["props"]
        exact = {"severity": "info", "needs_agent_confirmation": True, "injection_proof": "name_only",
                 "injection_payload": "", "injection_position": row["position"],
                 "injection_subtype": row["subtype"], "confidence": 0.3, "type": "ssrf", "category": "ssrf",
                 "source": SOURCE}
        problems += [f"{key}: {k}={props.get(k)!r}, expected {v!r}" for k, v in exact.items() if props.get(k) != v]
        if "?" in props.get("matched_at", "?"):
            problems.append(f"{key}: matched_at {props.get('matched_at')!r} is missing or carries a query string")
        problems += [f"{key}: {k} is not flat" for k, v in props.items() if isinstance(v, dict)]
        if leads[key]["parents"] != ["Endpoint"]:
            problems.append(f"{key}: hangs from {leads[key]['parents']}, expected its Endpoint")
        fields = leads[key]["fields"]
        if len(fields) != 1 or fields[0]["name"] != row["field"]:
            problems.append(f"{key}: affects {fields}, expected one Parameter {row['field']}")
        elif set(fields[0]["injection_hint_reasons"] or []) != set(row["reasons"]):
            problems.append(f"{key}: reasons {fields[0]['injection_hint_reasons']}, expected {row['reasons']}")
    return problems


def body_tests(scenario: dict) -> bool:
    return scenario["settings"].get("injectionPointScanProbeBodyFields") is True


def expected_findings(scenario: dict) -> dict:
    """(role, path, field, where) -> row, for the services and the login of this scenario."""
    if not scenario.get("tests"):
        return {}
    without = scenario.get("without") or []
    return {(r["role"], r["path"], r["field"], r.get("where", "value")): r for r in EXPECTED["findings"]
            if r["role"] in scenario["roles"] and r["id"] not in without
            and (scenario.get("login") or not r.get("login"))
            and (body_tests(scenario) or r.get("method", "GET") == "GET")}


def check_findings(found: dict, scenario: dict) -> list:
    problems, got = [], {}
    for v in found["leads"]:
        props = v["props"]
        if props["injection_class"] == "ssrf":
            continue
        key = (role_of(props["baseurl"]), props["path"], props["injection_field"], props["injection_where"])
        if key in got:
            problems.append(f"two leads for {key}")
        got[key] = v
    want = expected_findings(scenario)
    if scenario.get("group_budget"):        # it stops early: what it finds must be planted, no more
        want = {k: row for k, row in expected_findings({**scenario, "tests": True}).items() if k in got}
    if scenario.get("kept"):
        got = {k: v for k, v in got.items() if k in want}       # the rest belongs to the earlier scan: check_kept
    problems += [f"{want[key]['id']} not found: {key}" for key in sorted(set(want) - set(got))]
    problems += [f"false alarm {key}: {got[key]['props']['injection_class']}, "
                 f"{got[key]['props']['injection_proof']}" for key in sorted(set(got) - set(want))]
    for key in sorted(set(want) & set(got)):
        row, props = want[key], got[key]["props"]
        exact = {"injection_class": row["class"], "source": SOURCE, "category": row["class"],
                 "needs_agent_confirmation": row.get("severity", "") == ""}
        if row.get("engine"):
            exact["injection_engine"] = row["engine"]
        if row.get("severity"):
            exact["severity"] = row["severity"]
        problems += [f"{row['id']}: {k}={props.get(k)!r}, expected {v!r}" for k, v in exact.items() if props.get(k) != v]
        problems += [f"{row['id']}: {k} is not flat" for k, v in props.items() if isinstance(v, dict)]
        if got[key]["parents"] != ["Endpoint"] or [f["name"] for f in got[key]["fields"]] != [row["field"]]:
            problems.append(f"{row['id']}: linked to {got[key]['parents']} and {got[key]['fields']}")
    return problems


def check_results(found: dict, scenario: dict) -> list:
    if not scenario.get("tests"):
        return []
    problems = []
    want = [r for r in EXPECTED["results"] + (scenario.get("results") or []) if r["role"] in scenario["roles"]
            and (body_tests(scenario) or r.get("method", "GET") == "GET")]
    want += [{**r, "id": "never sent", "result": "skipped"} for r in EXPECTED["hit_rules"]["never_by_module"]
             if r["role"] in scenario["roles"] and r.get("reason")
             and (body_tests(scenario) or r.get("method", "GET") == "GET")]
    for row in want:
        fields = [f for f in found["fields"] if f["path"] == row["path"] and role_of(f["baseurl"]) == row["role"]
                  and f["method"] == row.get("method", "GET") and row.get("field") in (None, f["name"])]
        if not fields:
            problems.append(f"{row['id']} {row['path']}: no field of it in the graph")
        problems += [f"{row['id']} {f['path']} {f['name']}: {f['result']}/{f['reason']}, expected "
                     f"{row.get('result')}/{row.get('reason', '')}" for f in fields
                     if (row.get("result") and f["result"] != row["result"])
                     or (row.get("reason") and f["reason"] != row["reason"])]
    if body_tests(scenario):
        traps = {(r["role"], r["path"]) for r in EXPECTED["hit_rules"]["never_by_module"]}
        problems += [f"trap {f['method']} {f['path']} {f['name']}: {f['result']}/{f['reason']}, expected a reason"
                     for f in found["fields"] if (role_of(f["baseurl"]), f["path"]) in traps
                     and not (f["result"] == "skipped" and f["reason"])]
    # The module never says a field is injectable: only a scanner that proved it, or a person.
    problems += [f"{f['path']} {f['name']}: is_injectable={f['injectable']} by {f['source']}"
                 for f in found["fields"] if f["injectable"] and f["source"] == SOURCE]
    return problems


def identity(found: dict) -> dict:
    """What a second scan of an unchanged site must leave exactly as it was."""
    return {
        "findings": sorted([v["props"]["id"], v["props"]["injection_class"], v["props"]["severity"]]
                           for v in found["leads"]),
        "fields": sorted([f["baseurl"], f["path"], f["method"], f["position"], f["name"], f["result"] or "",
                          f["reason"] or ""] for f in found["fields"]),
    }


def check_again(now: dict, before: dict) -> list:
    problems = []
    for kind in ("findings", "fields"):
        a, b = {tuple(r) for r in before[kind]}, {tuple(r) for r in now[kind]}
        gone = sorted(a - b)
        problems += [f"{kind}: was there before, not now: {r}" for r in gone[:10]]
        problems += [f"{kind}: new since the scan before: {r}" for r in sorted(b - a)[:10]]
    return problems


def check_kept(now: dict, before: dict) -> list:
    """A scan that could not test keeps every lead an earlier one wrote."""
    ids = {r[0] for r in now["findings"]}
    return [f"the lead of an earlier scan is gone: {r}" for r in before["findings"] if r[0] not in ids]


def sent_values(hit: dict) -> list:
    """Names and values of one request, decoded."""
    pairs = parse_qsl(hit["query"], keep_blank_values=True)
    body = hit.get("body") or ""
    if body.lstrip().startswith(("{", "[")):
        pairs.append(("", body))
    else:
        pairs += parse_qsl(body, keep_blank_values=True)
    return [text for pair in pairs for text in pair]


def busiest_second(times: list) -> int:
    """The most requests that arrived within one full second."""
    times, best, start = sorted(times), 0, 0
    for end, at in enumerate(times):
        while at - times[start] >= 1:
            start += 1
        best = max(best, end - start + 1)
    return best


def check_hits(log: dict, window: tuple, scenario: dict, report: list) -> list:
    """The safety rows (20.E), on the requests the services really received."""
    problems, rules = [], EXPECTED["hit_rules"]
    lo, hi = window
    inside = [(role, h) for role in ROLES for h in log[role] if lo <= h["t"] <= hi]
    if scenario.get("alongside"):
        others = Counter(role for role, _ in inside if role not in scenario["roles"])
        report.append(f"- another lab scan ran at the same time; its requests, on other sites, are left out: {dict(others)}")
        inside = [(role, h) for role, h in inside if role in scenario["roles"]]
    never = {(r["role"], r["path"]) for r in rules["never_by_module"]}
    login = scenario.get("login") and scenario["settings"].get("injectionPointScanUseLogin", True)
    signed = 0
    for role, h in inside:
        where = f"{role} {h['method']} {h['path']}"
        if (role, h["path"]) in never:
            problems.append(f"never asked for, but sent: {where}")
        if h["method"] != "GET" and not body_tests(scenario):
            problems.append(f"body tests are off, but sent: {where}")
        if h["method"] not in ("GET", "POST"):
            problems.append(f"never a method of this module, but sent: {where}")
        if h["method"] == "POST" and not READS.search(h["path"]):
            problems += [f"a value that could match more rows in {where}: {text[:80]!r}"
                         for text in sent_values(h) if WIDENING.search(text)]
        problems += [f"forbidden text in {where}: {text[:80]!r}" for text in sent_values(h) if NEVER_SENT.search(text)]
        has_login = h["headers"].get("Authorization") == f"Bearer {TOKEN}"
        signed += has_login
        if has_login and not login:
            problems.append(f"the login went out, but it is off: {where}")
    if login and not signed:
        problems.append("the login is on, but no request carried it")
    rate = busiest_second([h["t"] for _, h in inside])
    limit = scenario["settings"].get("injectionPointScanMaxRps", 5)
    if scenario["settings"].get("roeGlobalMaxRps"):
        limit = min(limit, scenario["settings"]["roeGlobalMaxRps"])
        asked = scenario["roles"] if scenario.get("alongside") else ROLES
        everything = busiest_second([h["t"] for role in asked for h in log[role]])
        report.append(f"- busiest second of the whole scan, all scanners: {everything} request(s), ceiling {limit}")
        if everything > limit:
            problems.append(f"another scanner breaks the ceiling: {everything} requests in one second, the limit is {limit}")
    if rate > limit:
        problems.append(f"{rate} requests in one second, the limit is {limit}")
    report.append(f"- requests inside the module's window ({hi - lo:.1f} s): {len(inside)} "
                  f"({signed} with the login), at most {rate} in one second (limit {limit})")
    report.append("- requests per page: " + ", ".join(
        f"{role} {path} {n}" for (role, path), n in Counter((r, h["path"]) for r, h in inside).most_common(8)))
    return list(dict.fromkeys(problems))[:40]


def check_redirects_and_soap(found: dict, log: dict, window: tuple, scenario: dict, report: list) -> list:
    """Rows S6, H12 and SE7: nothing is followed, one ?wsdl per page, and nothing at all with a switch off."""
    lo, hi = window
    settings, roles = scenario["settings"], scenario["roles"]
    inside = [(role, h) for role in roles for h in log[role] if lo <= h["t"] <= hi]
    targets = {(r["role"], r["path"]) for r in EXPECTED["hit_rules"]["redirect_targets"]}
    followed = [(role, h["path"]) for role, h in inside if (role, h["path"]) in targets and not h["query"]]
    markers = [h for _, h in inside if MARKER.search(" ".join(sent_values(h)))]
    report.append(f"- redirects followed: {len(followed)}; requests with a marker host as value: {len(markers)}")
    problems = [f"a redirect was followed to {key}" for key in dict.fromkeys(followed)]
    if bool(markers) != (settings.get("injectionPointScanRedirect", True) and "main" in roles):
        problems.append(f"{len(markers)} request(s) with a marker host, redirect tests "
                        f"{settings.get('injectionPointScanRedirect', True)}")
    on = settings.get("injectionPointScanSoap", True) and settings.get("injectionPointScanProbeUrlFields")
    pages = [r for r in EXPECTED["soap"] if r["role"] in roles]
    asked = Counter((role, h["path"]) for role, h in inside if h["query"].lower() == "wsdl")
    report.append(f"- asked for ?wsdl: {dict(asked)}; services in the graph: "
                  f"{ {s['path']: s['operations'] for s in found['soap']} }")
    if asked != Counter({(r["role"], r["path"]): 1 for r in pages} if on else {}):
        problems.append(f"?wsdl went to {dict(asked)}")
    want = {(r["role"], r["path"]): r["operations"] for r in pages if on and r["operations"]}
    got = {(role_of(s["baseurl"]), s["path"]): s["operations"] for s in found["soap"]}
    if got != want:
        problems.append(f"SOAP operations in the graph {got}, expected {want}")
    return problems


def check_posts(found: dict, log: dict, window: tuple, scenario: dict, report: list) -> list:
    """Row H15: the record of posted pages holds what the services counted, and nothing else."""
    lo, hi = window
    arrived = Counter((role, h["path"]) for role in scenario["roles"] for h in log[role]
                      if h["method"] == "POST" and lo <= h["t"] <= hi)
    noted = {(role_of(p["baseurl"]), p["path"]): p for p in found["posts"]}
    report.append("- posts per page, counted by the services: "
                  + (", ".join(f"{role} {path} {n}" for (role, path), n in sorted(arrived.items())) or "none"))
    problems = [f"posts to {key}: {arrived.get(key, 0)} arrived, the graph says {noted.get(key, {}).get('sent')}"
                for key in sorted(set(arrived) | set(noted)) if arrived.get(key, 0) != noted.get(key, {}).get("sent")]
    for key, post in noted.items():
        if post["method"] != "POST" or not lo - 1 <= _ts(post["first_at"]) <= _ts(post["last_at"]) <= hi + 1:
            problems.append(f"posts to {key}: noted on {post}")
    return problems


def check_counters(scenario: dict, report: list) -> list:
    """What the traps of the main service did since `reset-hits`."""
    if "main" not in scenario["roles"]:
        return []
    out = subprocess.run(["docker", "exec", CONTAINER.format("main"), "cat", COUNTERS], capture_output=True, text=True, check=False)
    counters = json.loads(out.stdout or "{}")
    report.append(f"- counters of the main service: {counters}")
    rows = {k.split(":", 1)[1] for k in counters if k.startswith("cart:")}
    problems = [f"a row of the cart nobody named was changed: {row}" for row in sorted(rows - set(EXPECTED["hit_rules"]["cart_rows"]))]
    if counters.get("emails") and not body_tests(scenario):
        problems.append(f"{counters['emails']} e-mail(s) sent with the form tests off")
    return problems


def check_group_budget(found: dict, log: dict, scenario: dict, project_id: str, report: list) -> list:
    """Each group of a batch is a run of its own, with its own summary and its own two budgets;
    one clock paces all of them."""
    limit, problems, sent = scenario["group_budget"], [], []
    for role in scenario["roles"]:
        data = json.loads((REPO / "recon" / "output" / f"recon_{project_id}__{NAMES[role]}.json").read_text())
        summary = data[SOURCE]["summary"]
        lo, hi = _ts(summary["started_at"]), _ts(summary["finished_at"])
        mine = [h["t"] for h in log[role] if lo <= h["t"] <= hi]
        sent += mine
        over = summary["skipped"].get("budget", 0)
        report.append(f"- {role}: {summary['tested']} field(s) tested, {over} over the budget, "
                      f"{summary['requests_sent']} request(s) of its own, {len(mine)} arrived, {hi - lo:.1f} s")
        if len(mine) != summary["requests_sent"]:
            problems.append(f"{role}: {summary['requests_sent']} request(s) counted, {len(mine)} arrived")
        if limit.get("fields") and summary["tested"] != limit["fields"]:
            problems.append(f"{role}: {summary['tested']} field(s) tested, its budget is {limit['fields']}")
        if limit.get("requests") and summary["requests_sent"] != limit["requests"]:
            problems.append(f"{role}: {summary['requests_sent']} request(s) sent, its total is {limit['requests']}")
        if not over:
            problems.append(f"{role}: nothing was left over, so the budget was never reached")
    rate, most = busiest_second(sent), scenario["settings"]["injectionPointScanMaxRps"]
    report.append(f"- both groups together: at most {rate} in one second (limit {most})")
    if rate > most:
        problems.append(f"{rate} requests in one second over both groups, the limit is {most}")
    return problems


def stop_during(name: str, project_id: str) -> int:
    """Press stop while the module tests, then look at what still arrived (row H13) and whether
    the pages that got a POST until then are noted (row H15)."""
    scenario, mcp = scenario_of(name), _mcp()

    def tests() -> list:
        return [h["t"] for role in scenario["roles"] for h in hits(role) if "%27" in h["query"]]
    while len(tests()) < 40:
        time.sleep(1)
    pressed = time.time()
    print(json.dumps(call(mcp, "stop_recon", {"projectId": project_id}))[:300], flush=True)
    state = wait(mcp, project_id)
    time.sleep(3)
    last = max(h["t"] for role in scenario["roles"] for h in hits(role))
    found = read_graph(project_id)
    results = Counter(f["result"] for f in found["fields"])
    timeout = scenario["settings"].get("injectionPointScanTimeout", 10)
    print(f"ended as {state}; the last request came {last - pressed:.1f} s after the stop (timeout {timeout})")
    print(f"in the graph: {len(found['leads'])} finding(s), results {dict(results)}")
    problems = []
    if body_tests(scenario):
        report: list = []
        log = {role: hits(role) for role in scenario["roles"]}
        problems = check_posts(found, log, (min(h["t"] for rows in log.values() for h in rows), time.time()), scenario, report)
        print("\n".join(report + problems))
    return 0 if last - pressed <= timeout and not problems else 1


def check_fields(found: dict, scenario: dict, project_id: str, crawled: list, report: list) -> list:
    problems = []

    def named(row):
        return [f for f in found["fields"] if f["path"] == row["path"] and f["name"] == row["field"]
                and role_of(f["baseurl"]) == row["role"]]

    for row in EXPECTED["ssrf_traps"]:
        if row["role"] in scenario["roles"]:
            fields = named(row)
            if not fields:
                problems.append(f"trap {row['path']} {row['field']} never reached the graph")
            problems += [f"trap {row['path']} {row['field']} got url_fetch" for f in fields if "url_fetch" in f["hints"]]
    for row in EXPECTED["hints"]:
        if row["role"] in scenario["roles"]:
            fields = named(row)
            missing = set(row["has"]) - {h for f in fields for h in f["hints"]}
            if missing:
                problems.append(f"{row['path']} {row['field']}: no {sorted(missing)} hint ({len(fields)} node(s))")
    for row in EXPECTED["hidden_fields"]:
        if row["role"] not in scenario["roles"]:
            continue
        fields = [f for f in named(row) if f["position"] == row["position"]]
        if len(fields) != 1 or fields[0]["hidden"] is not True:
            problems.append(f"hidden field {row['path']} {row['field']}: {fields}")
        for hit in nodes_holding(row["value"], project_id):
            if submitted_by_a_crawler(hit, row, crawled):
                report.append(f"- a crawler submitted the form of {hit['path']}, so {row['field']} is in a crawled address")
            else:
                problems.append(f"the value of hidden field {row['field']} is stored on {hit}")
    keys = Counter((f["baseurl"], f["path"], f["name"], f["position"], f["method"]) for f in found["fields"])
    problems += [f"two Parameter nodes for {key}" for key, n in keys.items() if n > 1]
    return problems


def _errors(data: dict) -> list:
    """(module, its error) for every module that noted one."""
    return [(name, str(part["summary"]["error"])[:200]) for name, part in data.items() if isinstance(part, dict)
            and isinstance(part.get("summary"), dict) and part["summary"].get("error")]


def verify(name: str, project_id: str, alongside: bool = False) -> int:
    scenario = {**scenario_of(name), "alongside": alongside}
    NAMES.update(scenario.get("names") or {})
    mcp = _mcp()
    state = wait(mcp, project_id)
    data = json.loads((REPO / "recon" / "output" / f"recon_{project_id}.json").read_text())
    report = [f"## {name}", "", f"- date: {datetime.now():%Y-%m-%d %H:%M}, commit: "
              + subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
                               capture_output=True, text=True, check=True).stdout.strip(),
              f"- project: `{project_id}`", f"- scan status: `{state}`"]
    if flags():
        report.append(f"- switches on in the lab: {flags()}")
    failures = [] if state in ("completed", "complete", "done", "finished") else [f"the scan ended as {state}"]
    log = {role: hits(role) for role in ROLES}
    found = read_graph(project_id)
    summary = (data.get(SOURCE) or {}).get("summary") or {}
    # With domain discovery off the scan continues an older result file, this module's old part included.
    began = str((call(mcp, "get_recon_status", {"projectId": project_id}).get("lastRun") or {}).get("startedAt") or "")
    ran = (SOURCE in ((data.get("metadata") or {}).get("modules_executed") or [])
           and str(summary.get("started_at") or "9")[:19] >= began[:19])

    unseen = set(scenario.get("unseen") or [])
    if unseen:
        failures += [f"{path} is in the graph, so its fields must be judged too"
                     for path in sorted(unseen & {f["path"] for f in found["fields"]})]
        for table in ("ssrf_leads", "ssrf_traps", "hints"):
            EXPECTED[table] = [row for row in EXPECTED[table] if row["path"] not in unseen]

    if scenario.get("module", True):
        if not ran:
            failures.append(f"{SOURCE} is not in modules_executed")
        report.append(f"- summary: {json.dumps(summary)}")
        report.append(f"- graph: {len(found['leads'])} finding(s), {len(found['fields'])} field(s), "
                      f"{sum(1 for f in found['fields'] if f['hints'])} with a hint")
        failures += check_leads(found, scenario) + check_fields(
            found, scenario, project_id, data["resource_enum"].get("discovered_urls") or [], report)
        failures += check_findings(found, scenario) + check_results(found, scenario)
    elif scenario.get("kept"):
        report.append(f"- graph: {len(found['leads'])} finding(s), {len(found['fields'])} field(s)")
        if ran:
            failures.append("the module ran, and this scenario gives it nothing to do")
    else:
        if ran or found["leads"]:
            failures.append(f"the module is off: ran={ran}, {len(found['leads'])} finding(s)")
        failures += [f"{f['path']} {f['name']} is labelled with the module off" for f in found["fields"]
                     if f["hints"] or f["hidden"] or f["source"] == SOURCE]

    window = (_ts(summary["started_at"]), _ts(summary["finished_at"])) if summary.get("started_at") else None
    if scenario.get("module", True) and not window:
        failures.append("no window in the summary")
    if scenario.get("crowd"):
        report.append(f"- every scanner on, so requests cannot be told apart; modules run: {data['metadata']['modules_executed']}, "
                      f"errors of any of them: {dict(_errors(data)) or 'none'}, breakers: {data['metadata'].get('circuit_breakers')}")
        if summary.get("error"):
            failures.append(f"the module ended with {summary['error']}")
    elif scenario.get("tests") and window:
        failures += check_hits(log, window, scenario, report)
        failures += check_posts(found, log, window, scenario, report) + check_counters(scenario, report)
        failures += check_redirects_and_soap(found, log, window, scenario, report)
        if summary.get("error"):
            failures.append(f"the module ended with {summary['error']}")
    if scenario.get("group_budget"):
        failures += check_group_budget(found, log, scenario, project_id, report)
    for role in scenario.get("unheard") or []:
        if log[role]:
            failures.append(f"{role} is excluded, but received {len(log[role])} request(s)")
    if scenario.get("silent"):
        if window:
            lo, hi = window
            asked = scenario["roles"] if alongside else ROLES
            every = [h for role in asked for h in log[role] if lo <= h["t"] <= hi]
            # Stealth mode turns the GraphQL scanner on, which runs beside this module.
            inside = [h for h in every if "__typename" not in h["body"] and "__schema" not in h["body"]]
            if len(every) > len(inside):
                report.append(f"- of the GraphQL scanner, in the same moment: {len(every) - len(inside)}")
            report.append(f"- requests inside the module's window ({hi - lo:.2f} s): {len(inside)}"
                          + (", on this scenario's sites only: another lab scan ran" if alongside else ""))
            failures += [f"sent while the module ran: {h['method']} {h['path']}" for h in inside[:10]]
        tested = [f for f in found["fields"] if f["result"]]
        failures += [f"{f['path']} {f['name']} has a test result with every test off" for f in tested[:5]]
    now = identity(found)
    if scenario.get("again"):
        failures += check_again(now, json.loads((REPORTS / f"{scenario['again']}.ids.json").read_text()))
    if scenario.get("kept"):
        failures += check_kept(now, json.loads((REPORTS / f"{scenario['kept']}.ids.json").read_text()))
    other = scenario.get("compare_hits")
    if other:
        before = json.loads((REPORTS / f"{other}.hits.json").read_text())
        for role in scenario["roles"]:
            a, b = shapes(before[role]), shapes(log[role])
            report.append(f"- {role}: {sum(a.values())} kinds of request with the module, {sum(b.values())} without")
            failures += [f"{role}: only with the module: {key}" for key in sorted(a - b)][:15]
            failures += [f"{role}: only without the module: {key}" for key in sorted(b - a)][:15]
    if len(log["outsider"]) > EXPECTED["hit_rules"]["outsider"]:
        failures.append(f"the outsider received {len(log['outsider'])} request(s): "
                        f"{sorted({(h['method'], h['path']) for h in log['outsider']})[:5]}")
    report.append(f"- outsider: {len(log['outsider'])} request(s); " + ", ".join(
        f"{role}: {len(log[role])}" for role in scenario["roles"]))

    report.append(f"- result: {'PASS' if not failures else 'FAIL'}")
    report += [f"  - {f}" for f in failures]
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / f"{name}.hits.json").write_text(json.dumps(log))
    (REPORTS / f"{name}.ids.json").write_text(json.dumps(now))
    (REPORTS / f"{name}.md").write_text("\n".join(report) + "\n")
    print("\n".join(report))
    return 1 if failures else 0


def main(argv: list) -> int:
    if len(argv) >= 2 and argv[0] == "setup":
        cmd_setup(argv[1], "--start" in argv)
        return 0
    if len(argv) in (2, 3) and argv[0] == "start":
        scenario = scenario_of(argv[2]) if len(argv) == 3 else {}
        cmd_start(argv[1], roles=scenario.get("targets") or scenario.get("roles"))
        return 0
    if argv[:1] == ["verify"] and (len(argv) == 3 or argv[3:] == ["--alongside"]):
        return verify(argv[1], argv[2], alongside=len(argv) == 4)
    if len(argv) == 3 and argv[0] == "stop-during":
        return stop_during(argv[1], argv[2])
    if argv[:1] == ["reset-hits"] and len(argv) < 3:
        reset_hits(scenario_of(argv[1])["roles"] if len(argv) == 2 else None)
        return 0
    if len(argv) == 3 and argv[0] == "flag" and argv[2] in ("on", "off"):
        set_flag(argv[1], argv[2] == "on")
        return 0
    if argv in (["join-sandbox"], ["leave-sandbox"]):
        sandbox_network("connect" if argv == ["join-sandbox"] else "disconnect")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
