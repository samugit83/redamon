#!/usr/bin/env python3
"""End-to-end validator for the Injection Point Scan against this lab.

    python3 validate_injection_points.py setup S1 [--start]   # create the temp project over MCP
    python3 validate_injection_points.py start <projectId>
    python3 validate_injection_points.py verify S1 <projectId>  # wait, then compare with expected_results.yaml
    python3 validate_injection_points.py reset-hits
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
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
EXPECTED = yaml.safe_load((HERE / "expected_results.yaml").read_text())
ROLES = EXPECTED["roles"]
CONTAINER = "redamon-injection-{}"
REPORTS = HERE / "reports"
SOURCE = "injection_point_scan"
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
    return next((role for role in ROLES if host and ip(role) == host), "?")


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


def cmd_setup(name: str, start: bool) -> str:
    scenario = EXPECTED["scenarios"][name]
    missing = [role for role in scenario["roles"] if not ip(role)]
    if missing:
        raise SystemExit(f"not running, or not on LAB_NETWORK: {missing}")
    mcp = _mcp()
    body = call(mcp, "create_project", {
        "name": f"injection-points-e2e {name} (temp)", "engagementKind": "internal",
        "targetIps": [ip(r) for r in scenario["roles"]],
        "settings": {**base_settings(), **(scenario.get("settings") or {})},
        "idempotencyKey": f"injection-points-e2e-{name}-{int(time.time())}",
    })
    project_id = body.get("projectId") or body.get("id") or (body.get("project") or {}).get("id")
    print(f"project {project_id}  targets={[ip(r) for r in scenario['roles']]}")
    if start:
        cmd_start(project_id, mcp)
    return project_id


def cmd_start(project_id: str, mcp=None) -> None:
    mcp = mcp or _mcp()
    reset_hits()
    print(json.dumps(call(mcp, "start_recon", {"projectId": project_id}))[:300])


def wait(mcp, project_id: str, timeout_s: int = 3600) -> str:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        status = call(mcp, "get_recon_status", {"projectId": project_id})
        state = str(status.get("status") or status.get("state") or "").lower()
        if state in FINISHED:
            return state
        # A restarted orchestrator forgets its run and reports idle with the last run.
        if state == "idle" and (status.get("lastRun") or {}).get("completed"):
            return str(status["lastRun"].get("status") or "completed")
        time.sleep(10)
    raise SystemExit("the scan did not finish in time")


# --- the lab ---------------------------------------------------------------

def hits(role: str) -> list:
    out = subprocess.run(["docker", "exec", CONTAINER.format(role), "cat", "/tmp/hits.jsonl"],
                         capture_output=True, text=True, check=False)
    return [json.loads(line) for line in out.stdout.splitlines() if line.strip()]


def reset_hits() -> None:
    for role in ROLES:
        subprocess.run(["docker", "exec", CONTAINER.format(role), "sh", "-c", ": > /tmp/hits.jsonl"],
                       check=False, capture_output=True)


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
            "coalesce(p.injection_hint_reasons, []), result: p.injection_result, hidden: p.form_hidden, "
            "source: p.source, method: e.method}) AS row", project_id),
    }


def nodes_holding(value: str, project_id: str) -> list:
    return graph(
        "MATCH (n {project_id: $pid}) WHERE any(k IN keys(n) WHERE apoc.convert.toJson(n[k]) CONTAINS "
        f"'{value}') RETURN apoc.convert.toJson({{label: labels(n)[0], keys: [k IN keys(n) WHERE "
        f"apoc.convert.toJson(n[k]) CONTAINS '{value}']}}) AS row LIMIT 5", project_id)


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


def check_fields(found: dict, scenario: dict, project_id: str) -> list:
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
        fields = [f for f in named(row) if f["position"] == row["position"]]
        if len(fields) != 1 or fields[0]["hidden"] is not True:
            problems.append(f"hidden field {row['path']} {row['field']}: {fields}")
        problems += [f"the value of hidden field {row['field']} is stored on {hit}"
                     for hit in nodes_holding(row["value"], project_id)]
    keys = Counter((f["baseurl"], f["path"], f["name"], f["position"], f["method"]) for f in found["fields"])
    problems += [f"two Parameter nodes for {key}" for key, n in keys.items() if n > 1]
    return problems


def verify(name: str, project_id: str) -> int:
    scenario = EXPECTED["scenarios"][name]
    mcp = _mcp()
    state = wait(mcp, project_id)
    data = json.loads((REPO / "recon" / "output" / f"recon_{project_id}.json").read_text())
    report = [f"## {name}", "", f"- date: {datetime.now():%Y-%m-%d %H:%M}, commit: "
              + subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
                               capture_output=True, text=True, check=True).stdout.strip(),
              f"- project: `{project_id}`", f"- scan status: `{state}`"]
    failures = [] if state in ("completed", "complete", "done", "finished") else [f"the scan ended as {state}"]
    log = {role: hits(role) for role in ROLES}
    found = read_graph(project_id)
    ran = SOURCE in ((data.get("metadata") or {}).get("modules_executed") or [])
    summary = (data.get(SOURCE) or {}).get("summary") or {}

    if scenario.get("module", True):
        if not ran:
            failures.append(f"{SOURCE} is not in modules_executed")
        report.append(f"- summary: {json.dumps(summary)}")
        report.append(f"- graph: {len(found['leads'])} finding(s), {len(found['fields'])} field(s), "
                      f"{sum(1 for f in found['fields'] if f['hints'])} with a hint")
        failures += check_leads(found, scenario) + check_fields(found, scenario, project_id)
    else:
        if ran or found["leads"]:
            failures.append(f"the module is off: ran={ran}, {len(found['leads'])} finding(s)")
        failures += [f"{f['path']} {f['name']} is labelled with the module off" for f in found["fields"]
                     if f["hints"] or f["hidden"] or f["source"] == SOURCE]

    if scenario.get("silent"):
        if not summary.get("started_at"):
            failures.append("no window in the summary")
        else:
            lo, hi = _ts(summary["started_at"]), _ts(summary["finished_at"])
            inside = [h for role in ROLES for h in log[role] if lo <= h["t"] <= hi]
            report.append(f"- requests inside the module's window ({hi - lo:.2f} s): {len(inside)}")
            failures += [f"sent while the module ran: {h['method']} {h['path']}" for h in inside[:10]]
        tested = [f for f in found["fields"] if f["result"]]
        failures += [f"{f['path']} {f['name']} has a test result with every test off" for f in tested[:5]]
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
    (REPORTS / f"{name}.md").write_text("\n".join(report) + "\n")
    print("\n".join(report))
    return 1 if failures else 0


def main(argv: list) -> int:
    if len(argv) >= 2 and argv[0] == "setup":
        cmd_setup(argv[1], "--start" in argv)
        return 0
    if len(argv) == 2 and argv[0] == "start":
        cmd_start(argv[1])
        return 0
    if len(argv) == 3 and argv[0] == "verify":
        return verify(argv[1], argv[2])
    if argv == ["reset-hits"]:
        reset_hits()
        return 0
    if argv in (["join-sandbox"], ["leave-sandbox"]):
        sandbox_network("connect" if argv == ["join-sandbox"] else "disconnect")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
