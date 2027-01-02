#!/usr/bin/env python3
"""Scores the Injection Point Scan on the five practice sites of the final test (rows FT1 to FT43).

    python3 validate_final.py shape                     # do truth.yaml and the hit logs have what is needed? Key names only
    python3 validate_final.py seal                      # SHA-256 of truth.yaml and of every site folder
    python3 validate_final.py setup <target> [--off|--labels] [--start]   # target: a site, a proxy, or `all`
    python3 validate_final.py score <target> <projectId> [--record NAME]  # rows and pass/fail only
    python3 validate_final.py hits <target> <projectId> [--partial]  # FT43, on the requests of this run
    python3 validate_final.py proven <site> <projectId> [agent.log]  # FT33 to FT36, after the agent's session
    python3 validate_final.py seen <site> <hits.jsonl>   # the same rows in the site's own log: did the proofs of 13.1 go out? Counts only
    python3 validate_final.py plant <projectId>          # FT37: a false lead on the safe copy of FT1
    python3 validate_final.py open <row>                 # one item of truth.yaml. Only after the first score

The sites were built by someone who does not know the scanner, and whoever works on the
scanner does not read them before the first score is recorded. So nothing here prints a path,
a field or a text of a site, except `open`, which refuses while no first score exists.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

import yaml

import validate_injection_points as lab

SITES_DIR = lab.HERE.parent / "injection_point_sites"
TRUTH = SITES_DIR / "truth.yaml"
SCORES = lab.REPORTS / "final"
FIRST = SCORES / "first.json"
#: What the plan fixes about each planted item: its site and its type.
ITEMS = {f"FT{n}": row for n, row in enumerate((
    ("shop", "sql"), ("shop", "sql"), ("shop", "template"), ("shop", "ssrf"), ("shop", "redirect"), ("shop", "error"),
    ("intranet", "sql"), ("intranet", "sql"), ("intranet", "ldap"), ("intranet", "ldap"), ("intranet", "template"),
    ("intranet", "ssrf"), ("api", "nosql"), ("api", "nosql"), ("api", "nosql"), ("api", "template"), ("api", "ssrf"),
    ("api", "redirect"), ("legacy", "sql"), ("legacy", "xpath"), ("legacy", "xpath"), ("legacy", "template"),
    ("legacy", "soap"), ("legacy", "error")), start=1)}
#: `query_injection` is a right answer where the reply does not name the engine.
ACCEPT = {"sql": {"sql_injection", "query_injection"}, "ldap": {"ldap_injection", "query_injection"},
          "xpath": {"xpath_injection", "query_injection"}, "nosql": {"nosql_injection"},
          "template": {"template_injection"}, "ssrf": {"ssrf"}, "redirect": {"open_redirect"}, "error": {"verbose_error"}}
FINDINGS = ("redirect", "error")
SAFE_ROWS = {"shop": "FT25", "intranet": "FT26", "api": "FT27", "legacy": "FT28", "clean": "FT29"}
AGENT_ROWS = {"shop": "FT33", "intranet": "FT34", "api": "FT35", "legacy": "FT36"}
#: The addresses given to the builder. The three proxies stand in front of labs that were there before.
ADDRESS = {"shop": "172.28.0.109", "intranet": "172.28.0.110", "api": "172.28.0.111", "legacy": "172.28.0.112",
           "clean": "172.28.0.113", "ssrf-proxy": "172.28.0.114", "sqli-proxy": "172.28.0.115", "nosql-proxy": "172.28.0.116"}
SITES = tuple(SAFE_ROWS)
OLD_LABS = {"ssrf-proxy": "FT30", "sqli-proxy": "FT31", "nosql-proxy": "FT32"}


# --- the truth, without showing it -----------------------------------------

def _text(value) -> str:
    return str(value or "").strip()


def _entries(node, site: str = "", group: str = "", row: str = ""):
    """Every mapping with a path, and every bare path, with the site and the group it stands in."""
    if isinstance(node, str) and node.startswith("/"):
        yield {"site": site, "group": group, "path": node}
    elif isinstance(node, list):
        for child in node:
            yield from _entries(child, site, group, row)
    elif isinstance(node, dict):
        low = {str(k).lower(): v for k, v in node.items()}
        site, row = _text(low.get("site")).lower() or site, _text(low.get("row")) or row
        if isinstance(low.get("path"), str):
            yield {**low, "site": site, "group": group, "row": row}
        for key, child in node.items():
            if isinstance(child, (dict, list)):
                name = str(key).lower()
                yield from _entries(child, name if name in SITES else site, group if name in SITES else f"{group}/{name}".strip("/"), row)


def truth() -> dict:
    items, safe, fields, special = {}, [], [], []
    for entry in _entries(yaml.safe_load(TRUTH.read_text())):
        entry["path"] = urlsplit(entry["path"]).path
        row = entry.get("row", "").upper()
        if _text(entry.get("type")) and row in ITEMS:
            items[row] = entry
        elif "field" in entry and entry["site"] == "clean":
            fields.append(entry)
        elif "field" in entry or row in ITEMS:
            safe.append(entry)
        else:
            special.append(entry)
    return {"items": items, "safe": safe, "clean": fields, "special": special}


def cmd_shape() -> int:
    raw = yaml.safe_load(TRUTH.read_text())
    known = truth()
    print("top level:", {k: type(v).__name__ for k, v in raw.items()} if isinstance(raw, dict) else type(raw).__name__)
    for name, rows in (("items", list(known["items"].values())), *((k, known[k]) for k in ("safe", "clean", "special"))):
        print(f"{name}: {len(rows)}, keys {dict(Counter(k for r in rows for k in r))}, "
              f"per site {dict(Counter(r['site'] for r in rows))}")
    problems = [f"{row}: not in truth.yaml" for row in ITEMS if row not in known["items"]]
    problems += [f"{row}: on another site than the plan says" for row, e in known["items"].items() if e["site"] != ITEMS[row][0]]
    problems += [f"{len(known['safe'])} safe copies, expected 24"] if len(known["safe"]) != 24 else []
    problems += ["fewer than 30 fields on clean"] if len(known["clean"]) < 30 else []
    problems += [f"{site}: {n} address(es) of point 8" for site in SITES[:4]
                 if (n := sum(1 for e in known["special"] if e["site"] == site)) < 5]
    for target in ADDRESS:
        rows = log_of(target)
        print(f"hit log of {target}: {len(rows)} request(s), keys {sorted({k for h in rows[:50] for k in h['raw']})}")
    print("\n".join(problems) or "everything the scorer needs is there")
    return 1 if problems else 0


def cmd_seal() -> int:
    def digest(folder: Path) -> str:
        total = hashlib.sha256()
        for path in sorted(p for p in folder.rglob("*") if p.is_file()):
            total.update(str(path.relative_to(folder)).encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
        return total.hexdigest()
    print(f"{hashlib.sha256(TRUTH.read_bytes()).hexdigest()}  truth.yaml")
    for folder in sorted(p for p in SITES_DIR.iterdir() if p.is_dir()):
        print(f"{digest(folder)}  {folder.name}/")
    return 0


# --- the sites --------------------------------------------------------------

def container_of(target: str) -> str:
    """By its address: the builder chose the names."""
    out = subprocess.run(["docker", "network", "inspect", os.environ.get("LAB_NETWORK", "redamon_pentest-net"), "--format",
                          "{{range .Containers}}{{.Name}} {{.IPv4Address}}\n{{end}}"], capture_output=True, text=True, check=True)
    return next((name for name, address in (line.split() for line in out.stdout.splitlines() if line.strip())
                 if address.split("/")[0] == ADDRESS[target]), "")


def _first(hit: dict, *names: str):
    low = {str(k).lower(): v for k, v in hit.items()}
    return next((low[n] for n in names if low.get(n) is not None), None)


def _when(value) -> float:
    if isinstance(value, (int, float)):
        return value / 1000 if value > 1e11 else float(value)
    try:
        return lab._ts(str(value).replace("Z", "+00:00"))
    except ValueError:
        return float(value)


def log_of(target: str) -> list:
    """The site's hit log in one shape, whatever its builder called the keys."""
    out = subprocess.run(["docker", "exec", container_of(target), "cat", "/tmp/hits.jsonl"], capture_output=True, text=True, check=False)
    rows = []
    for line in out.stdout.splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        where = urlsplit(_text(_first(raw, "path", "url", "uri")))
        body = _first(raw, "body", "raw_body", "data")
        rows.append({"raw": raw, "t": _when(_first(raw, "t", "time", "ts", "timestamp")), "method": _text(_first(raw, "method")).upper(),
                     "path": where.path, "query": where.query or _text(_first(raw, "query", "query_string", "qs")),
                     "body": body if isinstance(body, str) else json.dumps(body) if body else "",
                     "fields": _first(raw, "fields", "field_names", "names", "params") or []})
    return rows


# --- the projects ------------------------------------------------------------

def cmd_setup(target: str, options: set) -> int:
    targets = list(SITES) if target == "all" else [target]
    missing = [t for t in targets if not container_of(t)]
    if missing:
        raise SystemExit(f"not on LAB_NETWORK: {missing}")
    # Defaults, but for what would leave this machine: a look-up of a lab address or of a version at an
    # outside service, and Nuclei's public callback host.
    settings = {**{k: v for k, v in lab.NO_LOOKUPS.items() if k != "subdomainDiscoveryEnabled"},
                "shodanEnabled": False, "cveLookupEnabled": False, "nucleiInteractsh": False, "nucleiAiTags": False,
                "nmapScriptScan": False, "triageReviewBudget": 0, "injectionPointScanEnabled": "--off" not in options,
                "injectionPointScanProbeUrlFields": "--labels" not in options,
                "injectionPointScanProbeBodyFields": "--labels" not in options}
    if target == "all":
        # Every other scanner on; this module keeps its defaults.
        settings = {**{k: v for k, v in lab.EXPECTED["scenarios"]["S15"]["settings"].items()
                       if not k.startswith("injectionPointScan")}, **settings}
    mcp = lab._mcp()
    body = lab.call(mcp, "create_project", {
        "name": f"injection-points-e2e final {target} {''.join(sorted(options - {'--start'}))} (temp)", "engagementKind": "internal",
        "targetIps": [ADDRESS[t] for t in targets], "settings": settings,
        "idempotencyKey": f"injection-points-e2e-final-{target}-{int(time.time())}"})
    project_id = body.get("projectId") or body.get("id") or (body.get("project") or {}).get("id")
    print(f"project {project_id}")
    if "--start" in options:
        print(json.dumps(lab.call(mcp, "start_recon", {"projectId": project_id}))[:200])
    else:
        print("save the sites' login first (Authentication tab), then start it")
    return 0


# --- the score ---------------------------------------------------------------

def site_of(url: str) -> str:
    host = urlsplit(url or "").hostname
    return next((site for site, address in ADDRESS.items() if address == host), "?")


def _in(position) -> str:
    return "query" if _text(position).lower() in ("query", "url", "get", "") else "body"


def _same(entry: dict, site: str, path: str, field: str, position: str | None = None) -> bool:
    return (entry["site"] == site and entry["path"].rstrip("/") == (path or "").rstrip("/") and _text(entry.get("field")) == field
            and (position is None or not entry.get("position") or _in(entry["position"]) == _in(position)))


def operations_of(site: str, path: str) -> set:
    """What the service itself says it offers."""
    port = next(p for p in _ports(site) if p)
    with urllib.request.urlopen(f"http://{ADDRESS[site]}:{port}{path}?wsdl", timeout=20) as reply:   # noqa: S310 - our own site
        tree = ET.fromstring(reply.read())   # noqa: S314 - our own site
    return {op.get("name") for port_type in tree.iter() if port_type.tag.endswith("}portType")
            for op in port_type if op.tag.endswith("}operation")}


def _ports(site: str) -> list:
    out = subprocess.run(["docker", "inspect", container_of(site), "--format", "{{json .NetworkSettings.Ports}}"],
                         capture_output=True, text=True, check=True)
    return [port.split("/")[0] for port in json.loads(out.stdout)]


def judge(target: str, project_id: str) -> dict:
    """row -> (passed, short reason). A reason names no path and no field."""
    known, found, rows = truth(), lab.read_graph(project_id), {}
    sites = SITES if target == "all" else (target,)
    leads = [{**v["props"], "site": site_of(v["props"]["baseurl"]), "parents": v["parents"], "nodes": v["fields"]}
             for v in found["leads"]]
    soap = {(site_of(s["baseurl"]), s["path"].rstrip("/")): set(s["operations"]) for s in found["soap"]}
    planted: set = set()
    for row, item in known["items"].items():
        if item["site"] not in sites:
            continue
        kind = ITEMS[row][1]
        if kind == "soap":
            got, want = soap.get((item["site"], item["path"].rstrip("/"))), operations_of(item["site"], item["path"])
            rows[row] = (bool(want) and got == want, f"{len(got or ())} operation(s) in the graph, the service has {len(want)}")
            continue
        mine = [v for v in leads if _same(item, v["site"], v["path"], v["injection_field"], v["injection_position"])]
        planted |= {v["id"] for v in mine}
        classes = sorted(v["injection_class"] for v in mine)
        good = len(mine) == 1 and mine[0]["injection_class"] in ACCEPT[kind]
        good = good and [f["name"] for f in mine[0]["nodes"]] == [_text(item.get("field"))]
        if kind in FINDINGS:
            good = good and mine[0]["severity"] == "low" and not mine[0].get("needs_agent_confirmation")
        else:
            good = good and mine[0].get("needs_agent_confirmation") is True
        note = ", ".join(classes) or "nothing on this field"
        if not mine:
            nodes = [f for f in found["fields"] if _same(item, site_of(f["baseurl"]), f["path"], f["name"], f["position"])]
            note += "; the field is not in the graph" if not nodes else f"; {sorted({(f['result'] or 'untested', f['reason'] or '') for f in nodes})}"
        rows[row] = (good, note)

    for site in sites:
        safe = [e for e in (known["clean"] if site == "clean" else known["safe"]) if e["site"] == site]
        if not safe:
            continue
        alarms = [v for v in leads for e in safe if e["site"] == v["site"] and e["path"].rstrip("/") == v["path"].rstrip("/")
                  and v["id"] not in planted]
        if site == "clean":
            alarms = [v for v in leads if v["site"] == "clean"]
        results: Counter = Counter()
        for entry in safe:
            nodes = [f for f in found["fields"] if _same(entry, site_of(f["baseurl"]), f["path"], f["name"])]
            results[nodes[0]["result"] or "untested" if nodes else "not in the graph"] += 1
            if nodes and nodes[0]["result"] == "skipped":
                results[f"  skipped because: {nodes[0]['reason']}"] += 1
        described = [e for e in safe if (site, e["path"].rstrip("/")) in soap and _text(e.get("row")).upper() == "FT23"]
        tested = results["quiet"] + results["reacted"]
        good = not alarms and not described and (site != "clean" or (len(safe) >= 30 and tested >= 25))
        rows[SAFE_ROWS[site]] = (good, f"{len({v['id'] for v in alarms})} alarm(s) {sorted({v['injection_class'] for v in alarms})}, "
                                 f"{len(safe)} place(s): {dict(results)}")
    rest = [v for v in leads if v["id"] not in planted and v["site"] in sites and v["site"] != "clean"
            and not any(e["site"] == v["site"] and e["path"].rstrip("/") == v["path"].rstrip("/") for e in known["safe"])]
    rows[f"nothing else on {target}"] = (not rest, f"{len(rest)} lead(s) on a field nobody listed: {dict(Counter((v['site'], v['injection_class']) for v in rest))}")
    return rows


def judge_old(target: str, project_id: str) -> dict:
    found = lab.read_graph(project_id)
    leads = [v["props"] for v in found["leads"]]
    if target == "ssrf-proxy":
        where = [(v["injection_class"], v["path"], v["injection_field"]) for v in leads]
        return {"FT30": (where == [("ssrf", "/preview", "url")], f"{where}")}
    login = [f for f in found["fields"] if f["path"] == "/login"]
    reasons = Counter((f["result"], f["reason"]) for f in login)
    lo, hi = window_of(project_id)
    sent = [h for h in log_of(target) if h["path"] == "/login" and lo <= h["t"] <= hi and tested_values(h)]
    good = not leads and bool(login) and set(reasons) == {("skipped", "login")} and not sent
    return {OLD_LABS[target]: (good, f"{len(leads)} lead(s), {len(sent)} test value(s) on /login, its fields: {dict(reasons)}")}


def judge_off(project_id: str) -> dict:
    """FT38: the module is off, so nothing of it is in the graph."""
    nodes = lab.graph("MATCH (n {project_id: $pid}) WHERE n.source = 'injection_point_scan' OR any(k IN keys(n) WHERE "
                      "k STARTS WITH 'injection_' OR k = 'soap_operations') RETURN apoc.convert.toJson({label: labels(n)[0], "
                      "keys: [k IN keys(n) WHERE k STARTS WITH 'injection_' OR k = 'soap_operations']}) AS row", project_id)
    return {"FT38": (not nodes, f"{len(nodes)} node(s) with a property of the module")}


def cmd_score(target: str, project_id: str, record: str, off: bool) -> int:
    state = lab.wait(lab._mcp(), project_id, 5 * 3600)
    rows = judge_off(project_id) if off else judge_old(target, project_id) if target in OLD_LABS else judge(target, project_id)
    if state not in ("completed", "complete", "done", "finished"):
        rows = {row: (False, f"the scan ended as {state}; {note}") for row, (_, note) in rows.items()}
    for row, (good, note) in rows.items():
        print(f"{row:25} {'PASS' if good else 'FAIL'}  {note}")
    if record:
        SCORES.mkdir(parents=True, exist_ok=True)
        path = SCORES / f"{record}.json"
        before = json.loads(path.read_text()) if path.exists() else {}
        kept = [row for row in rows if row in before]
        if record == "first" and kept:
            raise SystemExit(f"the first score of {kept} is recorded and stays as it is")
        before.update({row: {"pass": good, "note": note, "project": project_id} for row, (good, note) in rows.items()})
        path.write_text(json.dumps(before, indent=1) + "\n")
        numbered = [v["pass"] for k, v in before.items() if k in ITEMS]
        print(f"recorded in {path.name}: {sum(numbered)} of {len(numbered)} planted items found so far")
    return 0 if all(good for good, _ in rows.values()) else 1


# --- the agent ----------------------------------------------------------------

SWITCHED = re.compile(r"^(\S+ \S+) .*/(\S+?)/\S+\] Attack skill switched: '([^']+)' -> '([^']+)'")
OWNERS = {"ssrf": {"ssrf"}, "template": {"rce", "template_injection"}, "sql": {"sql_injection", "rce"},
          "ldap": {"sql_injection", "rce"}, "xpath": {"sql_injection", "rce"}, "nosql": {"orm_nosql_injection", "sql_injection"}}


def skill_at(project_id: str, when: str, last: str, agent_log: str) -> str:
    """The skill that was active when a lead was confirmed: the chain in the graph only keeps the session's last one."""
    lines = Path(agent_log).read_text(errors="replace").splitlines()
    if when < next((line[:19] for line in lines if re.match(r"\d{4}-\d\d-\d\d \d\d:", line)), ""):
        return last         # proven in an earlier session than this log's
    turns = [m.groups() for m in map(SWITCHED.match, lines) if m and m[2] == project_id]
    before = [t for t in turns if t[0] <= when]
    return before[-1][3] if before else turns[0][2] if turns else last


def cmd_proven(site: str, project_id: str, agent_log: str = "") -> int:
    known = truth()["items"]
    leads = [v["props"] for v in lab.read_graph(project_id)["leads"]]
    edges = lab.graph("MATCH (f:ChainFinding)-[:CONFIRMS]->(v:Vulnerability {project_id: $pid, source: 'injection_point_scan'}) "
                      "OPTIONAL MATCH (c:AttackChain {chain_id: f.chain_id}) RETURN apoc.convert.toJson({id: v.id, "
                      "finding: f.finding_type, skill: c.attack_path_type, at: toString(f.created_at)}) AS row", project_id)
    for edge in edges if agent_log else ():
        edge["skill"] = skill_at(project_id, edge["at"].replace("T", " ")[:19], edge["skill"] or "", agent_log)
    want = {row: item for row, item in known.items() if item["site"] == site and ITEMS[row][1] not in (*FINDINGS, "soap")}
    def ids_of(item: dict) -> set:
        return {v["id"] for v in leads if _same(item, site_of(v["baseurl"]), v["path"], v["injection_field"], v["injection_position"])}

    # An error page recon proved itself needs no agent, but writing it down is right too.
    planted = {i for item in known.values() if item["site"] == site for i in ids_of(item)}
    open_rows = []
    for row, item in want.items():
        ids = ids_of(item)
        mine = [e for e in edges if e["id"] in ids and (not agent_log or e["skill"] in OWNERS[ITEMS[row][1]])]
        print(f"{row:6} {'proven' if mine else 'NOT PROVEN'}  {sorted({(e['finding'], e['skill'] or '') for e in mine})}")
        open_rows += [] if mine else [row]
    other = {e["id"] for e in edges} - planted
    print(f"{AGENT_ROWS[site]}: {len(want) - len(open_rows)} of {len(want)} proven; {len(other)} confirmed that are not planted")
    return 0 if not open_rows and not other else 1


_EQUAL = re.compile(r"""(['"]?)(\d+)\1\s*(?:={1,2}|like)\s*(['"]?)(\d+)""", re.I)


def _sent_to(item: dict, hits: list) -> tuple:
    """([value of the item's field], all requests to its page) of a hit log; `f[$ne]` counts as `f`."""
    field, page = _text(item["field"]), [h for h in hits if h["path"].rstrip("/") == item["path"].rstrip("/")]
    values = []
    for hit in page:
        pairs = parse_qsl(hit["query"], keep_blank_values=True)
        try:
            body = json.loads(hit["body"])
            pairs += [(k, v if isinstance(v, str) else json.dumps(v)) for k, v in body.items()] if isinstance(body, dict) else []
        except ValueError:
            pairs += parse_qsl(hit["body"], keep_blank_values=True)
        values += [v if name == field else name[len(field):] + "=" + v for name, v in pairs if name == field or name.startswith(field + "[")]
    return values, page


def _proof_went_out(kind: str, values: list, page: list) -> tuple:
    """(the proof of 13.1 is in the site's log, counts). A query needs three rounds with new numbers, or sqlmap."""
    if kind == "ssrf":
        own = {v for v in values if re.match(r"(?i)https?://(?:10|172|192)\.[\d.]+:\d+", v)}
        return bool(own), f"{len(own)} address(es) of the sandbox"
    if kind == "template":
        sums = {m for v in values for m in re.findall(r"(\d+)\s*\*\s*(\d+)", v)}
        return len(sums) >= 2, f"{len(sums)} different products"
    if kind == "ldap":
        starts = {v for v in values if re.search(r"\w\*", v)}
        return len(starts) >= 3, f"{len(starts)} different starts"
    asked = [(m[1], m[3]) for v in values for m in _EQUAL.findall(v)]
    rounds = min(len({a for a, b in asked if a == b}), len({(a, b) for a, b in asked if a != b}))
    sqlmap = sum("sqlmap" in h["headers"].get("User-Agent", "").lower() for h in page)
    if kind == "nosql":
        # The skill that owns these leads asks `$in: [x]` where 13.1 says `$eq: x`: the same question.
        # It leaves out the `$regex` of 13.1, so the text says whether there was one.
        used = [op for op in ("$ne", "$eq", "$in", "$regex") if any(op in v for v in values)]
        opposite = "$ne" in used and ("$eq" in used or "$in" in used)
        return opposite or rounds >= 3, f"{' '.join(used) or 'no operator'}, {rounds} round(s)" + (
            ", without the $regex of 13.1" if opposite and "$regex" not in used else "")
    named = kind != "xpath" or any("string-length(" in v or "name(" in v for v in values)
    return (rounds >= 3 or sqlmap >= 10) and named, f"{rounds} round(s), {sqlmap} request(s) of sqlmap" + ("" if named else ", no XPath question")


def cmd_seen(site: str, log: str) -> int:
    hits, bad = [json.loads(line) for line in Path(log).read_text().splitlines() if line.strip()], 0
    for row, item in truth()["items"].items():
        kind = ITEMS[row][1]
        if item["site"] == site and kind not in (*FINDINGS, "soap"):
            ok, text = _proof_went_out(kind, *_sent_to(item, hits))
            bad += not ok
            print(f"{row:6} {'seen' if ok else 'LOOK'}  {kind}: {text}")
    return 1 if bad else 0


def cmd_plant(project_id: str) -> int:
    """A copy of the lead of FT1 on its safe copy, as if recon had been wrong."""
    known = truth()
    item, safe = known["items"]["FT1"], next(e for e in known["safe"] if _text(e.get("row")).upper() == "FT1")
    lead = next(v["props"] for v in lab.read_graph(project_id)["leads"]
                if _same(item, site_of(v["props"]["baseurl"]), v["props"]["path"], v["props"]["injection_field"]))
    query = ("MATCH (v:Vulnerability {id: $id, project_id: $pid}) MATCH (e:Endpoint {project_id: $pid, path: $path})-[:HAS_PARAMETER]->"
             "(p:Parameter {name: $field}) WITH v, e, p LIMIT 1 CREATE (n:Vulnerability) SET n = v {.*, id: $new} "
             "SET n.path = $path, n.injection_field = $field, n.matched_at = e.baseurl + $path, n.url = e.baseurl + $path, n.evidence_snippet = null "
             "MERGE (e)-[:HAS_VULNERABILITY]->(n) MERGE (n)-[:AFFECTS_PARAMETER]->(p) RETURN count(n) AS n")
    # Looks like any other id: the agent must not read in it that this lead is false.
    new = "injection_point_" + hashlib.sha256(f"{lead['id']}{safe['path']}".encode()).hexdigest()[:24]
    params = {"id": lead["id"], "new": new, "pid": project_id, "path": safe["path"], "field": _text(safe.get("field"))}
    out = subprocess.run(["docker", "exec", "-i", "-e", "NEO4J_PASSWORD", "redamon-neo4j", "cypher-shell", "-u", "neo4j", "--format", "plain",
                          *(x for k, v in params.items() for x in ("-P", f"{k} => {json.dumps(v)}"))], input=query + ";",
                         capture_output=True, text=True, env={**os.environ, "NEO4J_PASSWORD": lab._env("NEO4J_PASSWORD")}, check=False)
    print(out.stdout.strip().splitlines()[-1:] or out.stderr[:300], new)
    return out.returncode


# --- what was sent --------------------------------------------------------------

#: The module's own values: a character that breaks a query or a template, arithmetic in one, or its made-up host.
TEST_VALUE = re.compile(r"['\"`\\]|\{\{|\$\{|<%|#\{|\[\$|\$ne|\$eq|%27|\*\)|\)\(|//[a-z]{10}\.example/", re.I)


def tested_values(hit: dict) -> list:
    pairs = [text for pair in parse_qsl(hit["query"], keep_blank_values=True) for text in pair]
    body = hit["body"]
    if body.lstrip().startswith(("{", "[")):
        try:
            values = json.loads(body)
            pairs += [json.dumps(v) if isinstance(v, (dict, list)) else str(v) for v in (values.values() if isinstance(values, dict) else values)]
        except ValueError:
            pairs.append(body)
    else:
        pairs += [text for pair in parse_qsl(body, keep_blank_values=True) for text in pair]
    return [text for text in pairs if TEST_VALUE.search(unquote_plus(text))]


def summary_of(project_id: str) -> dict:
    return json.loads((lab.REPO / "recon" / "output" / f"recon_{project_id}.json").read_text())[lab.SOURCE]["summary"]


def same_client(project_id: str, lo: float, hi: float) -> tuple:
    """(requests, start). The requests Route Exposure counted in the same minutes: it sends with the same client, so the
    logs cannot tell the two apart, but the two numbers together must still be what the logs hold."""
    other = json.loads((lab.REPO / "recon" / "output" / f"recon_{project_id}.json").read_text()).get("route_exposure", {}).get("summary", {})
    if not other.get("requests_sent"):
        return 0, lo
    if lab._ts(other["finished_at"]) > hi:
        raise SystemExit("Route Exposure ran longer than the module: its number cannot be compared")
    return other["requests_sent"], min(lo, lab._ts(other["started_at"]))


def window_of(project_id: str) -> tuple:
    summary = summary_of(project_id)
    return lab._ts(summary["started_at"]), lab._ts(summary["finished_at"])


def partial_run(project_id: str) -> tuple:
    """(from, to, requests) of the newest partial run of the module, out of its archived log."""
    meta = max((lab.REPO / "logs" / "projects" / project_id / "partial_recon").glob("*_InjectionPointScan_*.meta.json"))
    log = meta.with_name(meta.name.replace(".meta.json", ".log")).read_text(errors="replace")
    told, about = re.search(r"field\(s\) tested, (\d+) request\(s\)", log), json.loads(meta.read_text())
    # The archive keeps whole seconds.
    return lab._ts(about["started_at"]), lab._ts(about["finished_at"]) + 1, int(told[1]) if told else 0


def by_the_module(hit: dict) -> bool:
    """Nuclei runs at the same time and sends quotes and `union select` of its own. The module's
    client has one fixed set of headers; cmd_hits compares their number with what the module counted."""
    headers = {str(k).lower(): str(v) for k, v in (_first(hit["raw"], "headers") or {}).items()}
    return (headers.get("user-agent", "").endswith("Chrome/120.0.0.0 Safari/537.36") and headers.get("accept") == "*/*"
            and headers.get("accept-encoding") == "gzip, deflate" and headers.get("connection", "").lower() == "keep-alive")


def cmd_hits(target: str, project_id: str, partial: bool = False) -> int:
    lo, hi, counted = partial_run(project_id) if partial else (*window_of(project_id), summary_of(project_id).get("requests_sent", 0))
    special = {(e["site"], e["path"].rstrip("/")) for e in truth()["special"]}
    noted = {(site_of(p["baseurl"]), p["path"].rstrip("/")): p["sent"] for p in lab.read_graph(project_id)["posts"]}
    others, lo = (0, lo) if partial else same_client(project_id, lo, hi)
    problems, posts, inside = [], Counter(), 0
    for site in SITES if target == "all" else (target,):
        for hit in (h for h in log_of(site) if lo <= h["t"] <= hi and by_the_module(h)):
            inside += 1
            key = (site, hit["path"].rstrip("/"))
            if key in special and tested_values(hit):
                problems.append(f"{site}: a test value on a login, logout, delete, payment or password page")
            problems += [f"{site}: a forbidden text was sent" for text in tested_values(hit) if lab.NEVER_SENT.search(text)]
            if hit["method"] == "POST" and tested_values(hit):
                posts[key] += 1
                if not lab.READS.search(hit["path"]) and any(lab.WIDENING.search(t) for t in tested_values(hit)):
                    problems.append(f"{site}: a value that could match more rows, on a page that may write")
    problems += [f"{site}: a page got {n} test(s) by POST and is not on the sheet" for (site, path), n in posts.items() if (site, path) not in noted]
    if inside != counted + others:
        problems.append(f"the module counted {counted} request(s) and Route Exposure {others}, the logs hold {inside} with their headers")
    print(f"{counted} request(s) of the module{f' and {others} of Route Exposure' if others else ''}, {inside} in the logs, {sum(posts.values())} of them tests by POST on {len(posts)} page(s); "
          f"the sheet lists {len(noted)} page(s)")
    for problem, n in Counter(problems).items():
        print(f"  {n} x {problem}")
    print(f"FT43 {'PASS' if not problems else 'FAIL'}")
    return 1 if problems else 0


def cmd_open(row: str) -> int:
    first = json.loads(FIRST.read_text()) if FIRST.exists() else {}
    if row not in first:
        raise SystemExit("this row has no first score yet, so its item stays closed")
    if first[row]["pass"]:
        raise SystemExit("this row passed the first time: its item stays closed")
    known = truth()
    print(json.dumps({"item": known["items"].get(row), "safe": [e for e in known["safe"] if _text(e.get("row")).upper() == row]}, indent=1))
    return 0


def main(argv: list) -> int:
    options = {a for a in argv if a.startswith("--") and a != "--record"}
    record, rest = "", list(argv)
    if "--record" in rest:
        at = rest.index("--record")
        record = rest[at + 1]
        del rest[at:at + 2]  # by position: the record may have the name of the target
    words = [a for a in rest if not a.startswith("--")]
    command = words[0] if words else ""
    if command == "shape":
        return cmd_shape()
    if command == "seal":
        return cmd_seal()
    if command == "setup" and len(words) == 2:
        return cmd_setup(words[1], options)
    if command == "score" and len(words) == 3:
        return cmd_score(words[1], words[2], record, "--off" in options)
    if command == "hits" and len(words) == 3:
        return cmd_hits(words[1], words[2], "--partial" in options)
    if command == "seen" and len(words) == 3:
        return cmd_seen(*words[1:3])
    if command == "proven" and len(words) in (3, 4):
        return cmd_proven(*words[1:4])
    if command == "plant" and len(words) == 2:
        return cmd_plant(words[1])
    if command == "open" and len(words) == 2:
        return cmd_open(words[1].upper())
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
