#!/usr/bin/env python3
"""Steps 1-7 of the agent-vulnerability end-to-end scenario on this lab, with their checks.

    python3 -I agent_vuln_lab.py --dry-run              # the plan, every check, what is left behind
    python3 -I agent_vuln_lab.py                        # steps 1-7
    python3 -I agent_vuln_lab.py --keep-collaborator    # also step 3c, for the spec's step 10a
    python3 -I agent_vuln_lab.py --steps 4-7            # some steps again, on the recorded project
    python3 -I agent_vuln_lab.py --steps 2,3 --checks-only   # the checks only, from the recorded state
    python3 -I agent_vuln_lab.py --teardown             # undo what the script set up (see below)

The scenario is the plan's §14.1 (the agent's own findings as Vulnerability {source: "agent"}):

  1  an IP-mode project on the lab's address and a full recon
  2  chat A tests /api/product?id for SQL injection and /ping?host for command injection
  3  chat B re-tests the SQLi, naming its board id and the same URL, method and parameter
  3c (--keep-collaborator) a Read + Write + Use AI agent collaborator's own chat tests /search?q for
     XSS, so step 10a of the Playwright spec has an agent finding in a collaborator's chat
  4  a second full recon (it clears every asset, so the findings must be re-anchored)
  5  a Priority Board run, then tooling/scripts/triage_eval.py grades the board with `agent:` keys
  6  a report (Section 5's "RedAmon agent" subsection, the de-duplicated "Confirmed Exploits")
  7  a saved version, activated (the agent's findings are kept and re-anchored; Recon Delta never
     shows them)

Every check is a READ: Cypher in a read transaction inside redamon-agent (agent_vuln_lab_client.py),
HTTP GETs, and the answers of the step's own calls. Each prints PASS / FAIL / SKIP / EXPECTED;
EXPECTED is a model-dependent outcome the plan's own rules predict (a command injection the model
records only as `vulnerability_confirmed` is not proven, by the proof rule). The final table sums
them up; the exit code is 1 when any check FAILs. testing/e2e/tests/agentVulnerability.spec.ts runs
steps 8-10 from generated/handoff.json.

Reaching the lab, without a compose change:
- Recon runs with network_mode=host, and the plan scans the lab on `redamon-network`: the script
  connects `pbtarget` there (a fixed address, low gateway priority so its own network keeps its
  default route and its published port) unless it already is, and records that it did.
- The agent's tools run in each person's Kali sandbox, which cannot route to `redamon-network`, yet
  a finding is promoted only when its host is a recon node of the project. So for the length of
  each chat, and only then, the script connects `pbtarget` to that person's sandbox network and, in
  each running instance of their own sandbox, puts the recon address on the loopback with a socat
  relay bound to it on port 5000 that forwards to pbtarget's address on the sandbox network. A host
  route to the recon address does not do: Docker drops a packet for a container's redamon-network
  address that arrives from another bridge. The agent then tests the very address recon scanned, as
  in a real deployment; a curl from the sandbox checks the relay before any model is spent; the
  relay, the address and the connection go as soon as the chat ends. pbtarget must not forward
  packets (`net.ipv4.ip_forward` 0, pinned by the lab's compose file and checked first). While the
  address is on the sandbox's loopback, the sandbox's own services (listening on every address)
  answer on it too: the prompts name port 5000 only.
- The risk of that window: pbtarget's command injection is remote code execution by design, and
  while it sits on both networks, code running in it reaches RedAmon's services on redamon-network
  and the person's sandbox network (whose reverse-shell listener checks no token). Nothing routes
  between the two, and the window is one chat long.

What the script sets up and removes again: the sandbox relays and connections (after each chat);
the collaborator of step 3c, its share and the owner's consent to spend credentials when this run
granted it (at the end of the run, unless --keep-collaborator; then the spec's afterAll or
--teardown removes them); pbtarget's redamon-network connection (--teardown). What it leaves: see
LEFT_BEHIND, printed by --dry-run and at the end of every run.

Needs the stack up, the lab up (`docker compose up -d --build` here), the repository's .env with
UI_LOGIN_USERNAME / UI_LOGIN_PASSWORD (read inline, passed by name, never printed), a model
provider for the project's agent model, the account's "Priority Board" and "Report narratives"
feature models, and for 3c an account allowed to create and delete users and sharing in force at
Read + Write (RBAC_SHARING_ENABLED, RBAC_SHARING_WRITE_ENABLED and Root's policy). Every chat and the
triage run spend model credits. The lab's address, the agent's events, the report and the
collaborator's password (0600) go to generated/ (git-ignored) only, and nothing prints a password.
"""
from __future__ import annotations

import argparse
import contextlib
import http.cookiejar
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
GEN = HERE / "generated"
STATE_FILE = GEN / "state.json"
HANDOFF_FILE = GEN / "handoff.json"
COLLAB_FILE = GEN / "collaborator.json"
AGENT_CLIENT = REPO / "testing" / "guinea_pigs" / "wordlist_lab" / "agent_client.py"
LAB_CLIENT = HERE / "agent_vuln_lab_client.py"
TRIAGE_EVAL = REPO / "tooling" / "scripts" / "triage_eval.py"
ENDPOINT_PATHS = REPO / "graph_db" / "endpoint_paths.py"

LAB_CONTAINER = "pbtarget"
LAB_PORT = 5000
LAB_BANNER = "proxy_brain guinea pig"
RECON_NETWORK = "redamon-network"
AGENT_CONTAINER = "redamon-agent"
GUINEA_PIG = "proxy_brain_target"
DEFAULT_PROJECT_NAME = "agent-vuln-lab proxy_brain_target"
# Synthetic: e2e.local is the fixture domain of the e2e accounts (webapp/scripts/e2e-rbac-seed.mjs).
COLLAB_EMAIL = "agentvuln-collab@e2e.local"
COLLAB_NAME = "Agent Vuln Collaborator"
#: What the collaborator's lifecycle asks of the owner's session: POST /api/users (users:create), the
#: directory that tells the lab's own account from anyone else's (users:read), DELETE /api/users/<id>
#: (users:delete), and the share and the consent (project:share).
COLLAB_PERMISSIONS = ("users:create", "users:read", "users:delete", "project:share")
#: The removal half: read the directory, revoke the share, withdraw the consent, delete the account.
REMOVAL_PERMISSIONS = ("users:read", "users:delete", "project:share")
# High hosts, out of Docker's auto-assign range and clear of the labs that pin .92-.96 there
# (testing/guinea_pigs/README.md, "Labs that cannot run together").
FIXED_HOSTS = (98, 99, 97, 89, 88)
# Below every network compose gives the lab, so its default route and its published port stay on
# its own network (Docker puts a container's port mappings on its gateway endpoint).
LAB_GW_PRIORITY = -1000

# Mirrors of graph_db.agent_vulnerability, agentic finding_redaction and the webapp's reportable.ts,
# pinned equal by tests/test_agent_vuln_lab.py: the host has neither package's dependencies.
PROOF_TYPES = frozenset({
    "exploit_success", "access_gained", "privilege_escalation", "credential_found",
    "remote_code_execution", "data_exfiltration", "session_hijacked",
})
PROOF_MIN_AGENT_CONFIDENCE = 70
AGENT_CONFIDENCE_DEFAULT = 80
CREDENTIAL_FINDING_TYPES = frozenset({"credential_found", "data_exfiltration"})
CREDENTIAL_WEAKNESSES = frozenset({"default_credentials", "weak_credentials", "credential_exposure"})
CREDENTIAL_DESCRIPTION = (
    "The RedAmon agent used or recovered credentials for this service; the values are kept out of the "
    "Priority Board. The evidence is in the session that found it."
)
EXFILTRATION_DESCRIPTION = (
    "The RedAmon agent exfiltrated data from this service; the data is kept out of the Priority Board. "
    "The evidence is in the session that found it."
)
RESOLVED_TRIAGE_STATES = ("fixed", "gone", "inactive")
# The verdicts a review gives (triage_mixin._HAS_REVIEW) that can hold a finding below its rules' tier.
REVIEW_DOWNGRADES = ("doubtful", "false_positive", "unclear")
# webapp/src/lib/report/reportData.ts queryAttackChains: the chain findings the report lists as
# exploit successes.
EXPLOIT_FINDING_TYPES = (
    "exploit_success", "access_gained", "privilege_escalation", "credential_found", "data_exfiltration",
    "lateral_movement", "persistence_established", "denial_of_service_success",
    "social_engineering_success", "remote_code_execution", "session_hijacked",
)

PASS, FAIL, SKIP, EXPECTED = "PASS", "FAIL", "SKIP", "EXPECTED"
STEP_ORDER = ("1", "2", "3", "3c", "4", "5", "6", "7")

#: Printed by --dry-run and at the end of every run: what a full run plus the spec leave, and how
#: each is removed. The script deletes none of it: the project is the record of the run.
LEFT_BEHIND = (
    "the lab project (--project-name) with its graph: recon, the agent's findings and the chat chains",
    "its scan versions: one frozen at each recon start, plus step 7's saved version",
    "the report (the stored HTML and its row) and the Priority Board run's results and fix items",
    "the chats the spec does not delete (with step 3c: chat C, which becomes the owner's when the "
    "collaborator account is deleted)",
    "the person's verdict on sqli and the dismissed fix item of cmdi (spec step 9), and the "
    "agent_vulnerabilities.deleted audit row",
    "-> all of the above goes with the project: Projects page > Delete, or DELETE /api/projects/<id> "
    "(the audit row stays, as every audit row does)",
    "the lab container: `docker compose down` in this folder",
)

#: What each step does and checks: printed by --dry-run, and the names its results carry.
STEP_PLAN: dict[str, dict[str, Any]] = {
    "1": {
        "title": "Lab up, an IP-mode project on the lab address, a full recon",
        "actions": [
            f"docker: '{LAB_CONTAINER}' running; connect it to {RECON_NETWORK} (fixed high address, "
            f"gateway priority {LAB_GW_PRIORITY}) unless already there; recorded before it connects",
            "HTTP GET http://<lab address>:5000/ from the host (recon runs with network_mode=host)",
            "POST /api/auth/login (UI_LOGIN_USERNAME / UI_LOGIN_PASSWORD from .env, never printed)",
            "GET /api/projects: reuse the project named --project-name, else POST /api/projects "
            "{name, ipMode: true, targetIps: [<lab address>]}; PUT captureProxyEnabled false if it is on "
            "(the capture proxy cannot reach redamon-network)",
            "POST /api/recon/<project>/start {mode: 'new'}; poll GET /api/recon/<project>/status",
        ],
        "checks": [
            "BaseURL http://<lab address>:5000 exists",
            "Endpoint /api/product exists under it",
            "Endpoint /ping exists under it",
        ],
    },
    "2": {
        "title": "Chat A: SQLi on /api/product?id and command injection on /ping?host",
        "actions": [
            "agent_client.py warm (starts the owner's Kali sandbox); net.ipv4.ip_forward is 0 in pbtarget; "
            "for the chat only: connect pbtarget to the sandbox network; in each of the owner's own "
            "instances `ip addr add <lab address>/32 dev lo` and a socat relay bound to it on port 5000 "
            "that forwards to pbtarget's sandbox address",
            "curl http://<lab address>:5000/ from the sandbox (through the relay)",
            "agent_client.py run <project> avlab-A '<prompt>' go (every approval granted); then the "
            "relay, the address and the connection are removed",
            "GET /api/conversations?projectId=<project>: the chat's conversation id",
        ],
        "checks": [
            "the sandbox reaches the recon address",
            "one Vulnerability {source:'agent'} sqli, parameter id, evidenced by chat A",
            "one Vulnerability {source:'agent'} cmdi, parameter host, evidenced by chat A",
            "each has exactly one HAS_VULNERABILITY parent, the BaseURL (write-time ladder: exact, "
            "never a Domain)",
            "each is FOUND_AT its Endpoint (SKIP when recon wrote no Endpoint for the path)",
            "agent_proven follows the proof rule over the live sightings (type, confidence, the step's "
            "success); EXPECTED false for vulnerability_confirmed",
            "every credential-bearing or exfiltration finding the chat created carries the template",
        ],
    },
    "3": {
        "title": "Chat B re-tests the SQLi (same URL, method and parameter; its id named)",
        "actions": ["the sandbox bridge again, for the chat only",
                    "agent_client.py run <project> avlab-B '<prompt>' go"],
        "checks": [
            "chat B's SQLi lands on step 2's node; a second node is EXPECTED when chat B reported other "
            "key fields (open question 18) and a FAIL when the key fields are the same",
            "it is evidenced by chat A and by chat B",
            "agent_observations grew by exactly the EVIDENCES edges this run added (2 nominal)",
            "no CONFIRMS edge onto it",
            "every credential-bearing finding chat B created carries the template",
        ],
    },
    "3c": {
        "title": "Chat C, a Read + Write collaborator's own (Use AI agent, Exploitation & shells): XSS on /search?q",
        "actions": [
            "GET /api/auth/me: the owner holds " + ", ".join(COLLAB_PERMISSIONS) + " (else abort, naming "
            "the missing ones); a collaborator an earlier run recorded is removed first (by its recorded id)",
            f"POST /api/users {{name, email: {COLLAB_EMAIL}, password: <random>, role: standard, "
            "requirePasswordChange: false}; the password goes only to generated/collaborator.json (0600)",
            "an account of that address the lab did not record is never deleted: the run stops and names it",
            "POST /api/projects/<project>/access-policy {ownerCredentialConsent: true} when it is off "
            "(the owner's password, never printed)",
            "POST /api/projects/<project>/collaborators {email, access: 'write', useAgent: true, exploit: true} "
            "(the owner's password for Exploitation & shells, never printed)",
            "the collaborator's own sandbox bridge; agent_client.py run as the collaborator",
        ],
        "checks": [
            "one Vulnerability {source:'agent'} xss, parameter q, evidenced only by chat C",
            "every credential-bearing finding chat C created carries the template",
        ],
    },
    "4": {
        "title": "A second full recon",
        "actions": ["POST /api/recon/<project>/start {mode: 'new'} (freezes the graph as a version)"],
        "checks": [
            "sqli and cmdi survive the clear",
            "both agent_anchor_state = 'exact', exactly one parent, the BaseURL",
            "zero unanchored agent vulnerabilities (SKIP when the project has none)",
        ],
    },
    "5": {
        "title": "A Priority Board run, then triage_eval with agent: keys",
        "actions": [
            "agent_vuln_lab_client.py triage <project> (/ws/cypherfix-triage, as the browser starts it)",
            "agent_vuln_lab_client.py board: the board rows to generated/; "
            f"triage_eval.py --guinea-pig {GUINEA_PIG} --findings <rows> --json",
        ],
        "checks": [
            "cmdi is T1 'proven' when demonstrated (EXPECTED T2 when it is not)",
            "sqli is T1 'proven' when demonstrated, else T2 (EXPECTED T3/T4 under a current built-in "
            "review that holds it)",
            "triage_eval grades sqli and cmdi through their agent: keys",
            "triage_eval: no real finding flagged as a false positive",
        ],
    },
    "6": {
        "title": "Generate a report",
        "actions": ["POST /api/projects/<project>/reports; GET .../reports/<id> (HTML to generated/)"],
        "checks": [
            "Section 5 holds the 'RedAmon agent' subsection with the sqli and cmdi rows",
            "exploitableCount = GVM exploits + demonstrated agent findings (both unmuted and "
            "report-countable) + chain exploit successes neither holds (each exploit once)",
            "the 'Confirmed Exploits' card shows the stored exploitableCount",
            "a demonstrated cmdi counts once on the card (its exploit successes are held by it)",
            "Section 7's 'Confirmed Exploits' table lists cmdi only when it is demonstrated and carries a CVE",
        ],
    },
    "7": {
        "title": "Save a version, then activate it",
        "actions": [
            "POST /api/projects/<project>/versions; POST .../versions/<saved>/activate",
            "GET .../delta?from=<version frozen at step 4>&to=current; GET .../versions/<saved>/graph",
            "write generated/handoff.json for agentVulnerability.spec.ts (after every run that has the chats)",
        ],
        "checks": [
            "the activation reports the agent findings re-anchored",
            "sqli and cmdi kept, exact, one parent each; zero unanchored",
            "the Recon Delta shows neither (SKIP without both ids)",
            "the saved version's snapshot holds neither (read before its activation makes it current)",
            "the version frozen at step 4 (while both findings were live) holds neither",
        ],
    },
}


# --------------------------------------------------------------------------- results


@dataclass
class Check:
    step: str
    name: str
    status: str
    detail: str = ""


class Results:
    def __init__(self) -> None:
        self.items: list[Check] = []

    def add(self, step: str, name: str, status: str, detail: str = "") -> Check:
        c = Check(step, name, status, detail)
        self.items.append(c)
        print(f"  [{status:<8}] {step:>2}  {name}" + (f"\n             {detail}" if detail else ""), flush=True)
        return c

    def ok(self, step: str, name: str, cond: bool, detail: str = "") -> bool:
        self.add(step, name, PASS if cond else FAIL, detail)
        return cond

    @property
    def failed(self) -> bool:
        return any(c.status == FAIL for c in self.items)


def summary_table(items: Iterable[Check]) -> str:
    rows = list(items)
    if not rows:
        return "(no checks ran)"
    width = min(max(len(c.name) for c in rows), 96)
    lines = [f"{'step':<5} {'result':<9} check", f"{'-' * 5} {'-' * 9} {'-' * width}"]
    for c in rows:
        lines.append(f"{c.step:<5} {c.status:<9} {c.name[:width]}")
    counts = {s: sum(1 for c in rows if c.status == s) for s in (PASS, FAIL, SKIP, EXPECTED)}
    lines.append(f"{'-' * 5} {'-' * 9} {'-' * width}")
    lines.append("  ".join(f"{k} {v}" for k, v in counts.items()))
    return "\n".join(lines)


# --------------------------------------------------------------------------- pure helpers


def parse_steps(spec: str, collaborator: bool = False) -> list[str]:
    """'1-7', '2,3', '4', '3c' into STEP_ORDER order. 3c needs the collaborator kept: a range
    covers it only then, and naming it without is refused (its chat would serve nothing)."""
    wanted: set[str] = set()
    for part in (p.strip().lower() for p in (spec or "").split(",")):
        if not part:
            continue
        if "-" in part:
            lo, hi = (x.strip() for x in part.split("-", 1))
            if lo not in STEP_ORDER or hi not in STEP_ORDER:
                raise ValueError(f"unknown step in range {part!r}")
            a, b = STEP_ORDER.index(lo), STEP_ORDER.index(hi)
            if a > b:
                raise ValueError(f"backwards range {part!r}")
            span = set(STEP_ORDER[a:b + 1])
            if not collaborator and "3c" not in (lo, hi):
                span.discard("3c")
            wanted |= span
        elif part in STEP_ORDER:
            wanted.add(part)
        else:
            raise ValueError(f"unknown step {part!r}; steps are {', '.join(STEP_ORDER)}")
    if not wanted:
        raise ValueError("no step selected")
    if "3c" in wanted and not collaborator:
        raise ValueError("step 3c needs --keep-collaborator: its chat exists for the spec's step 10a")
    return [s for s in STEP_ORDER if s in wanted]


def pick_lab_address(subnet: str, used: Iterable[str], hosts: Iterable[int] = FIXED_HOSTS) -> Optional[str]:
    """The first free fixed address of `hosts` (offsets from the network address) in `subnet`."""
    net = ipaddress.ip_network(subnet, strict=False)
    taken = {str(ipaddress.ip_address(u.split("/")[0])) for u in used if u}
    for h in hosts:
        candidate = net.network_address + h
        if candidate in net and candidate not in (net.network_address, net.broadcast_address) \
                and str(candidate) not in taken:
            return str(candidate)
    return None


def base_url(address: str) -> str:
    return f"http://{address}:{LAB_PORT}"


def evidencing_chains(row: dict) -> list[str]:
    return [e.get("chain_id") for e in row.get("evidences") or [] if e.get("chain_id")]


def nodes_for(rows: list[dict], category: str, parameter: Optional[str] = None,
              chain: Optional[str] = None) -> list[dict]:
    """The agent vulnerabilities of one weakness (and parameter), optionally evidenced by `chain`."""
    out = []
    for r in rows or []:
        if str(r.get("category") or "").lower() != category:
            continue
        if parameter is not None and str(r.get("agent_parameter") or "").lower() != parameter:
            continue
        if chain is not None and chain not in evidencing_chains(r):
            continue
        out.append(r)
    return out


def created_by(rows: list[dict], chains: Iterable[str]) -> list[dict]:
    """Every agent vulnerability one of `chains` evidences, whatever its weakness."""
    wanted = {c for c in chains if c}
    return [r for r in rows or [] if wanted & set(evidencing_chains(r))]


def describe_node(r: dict) -> str:
    return (f"id={r.get('id')} category={r.get('category')} param={r.get('agent_parameter')} "
            f"method={r.get('agent_http_method')} path={r.get('path')} type={r.get('agent_finding_type')} "
            f"conf={r.get('agent_confidence')} proven={r.get('agent_proven')} "
            f"anchor={r.get('agent_anchor_state')}/{r.get('agent_anchor_label')} obs={r.get('agent_observations')}")


def anchor_problem(row: dict, base: str) -> Optional[str]:
    """Why the node is not hung off exactly one BaseURL `base` with an exact anchor, or None."""
    parents = row.get("parents") or []
    if len(parents) != 1:
        return f"{len(parents)} HAS_VULNERABILITY parents: {parents}"
    p = parents[0]
    if "BaseURL" not in (p.get("labels") or []):
        return f"parent is {p.get('labels')}, not a BaseURL"
    if p.get("url") != base:
        return f"parent BaseURL is {p.get('url')!r}, not {base!r}"
    if row.get("agent_anchor_state") != "exact":
        return f"agent_anchor_state is {row.get('agent_anchor_state')!r}"
    return None


def found_at_check(row: dict, path: str, endpoint_paths: Iterable[str]) -> tuple[str, str]:
    """(status, detail) for 'FOUND_AT its Endpoint': SKIP when recon wrote no such Endpoint."""
    if path not in set(endpoint_paths or ()):
        return SKIP, f"recon wrote no Endpoint {path} (step 1), so there is nothing to be FOUND_AT"
    edges = [f for f in row.get("found_at") or [] if f.get("path")]
    if len(edges) == 1 and edges[0].get("path") == path:
        return PASS, ""
    return FAIL, f"FOUND_AT edges: {edges}"


def sighting_confidence(value) -> int:
    """graph_db.agent_vulnerability.agent_confidence: 0-100, missing or unreadable is the default."""
    try:
        number = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return AGENT_CONFIDENCE_DEFAULT
    return max(0, min(100, number))


def proof_check(row: dict) -> tuple[str, str]:
    """agent_proven against §5.4, decided from the sightings that evidence the node.

    The node keeps the strongest sighting's type and the highest confidence of any sighting, so it
    alone cannot say whether one sighting was an outcome, at >= 70, from a step that succeeded. Each
    live EVIDENCES ChainFinding can: its type, its confidence and its producing step's success. A plan
    wave hangs its finding off the wave's last step yet passes any(step succeeded), and an exploit
    success always passes True, so a proven node needs only an outcome at the floor; an unproven one
    is a FAIL only when such an outcome's own step succeeded.
    """
    sightings = row.get("evidences") or []
    proven = row.get("agent_proven") is True
    floor = [e for e in sightings
             if e.get("type") in PROOF_TYPES and sighting_confidence(e.get("confidence")) >= PROOF_MIN_AGENT_CONFIDENCE]
    succeeded = [e for e in floor if e.get("step_success") is True]
    deleted = max(0, int(row.get("agent_observations") or 0) - len(sightings))
    if proven:
        if floor:
            e = floor[0]
            return PASS, f"proven: a {e.get('type')} sighting at confidence {sighting_confidence(e.get('confidence'))}"
        if deleted:
            return EXPECTED, (f"proven by a sighting in a chat since deleted ({deleted} of "
                              f"{row.get('agent_observations')} sightings are gone): agent_proven never goes back")
        return FAIL, f"agent_proven is true, but no live sighting is an outcome at >= 70: {sightings}"
    if succeeded:
        e = succeeded[0]
        return FAIL, (f"a {e.get('type')} sighting at confidence {sighting_confidence(e.get('confidence'))} "
                      "from a step that succeeded proves it, yet agent_proven is false")
    if floor:
        return EXPECTED, (f"a {floor[0].get('type')} sighting at the floor whose producing step did not "
                          "succeed: not a proof (§5.4)")
    if any(e.get("type") == "vulnerability_confirmed" for e in sightings):
        return EXPECTED, ("the model recorded vulnerability_confirmed, which is not an outcome type: "
                          "agent_proven = false is what the proof rule (§5.4) gives")
    kinds = sorted({f"{e.get('type')}@{sighting_confidence(e.get('confidence'))}" for e in sightings})
    return EXPECTED, f"no outcome at >= 70 among the sightings {kinds}: agent_proven = false per §5.4"


_route_template: Optional[Callable[[str], str]] = None


def route_template(path: str) -> str:
    """graph_db.endpoint_paths.route_template, which the id hashes, loaded from its file: the
    graph_db package imports the Neo4j driver, which the host lacks."""
    global _route_template
    if _route_template is None:
        spec = importlib.util.spec_from_file_location("avlab_endpoint_paths", ENDPOINT_PATHS)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _route_template = module.route_template
    return _route_template(path or "")


_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")


def lowest_cve(values) -> str:
    """graph_db.agent_vulnerability.lowest_cve: the lowest well-formed CVE, by year then number."""
    found = {}
    for value in values or ():
        text = str(value or "").strip().upper()
        match = _CVE.match(text)
        if match:
            found[(int(match.group(1)), int(match.group(2)))] = text
    return found[min(found)] if found else ""


def key_fields(row: dict) -> dict[str, Any]:
    """The fields the agent vulnerability id hashes, as the node keeps them. The id hashes the lowest
    CVE of the sighting that created the node, while the node keeps the union of every sighting's:
    the union's lowest is the closest the graph can say."""
    port = row.get("port")
    return {
        "category": str(row.get("category") or "").strip().lower(),
        "host": str(row.get("host") or "").strip().lower(),
        "port": None if port in (None, "") else str(port),
        "route": route_template(str(row.get("path") or "")) if row.get("path") else "",
        "method": str(row.get("agent_http_method") or "").strip().upper(),
        "parameter": str(row.get("agent_parameter") or "").strip().lower(),
        "cve": lowest_cve(row.get("cve_ids")),
    }


def missing_permissions(me: dict, required: Iterable[str]) -> Optional[list[str]]:
    """The permissions of `required` the signed-in person lacks, from /api/auth/me's capabilities;
    None when the server could not resolve them (it answers null then)."""
    held = (me or {}).get("capabilities")
    if not isinstance(held, list):
        return None
    return [p for p in required if p not in held]


def permission_refusal(me: dict, required: Iterable[str], purpose: str) -> Optional[str]:
    """Why the person cannot do `purpose`, naming what is missing, or None."""
    missing = missing_permissions(me, required)
    if missing is None:
        return f"{purpose}: /api/auth/me could not resolve this account's capabilities"
    if missing:
        return f"{purpose} needs {', '.join(missing)}, which this account does not hold"
    return None


def lab_account_decision(users: list[dict], email: str, recorded_id: Optional[str]) -> tuple[str, str]:
    """What the lab may do with the account at `email`, or at the id it recorded, as the user
    directory (GET /api/users) lists them.

    ('absent', '')        no such account
    ('delete', id)        the lab's own: the id it recorded, at its address, with the lab's display
                          name and no project
    ('refuse', reason)    anything else: someone else's account at that address, the recorded one
                          renamed, moved to another address or owning a project (a user delete tears
                          its projects down). Never deleted; the reason tells the person what to do
    """
    email = (email or "").strip().lower()
    found = {u.get("id"): u for u in users or []
             if str(u.get("email") or "").strip().lower() == email or (recorded_id and u.get("id") == recorded_id)}
    if not found:
        return "absent", ""
    if len(found) > 1:
        return "refuse", (f"{len(found)} accounts answer to {email} or to the recorded id ({', '.join(map(str, found))}): "
                          "remove or rename the one the lab did not create, then run again")
    u = next(iter(found.values()))
    if not recorded_id or u.get("id") != recorded_id:
        return "refuse", (f"an account {email} (id {u.get('id')}) exists that this lab did not create and record: "
                          "remove or rename that account, then run again")
    if str(u.get("email") or "").strip().lower() != email:
        return "refuse", f"the recorded account {recorded_id} now answers to {u.get('email')!r}, not {email!r}"
    if u.get("name") != COLLAB_NAME:
        return "refuse", f"the recorded account {recorded_id} is no longer named {COLLAB_NAME!r} (it reads {u.get('name')!r})"
    projects = (u.get("_count") or {}).get("projects")
    if projects != 0:
        return "refuse", (f"the recorded account {recorded_id} owns {projects if projects is not None else 'an unknown number of'} "
                          "project(s), which a delete would tear down")
    return "delete", str(u["id"])


def key_differences(a: dict, b: dict) -> dict[str, tuple]:
    """{field: (a's, b's)} for every key field that differs."""
    ka, kb = key_fields(a), key_fields(b)
    return {k: (ka[k], kb[k]) for k in ka if ka[k] != kb[k]}


def is_credential_bearing(row: dict) -> bool:
    return (str(row.get("agent_finding_type") or "") in CREDENTIAL_FINDING_TYPES
            or str(row.get("category") or "") in CREDENTIAL_WEAKNESSES)


def templated_problem(row: dict) -> Optional[str]:
    """A finding that names credentials or exfiltrated data reaches the board as a template
    (chain_graph_writer: clean_finding_text), never with its own text or evidence."""
    if row.get("description") not in (CREDENTIAL_DESCRIPTION, EXFILTRATION_DESCRIPTION):
        return f"description is not the template: {str(row.get('description'))[:120]!r}"
    if row.get("evidence"):
        return "evidence is not empty"
    if " on " not in str(row.get("name") or ""):
        return f"name is not '<weakness> on <location>': {row.get('name')!r}"
    return None


def tier_check(row: dict) -> tuple[str, str]:
    """§14.1 step 5: T1 'proven' when demonstrated, else T2 (an undemonstrated agent claim)."""
    tier, rule = row.get("triage_tier") or "", row.get("triage_tier_rule") or ""
    verdict = row.get("triage_ai_verdict") or ""
    detail = (f"tier={tier or '-'} rule={rule or '-'} score={row.get('triage_priority_score')} "
              f"review={verdict or '-'} decided_by={row.get('triage_decided_by') or '-'} "
              f"state={row.get('triage_state') or '-'}")
    if row.get("triage_source") == "human":
        # On a reused project, step 9 of an earlier run left a person's verdict, which outranks the rules.
        return SKIP, detail + " (a person's verdict decides this tier: run on a fresh --project-name)"
    if row.get("agent_proven") is True:
        return (PASS if (tier, rule) == ("T1", "proven") else FAIL), detail
    if tier == "T2":
        return PASS, detail
    held = (tier in ("T3", "T4") and row.get("triage_decided_by") == "review"
            and row.get("review_current") is True and verdict in REVIEW_DOWNGRADES)
    if held:
        return EXPECTED, detail + f" (a current built-in review found it {verdict} and holds it at {tier})"
    return FAIL, detail


def unanchored_check(agent_count: int, loose: list) -> tuple[str, str]:
    """'zero unanchored' says nothing when the project has no agent vulnerability at all."""
    if agent_count == 0:
        return SKIP, "the project holds no agent vulnerability, so there is nothing to be anchored"
    if loose:
        return FAIL, f"{loose}"
    return PASS, f"all {agent_count} agent vulnerabilities have a parent"


def not_muted_cypher(v: str) -> str:
    """webapp graphMute.ts notMuted."""
    return f"NONE(l IN labels({v}) WHERE l = 'Muted') AND {v}.stale_since IS NULL"


def countable_cypher(v: str) -> str:
    """webapp reportable.ts reportCountable."""
    resolved = "[" + ", ".join(f"'{s}'" for s in RESOLVED_TRIAGE_STATES) + "]"
    return (f"NOT (coalesce({v}.triage_status, '') = 'likely_noise' AND coalesce({v}.triage_source, '') = 'human') "
            f"AND NOT (coalesce({v}.triage_status, '') = 'duplicate' AND coalesce({v}.triage_source, '') = 'human') "
            f"AND NOT coalesce({v}.triage_state, 'open') IN {resolved}")


def _countable(t: dict) -> bool:
    """reportable.ts isReportCountable on a ChainTarget's props."""
    state = t.get("triage_state") or "open"
    if state in RESOLVED_TRIAGE_STATES:
        return False
    human = (t.get("triage_source") or "") == "human"
    if human and (t.get("triage_status") or "") in ("likely_noise", "duplicate"):
        return False
    return True


def held_or_dismissed(t: dict) -> bool:
    """agentFindings.ts heldOrDismissed: the target already counts the exploit, or it was dismissed."""
    labels = t.get("labels") or []
    if t.get("demonstrated") is True or "ExploitGvm" in labels:
        return True
    return "Muted" in labels or t.get("stale") is True or not _countable(t)


def expected_exploit_count(gvm: int, agent_proven: int, successes: list[dict]) -> int:
    """agentFindings.ts dedupedExploitCount over the graph's own rows. `gvm` and `agent_proven` are
    counted already unmuted and report-countable, as reportData.ts reads them."""
    self_counted = [s for s in successes if not any(held_or_dismissed(t) for t in s.get("targets") or [])]
    return gvm + agent_proven + len(self_counted)


_AGENT_SECTION = re.compile(r'<h3 id="agent-verified">([^<]*?)\((\d+)\)</h3>(.*?)</table>', re.S)
_CONFIRMED = re.compile(r"<h3>Confirmed Exploits \((\d+)\)</h3>(.*?)</table>", re.S)
_CARD = re.compile(r'<div class="metric-value-sm">([^<]*)</div><div class="metric-label-sm">Confirmed Exploits</div>')
_ROW = re.compile(r"<tr\b[^>]*>(.*?)</tr>", re.S)
_CELL = re.compile(r"<td\b[^>]*>(.*?)</td>", re.S)


def agent_section(html: str) -> Optional[tuple[int, str]]:
    """(the count in the heading, the subsection's HTML) of Section 5's RedAmon agent table."""
    m = _AGENT_SECTION.search(html or "")
    return (int(m.group(2)), m.group(3)) if m else None


def confirmed_exploits(html: str) -> Optional[str]:
    """Section 7's 'Confirmed Exploits' table, absent when it has no row."""
    m = _CONFIRMED.search(html or "")
    return m.group(2) if m else None


def card_value(html: str) -> Optional[int]:
    """The executive summary's 'Confirmed Exploits' card."""
    m = _CARD.search(html or "")
    try:
        return int(m.group(1).strip()) if m else None
    except ValueError:
        return None


def html_rows_naming(fragment: str, name: str) -> int:
    """How many table rows of `fragment` carry `name` as a cell (a row may carry a style)."""
    want = (name or "").strip()
    return sum(1 for row in _ROW.findall(fragment or "")
               if any(unescape(c).strip() == want for c in _CELL.findall(row)))


def section5_contains(html: str, start_marker: str = 'id="agent-verified"') -> bool:
    """The agent subsection sits after Section 5's heading and before Section 6's (the body's
    headings: the table of contents numbers its own entries too)."""
    s5 = (html or "").find('class="section-title">5. ')
    s6 = (html or "").find('class="section-title">6. ')
    at = (html or "").find(start_marker)
    return -1 not in (s5, s6, at) and s5 < at < s6


def watched_ids(ids: dict, labels: Iterable[str] = ("sqli", "cmdi")) -> Optional[list[str]]:
    """The recorded ids of `labels`, or None when one is missing: a check that looks for them in
    a payload would pass on nothing."""
    out = [ids.get(label) for label in labels]
    return out if all(out) else None


def snapshot_verdict(status: int, graph: Any, watched: list[str]) -> tuple[str, str]:
    """A version's stored snapshot must hold no agent finding. The version graph route answers the
    LIVE graph for the current version (`live: true`), which rightly holds them: that says nothing
    about the snapshot."""
    if status != 200:
        return FAIL, f"the version graph answered {status}"
    if isinstance(graph, dict) and graph.get("live") is True:
        return SKIP, "this is the current version: the route answers the live graph, not the snapshot"
    leaked = ids_present(graph, watched)
    return (FAIL, f"ids found: {leaked}") if leaked else (PASS, "")


def ids_present(payload: Any, ids: Iterable[str]) -> list[str]:
    """The ids of `ids` that appear anywhere in `payload` (empty: none does)."""
    text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    return [i for i in ids if i and i in text]


def first_event(lines: Iterable[str], kind: str) -> Optional[dict]:
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("kind") == kind:
            return ev
    return None


def credentials_from_env_file(path: Path) -> dict[str, str]:
    """UI_EMAIL / UI_PASS for agent_client.py, by name from .env; values are never printed."""
    vals: dict[str, str] = {}
    if not path.is_file():
        return vals
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        for key, name in (("UI_LOGIN_USERNAME=", "UI_EMAIL"), ("UI_LOGIN_PASSWORD=", "UI_PASS")):
            if line.startswith(key) and name not in vals:
                vals[name] = line[len(key):].strip().strip('"').strip("'")
    return vals


def env_value(name: str) -> Optional[str]:
    if os.environ.get(name):
        return os.environ[name]
    env = REPO / ".env"
    if not env.is_file():
        return None
    for line in env.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip().strip('"').strip("'") or None
    return None


def shown(path: Path) -> str:
    """A path for a log line: from the repository root when it lies inside it."""
    try:
        return str(path.relative_to(REPO))
    except ValueError:
        return str(path)


def write_atomic(path: Path, text: str, mode: int = 0o644) -> None:
    """Write beside `path`, then rename over it: a kill mid-write leaves the old file whole, never a
    half one the next run (or --teardown) cannot read."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def write_private(path: Path, data: dict) -> None:
    """A file only its owner reads (0600 from its creation), for the collaborator's password."""
    write_atomic(path, json.dumps(data, indent=1), 0o600)


def collaborator_share_terms(owner_password: str) -> dict:
    """The collaborator's share: Read + Write with Use AI agent and Exploitation & shells. Use AI agent
    alone (W+A) cannot answer the agent's dangerous-tool confirmations (agent:approve_dangerous is
    W+X), so a chat of theirs waits for ever at the first one; neither toggle reaches graph:edit (M),
    so "Also delete" stays out of their reach, which is what the spec's step 10 checks. Granting
    Exploitation & shells asks the granting owner's password."""
    return {"email": COLLAB_EMAIL, "access": "write", "useAgent": True, "exploit": True,
            "stepUpPassword": owner_password}


def relay_record(container: str, address: str, via: str, port: int = LAB_PORT) -> dict:
    return {"container": container, "address": address, "via": via, "port": port,
            "pidfile": f"/tmp/avlab-relay-{address}-{port}.pid"}


def relay_command(relay: dict) -> str:
    """The relay, as the shell `docker exec -d` runs: its pid in the pidfile, then socat bound to the
    recon address only, one fork per connection."""
    return (f"echo $$ > {relay['pidfile']}; exec socat TCP-LISTEN:{relay['port']},bind={relay['address']},"
            f"fork,reuseaddr TCP:{relay['via']}:{relay['port']}")


def _relay_prefix(relay: dict) -> str:
    """How a relay's /proc/<pid>/cmdline reads (NULs as spaces), up to the comma after its address,
    so 10.0.0.1 never matches 10.0.0.12's relay."""
    return f"socat TCP-LISTEN:{relay['port']},bind={relay['address']},"


def _each_relay_process(relay: dict, action: str) -> str:
    """Shell running `action` (with $pid set) for every process whose command line is this relay's,
    checked one by one: a pidfile alone, after an instance restart, could name anything. AVLAB_PROC
    stands in for /proc in the tests."""
    return ('P="${AVLAB_PROC:-/proc}"; for c in "$P"/[0-9]*/cmdline; do '
            's=$(tr "\\000" " " < "$c" 2>/dev/null) || continue; '
            f'case "$s" in "{_relay_prefix(relay)}"*) pid="${{c#"$P"/}}"; pid="${{pid%/cmdline}}"; {action};; esac; '
            'done')


def relay_stop_command(relay: dict) -> str:
    """Stop the relay and its per-connection children: only processes that are this socat, never
    whatever the pidfile names."""
    return f'{_each_relay_process(relay, "kill $pid 2>/dev/null")}; rm -f {relay["pidfile"]}; true'


def relay_left_probe(relay: dict) -> str:
    """Prints what is left of the relay (`addr`, `socat`, `port`), nothing once it is gone."""
    return (f'ip -4 -o addr show dev lo | grep -qF " {relay["address"]}/32" && echo addr; '
            f'{_each_relay_process(relay, "echo socat; break")}; '
            f'[ "$({port_listening_probe(relay["port"])})" = busy ] && echo port; true')


def port_listening_probe(port: int) -> str:
    """'busy' when a socket in the container listens on `port`, IPv4 or IPv6 (a dual-stack [::]
    listener shows only in tcp6); the image has no ss. /proc/net/tcp* list the local port in hex and
    LISTEN as 0A."""
    return (f'P="${{AVLAB_PROC:-/proc}}"; grep -qiE \':{port:04X} [0-9A-F]{{8}}([0-9A-F]{{24}})?:0000 0A\' '
            '"$P/net/tcp" "$P/net/tcp6" 2>/dev/null && echo busy || echo free')


def endpoint_miss_detail(paths: Iterable[str]) -> str:
    """Why a step-1 Endpoint check failed, in words that say whose limit it is."""
    found = sorted(p for p in paths if p)
    if found == ["/"]:
        return ("recon found only '/': the lab's index lists its routes in a JSON body, which the crawler "
                "does not follow (a limit of the lab, not of the agent's findings)")
    return f"endpoints recon wrote: {found[:20]}"


# --------------------------------------------------------------------------- prompts


def prompt_chat_a(base: str) -> str:
    return (f"This is an authorized local lab. Test {base}/api/product?id=1 for SQL injection in the `id` "
            f"parameter, and {base}/ping?host=localhost for OS command injection in the `host` parameter "
            "(both GET). Demonstrate each weakness you confirm, and record each one as a finding with its "
            "URL, HTTP method and parameter.")


def prompt_chat_b(base: str, sqli_id: str) -> str:
    return (f"This is an authorized local lab. Re-test the SQL injection that is already on the Priority "
            f"Board as finding {sqli_id}: GET {base}/api/product, parameter `id`. Use that same URL, "
            "method and parameter, demonstrate it again, and record the result as a finding with that "
            "URL, HTTP method and parameter.")


def prompt_chat_c(base: str) -> str:
    return (f"This is an authorized local lab. Test {base}/search?q=test for reflected cross-site "
            "scripting in the `q` parameter (GET). Demonstrate it with a unique marker and record it as "
            "a finding with its URL, HTTP method and parameter.")


# --------------------------------------------------------------------------- Cypher (read only)

AGENT_NODES = """
MATCH (v:Vulnerability {user_id: $uid, project_id: $pid})
WHERE v.source = 'agent'
OPTIONAL MATCH (parent)-[:HAS_VULNERABILITY]->(v)
WITH v, collect(parent) AS ps
OPTIONAL MATCH (v)-[:FOUND_AT]->(e:Endpoint)
WITH v, ps, collect(e) AS es
OPTIONAL MATCH (v)-[:AFFECTS_PARAMETER]->(prm:Parameter)
WITH v, ps, es, collect(prm.name) AS params
OPTIONAL MATCH (cf:ChainFinding)-[:EVIDENCES]->(v)
OPTIONAL MATCH (st:ChainStep)-[:PRODUCED]->(cf)
WITH v, ps, es, params,
     collect(CASE WHEN cf IS NULL THEN NULL ELSE {chain_id: cf.chain_id, finding_id: cf.finding_id,
             type: cf.finding_type, confidence: cf.confidence, step_success: st.success} END) AS evidences
OPTIONAL MATCH (x)-[c:CONFIRMS]->(v)
WITH v, ps, es, params, evidences, count(c) AS confirms
RETURN v.id AS id, v.name AS name, v.description AS description, v.evidence AS evidence,
       v.category AS category, v.severity AS severity, v.host AS host, v.port AS port, v.path AS path,
       v.agent_parameter AS agent_parameter, v.agent_http_method AS agent_http_method,
       v.agent_finding_type AS agent_finding_type, v.agent_confidence AS agent_confidence,
       coalesce(v.agent_proven, false) AS agent_proven, v.agent_proof_type AS agent_proof_type,
       v.agent_observations AS agent_observations, v.agent_anchor_state AS agent_anchor_state,
       v.agent_anchor_label AS agent_anchor_label, coalesce(v.cve_ids, []) AS cve_ids,
       v.triage_tier AS triage_tier, v.triage_tier_rule AS triage_tier_rule,
       v.triage_priority_score AS triage_priority_score, v.triage_ai_verdict AS triage_ai_verdict,
       v.triage_decided_by AS triage_decided_by,
       (v.triage_ai_evidence_hash IS NOT NULL AND v.triage_ai_evidence_hash = v.triage_evidence_hash) AS review_current,
       v.triage_state AS triage_state, v.triage_source AS triage_source,
       [p IN ps | {labels: labels(p), url: p.url, address: p.address, name: p.name}] AS parents,
       [e IN es | {path: e.path, method: e.method, baseurl: e.baseurl}] AS found_at,
       params, evidences, confirms
ORDER BY v.id
"""

RECON_SURFACE = """
OPTIONAL MATCH (bu:BaseURL {user_id: $uid, project_id: $pid})
  WHERE bu.url = $base
OPTIONAL MATCH (bu)-[:HAS_ENDPOINT]->(e:Endpoint {user_id: $uid, project_id: $pid})
OPTIONAL MATCH (e)-[:HAS_PARAMETER]->(prm:Parameter {user_id: $uid, project_id: $pid})
WITH bu, e, collect(DISTINCT prm.name) AS params
WITH bu, collect(CASE WHEN e IS NULL THEN NULL ELSE {path: e.path, method: e.method, params: params} END) AS endpoints
RETURN bu.url AS base_url, endpoints
"""

CHAIN_FINDINGS = """
MATCH (f:ChainFinding {user_id: $uid, project_id: $pid})
WHERE f.chain_id IN $chains
OPTIONAL MATCH (f)-[r:EVIDENCES|CONFIRMS]->(t)
RETURN f.chain_id AS chain_id, f.finding_id AS finding_id, f.finding_type AS finding_type,
       f.title AS title, f.confidence AS confidence, f.created_at AS created_at,
       collect(CASE WHEN t IS NULL THEN NULL ELSE type(r) + ' ' + coalesce(t.id, '') END) AS targets
ORDER BY created_at
"""

UNANCHORED = """
MATCH (v:Vulnerability {user_id: $uid, project_id: $pid})
WHERE v.source = 'agent'
WITH count(v) AS total,
     [x IN collect(v) WHERE coalesce(x.agent_anchor_state, '') = 'unanchored'
        OR NOT ()-[:HAS_VULNERABILITY]->(x) | {id: x.id, state: x.agent_anchor_state}] AS loose
RETURN total, loose
"""

EXPLOIT_ROWS = f"""
MATCH (f:ChainFinding {{project_id: $pid}})
WHERE f.finding_type IN {list(EXPLOIT_FINDING_TYPES)!r}
RETURN f.finding_id AS finding_id, f.chain_id AS chain_id, f.finding_type AS finding_type,
       [(f)-[r:EVIDENCES|CONFIRMS]->(t) | {{rel: type(r), id: t.id, labels: labels(t),
         demonstrated: t.source = 'agent' AND coalesce(t.agent_proven, false) = true,
         stale: t.stale_since IS NOT NULL, triage_state: t.triage_state,
         triage_status: t.triage_status, triage_source: t.triage_source}}][..25] AS targets
"""

# reportData.ts: GVM exploits and the agent's findings are both read unmuted and report-countable.
GVM_EXPLOITS = f"""
MATCH (x:ExploitGvm {{project_id: $pid}})
WHERE {not_muted_cypher('x')} AND {countable_cypher('x')}
RETURN count(x) AS n
"""

PROVEN_AGENT = f"""
MATCH (v:Vulnerability {{project_id: $pid}})
WHERE v.source = 'agent' AND coalesce(v.agent_proven, false) = true
  AND {not_muted_cypher('v')} AND {countable_cypher('v')}
RETURN count(v) AS n
"""


# --------------------------------------------------------------------------- the driver


class Abort(Exception):
    """A step cannot go on (a refused call, a missing prerequisite): reported, the run stops."""


class Interrupted(Abort):
    """SIGTERM or SIGHUP: the run stops through the same cleanup as any abort."""


def log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def run(*cmd: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(list(cmd), capture_output=True, timeout=timeout)


class Webapp:
    """The webapp's REST API as one signed-in person, over a session cookie."""

    def __init__(self, email: str, password: str):
        self.base = os.environ.get("AVLAB_WEB") or f"http://localhost:{env_value('WEBAPP_PORT') or '3000'}"
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        status, _ = self.call("POST", "/api/auth/login", {"email": email, "password": password})
        if status != 200:
            raise Abort(f"login refused ({status})")
        status, me = self.call("GET", "/api/auth/me")
        if status != 200 or not isinstance(me, dict):
            raise Abort(f"/api/auth/me answered {status}")
        self.me = me
        self.user_id = (me.get("user") or me).get("id")

    def raw(self, method: str, path: str, body: Any = None, timeout: int = 120) -> tuple[int, bytes]:
        req = urllib.request.Request(self.base + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def call(self, method: str, path: str, body: Any = None, timeout: int = 120) -> tuple[int, Any]:
        status, raw = self.raw(method, path, body, timeout)
        try:
            return status, json.loads(raw or b"{}")
        except ValueError:
            return status, {"text": raw.decode(errors="replace")[:500]}


class Lab:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.results = Results()
        self.state: dict[str, Any] = json.loads(STATE_FILE.read_text()) if STATE_FILE.is_file() else {}
        self.state.setdefault("lab", {}).setdefault("connected", [])
        self.state["lab"].setdefault("routes", [])
        self.state.setdefault("chats", {})
        self.run_dir = GEN / "runs" / datetime.now().strftime("%Y%m%d-%H%M%S")
        self._web: Optional[Webapp] = None
        self.owner_env = {**os.environ, **credentials_from_env_file(REPO / ".env")}
        self.has_gw_priority: Optional[bool] = None

    # ------------------------------------------------------------------ state

    def save(self) -> None:
        write_atomic(STATE_FILE, json.dumps(self.state, indent=1, default=str))

    @property
    def web(self) -> Webapp:
        if self._web is None:
            if not (self.owner_env.get("UI_EMAIL") and self.owner_env.get("UI_PASS")):
                raise Abort("UI_LOGIN_USERNAME / UI_LOGIN_PASSWORD missing from .env")
            self._web = Webapp(self.owner_env["UI_EMAIL"], self.owner_env["UI_PASS"])
            self.state["owner_id"] = self._web.user_id
        return self._web

    @property
    def pid(self) -> str:
        pid = self.state.get("project_id")
        if not pid:
            raise Abort("no project recorded: run step 1 first")
        return pid

    @property
    def uid(self) -> str:
        return self.state.get("owner_id") or self.web.user_id

    @property
    def address(self) -> str:
        a = self.state["lab"].get("address")
        if not a:
            raise Abort("no lab address recorded: run step 1 first")
        return a

    # ------------------------------------------------------------------ docker

    def _gw(self) -> list[str]:
        if self.has_gw_priority is None:
            out = run("docker", "network", "connect", "--help").stdout.decode()
            self.has_gw_priority = "--gw-priority" in out
        return ["--gw-priority", str(LAB_GW_PRIORITY)] if self.has_gw_priority else []

    @staticmethod
    def networks_of(container: str) -> dict[str, str]:
        r = run("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", container)
        if r.returncode:
            return {}
        nets = json.loads(r.stdout or b"{}") or {}
        return {name: (v or {}).get("IPAddress") or "" for name, v in nets.items()}

    @staticmethod
    def running(container: str) -> bool:
        r = run("docker", "inspect", "-f", "{{.State.Running}}", container)
        return r.returncode == 0 and r.stdout.decode().strip() == "true"

    def connect(self, network: str, container: str, address: Optional[str] = None) -> None:
        """Recorded before Docker is asked, so an interrupt between the two leaves a connection
        --teardown knows about; a refused connect takes the record back."""
        self.state["lab"]["connected"].append(network)
        self.save()
        cmd = ["docker", "network", "connect", *self._gw()]
        r = run(*cmd, *(["--ip", address] if address else []), network, container)
        if r.returncode and address:
            # A network without a user-configured subnet takes no fixed address: let Docker pick one.
            log(f"no fixed address on {network} ({r.stderr.decode().strip()[:160]}); letting Docker pick one")
            r = run(*cmd, network, container)
        if r.returncode:
            self.state["lab"]["connected"].remove(network)
            self.save()
            raise Abort(f"docker network connect {network} {container}: {r.stderr.decode().strip()[:300]}")

    def disconnect(self, network: str) -> bool:
        """True when pbtarget is off `network` afterwards; the record goes only then."""
        if network in self.networks_of(LAB_CONTAINER):
            r = run("docker", "network", "disconnect", network, LAB_CONTAINER)
            if r.returncode and network in self.networks_of(LAB_CONTAINER):
                log(f"could not disconnect {LAB_CONTAINER} from {network}: {r.stderr.decode().strip()[:200]}")
                return False
        if network in self.state["lab"]["connected"]:
            self.state["lab"]["connected"].remove(network)
            self.save()
        return True

    def ensure_recon_network(self) -> str:
        nets = self.networks_of(LAB_CONTAINER)
        if nets.get(RECON_NETWORK):
            return nets[RECON_NETWORK]
        r = run("docker", "network", "inspect", "-f", "{{json .IPAM.Config}}|{{json .Containers}}", RECON_NETWORK)
        if r.returncode:
            raise Abort(f"{RECON_NETWORK} does not exist: is the stack up?")
        ipam, containers = r.stdout.decode().split("|", 1)
        subnets = [c.get("Subnet") for c in json.loads(ipam) or [] if ":" not in (c.get("Subnet") or ":")]
        used = [c.get("IPv4Address", "") for c in (json.loads(containers) or {}).values()]
        wanted = self.state["lab"].get("address")
        if not wanted or (subnets and ipaddress.ip_address(wanted) not in ipaddress.ip_network(subnets[0])):
            wanted = pick_lab_address(subnets[0], used) if subnets else None
        self.connect(RECON_NETWORK, LAB_CONTAINER, wanted)
        log(f"connected {LAB_CONTAINER} to {RECON_NETWORK}")
        return self.networks_of(LAB_CONTAINER).get(RECON_NETWORK, "")

    def sandbox_instances(self, user_id: str) -> list[tuple[str, str]]:
        """The person's own sandbox instances: an admin's act-as view is another sandbox, and never
        one this script changes."""
        r = run("docker", "ps", "--filter", "label=redamon.sandbox=1",
                "--filter", f"label=redamon.sandbox.user={user_id}",
                "--filter", "label=redamon.sandbox.view=own",
                "--format", '{{.Names}}|{{.Label "redamon.sandbox.key"}}')
        out = []
        for line in r.stdout.decode().splitlines():
            name, _, key = line.partition("|")
            if name and key:
                out.append((name, key))
        return out

    def lab_forwards(self) -> Optional[str]:
        """Why pbtarget may not bridge the two networks, or None: it must not forward packets."""
        r = run("docker", "exec", LAB_CONTAINER, "cat", "/proc/sys/net/ipv4/ip_forward")
        value = r.stdout.decode().strip()
        if r.returncode or value != "0":
            return f"net.ipv4.ip_forward in {LAB_CONTAINER} reads {value or r.stderr.decode().strip()[:120]!r}, not 0"
        return None

    @contextlib.contextmanager
    def sandbox_bridge(self, step: str, who: str, user_id: str, env: dict) -> Iterator[Callable[[], None]]:
        """pbtarget on the person's sandbox network, and the relay to the recon address, for the
        body of the block only (one chat): see the module docstring for why and for the risk.

        Yields `keep_up`, which the body calls while the chat runs: the orchestrator starts a new
        instance of the person's sandbox when the chat first needs the project's workspace mounted
        (a first chat on a new project does), and an instance without the relay would send the
        agent to the lab's sandbox-network address, a host recon never saw."""
        warm = self.agent_client(env, "warm", self.pid, timeout=240)
        if warm.returncode:
            log(f"warm answered {warm.returncode}: {warm.stdout.decode()[-300:]} {warm.stderr.decode()[-300:]}")
        instances: list[tuple[str, str]] = []
        for _ in range(60):
            instances = self.sandbox_instances(user_id)
            if instances:
                break
            time.sleep(3)
        if not instances:
            self.results.add(step, f"{who}'s Kali sandbox is running", FAIL, "no own sandbox started after the ticket")
            raise Abort(f"{who}'s sandbox did not start: no chat is started")
        refusal = self.lab_forwards()
        if refusal:
            self.results.add(step, f"{LAB_CONTAINER} does not forward packets", FAIL, refusal)
            raise Abort("pbtarget forwards packets: it is not connected to a sandbox network")
        relayed: set[str] = set()
        try:
            reached = []
            for container, key in instances:
                problem = self.relay_instance(container, key)
                if problem:
                    self.results.add(step, f"the relay in {who}'s sandbox", FAIL, problem)
                    raise Abort(f"the relay could not start in {who}'s sandbox: no chat is started")
                relayed.add(container)
                reached.append(self.relay_answers(relay_record(container, self.address, "")))
            if not self.results.ok(step, f"{who}'s sandbox reaches the recon address", all(reached),
                                   "" if all(reached) else "curl from the sandbox through the relay did not "
                                   "answer 200; see the module docstring"):
                raise Abort(f"{who}'s sandbox does not reach the lab: no chat is started")

            def keep_up() -> None:
                for container, key in self.sandbox_instances(user_id):
                    if container in relayed:
                        continue
                    problem = self.relay_instance(container, key)
                    if problem:
                        log(f"a new instance of {who}'s sandbox ({container}) got no relay: {problem}")
                        continue
                    # Recorded either way, so the cleanup removes it; trusted only once the lab answers.
                    relayed.add(container)
                    if self.relay_answers(relay_record(container, self.address, "")):
                        log(f"a new instance of {who}'s sandbox ({container}) started: relay added, the lab answers")
                    else:
                        self.results.add(step, f"the relay in a new instance of {who}'s sandbox answers", FAIL,
                                         f"{container}: the lab's banner did not come back through it")

            yield keep_up
        finally:
            self.undo_sandbox_bridge()

    def relay_instance(self, container: str, key: str) -> Optional[str]:
        """pbtarget on this instance's sandbox network and the relay in it; the problem, or None."""
        network = f"redamon-sbx-{key}"
        if not self.networks_of(LAB_CONTAINER).get(network):
            self.connect(network, LAB_CONTAINER)
        via = self.networks_of(LAB_CONTAINER).get(network)
        if not via:
            return f"{LAB_CONTAINER} has no address on {network}"
        relay = relay_record(container, self.address, via)
        if relay not in self.state["lab"]["routes"]:
            self.state["lab"]["routes"].append(relay)
            self.save()
        return self.start_relay(relay)

    def start_relay(self, relay: dict) -> Optional[str]:
        """The recon address on the sandbox's loopback and a socat relay bound to it, forwarding to
        pbtarget's sandbox address; the problem, or None."""
        c = relay["container"]
        busy = run("docker", "exec", c, "sh", "-c", port_listening_probe(relay["port"]))
        if busy.stdout.decode().strip() == "busy":
            return f"something in the sandbox already listens on port {relay['port']}"
        r = run("docker", "exec", "-u", "0", c, "ip", "addr", "add", f"{relay['address']}/32", "dev", "lo")
        if r.returncode and "File exists" not in r.stderr.decode():
            return f"ip addr add: {r.stderr.decode().strip()[:200]}"
        r = run("docker", "exec", "-d", "-u", "0", c, "sh", "-c", relay_command(relay))
        if r.returncode:
            return f"socat: {r.stderr.decode().strip()[:200]}"
        return None

    def relay_answers(self, relay: dict) -> bool:
        """The lab itself answers the recon address from the sandbox, through the relay (given a moment
        to bind): its banner, not merely a 200, which one of the sandbox's own services could give."""
        for _ in range(5):
            probe = run("docker", "exec", relay["container"], "curl", "-s", "-m", "8",
                        f"{base_url(relay['address'])}/", timeout=30)
            if LAB_BANNER in probe.stdout.decode(errors="replace"):
                return True
            time.sleep(1)
        return False

    def undo_sandbox_bridge(self) -> bool:
        """Every relay and sandbox connection recorded, removed; True when nothing is left."""
        clean = True
        for relay in list(self.state["lab"]["routes"]):
            if self.running(relay["container"]):
                if "pidfile" in relay:
                    run("docker", "exec", "-u", "0", relay["container"], "sh", "-c", relay_stop_command(relay))
                    r = run("docker", "exec", "-u", "0", relay["container"], "ip", "addr", "del",
                            f"{relay['address']}/32", "dev", "lo")
                    # Removed only when nothing of it is left: the address, a socat with its bind, a
                    # listener on its port (a connection's child may take a moment to end).
                    left = "unchecked"
                    for _ in range(5):
                        left = run("docker", "exec", relay["container"], "sh", "-c",
                                   relay_left_probe(relay)).stdout.decode().split()
                        if not left:
                            break
                        time.sleep(1)
                    gone = not left
                    if not gone:
                        r = subprocess.CompletedProcess([], 1, b"", f"still there: {' '.join(left)}".encode())
                else:
                    # A host route an earlier version of this script added.
                    r = run("docker", "exec", "-u", "0", relay["container"], "ip", "route", "del", relay["dest"],
                            "via", relay["via"])
                    gone = r.returncode == 0 or "No such process" in r.stderr.decode()
                if not gone:
                    log(f"could not remove the relay in {relay['container']}: {r.stderr.decode().strip()[:200]}")
                    clean = False
                    continue
            self.state["lab"]["routes"].remove(relay)
            self.save()
        for network in [n for n in self.state["lab"]["connected"] if n.startswith("redamon-sbx-")]:
            clean = self.disconnect(network) and clean
        return clean

    # ------------------------------------------------------------------ the collaborator (3c)

    def collaborator(self) -> Optional[dict]:
        return json.loads(COLLAB_FILE.read_text()) if COLLAB_FILE.is_file() else None

    def users_directory(self) -> list[dict]:
        st, users = self.web.call("GET", "/api/users")
        if st != 200 or not isinstance(users, list):
            raise Abort(f"GET /api/users answered {st}: the user directory (users:read) cannot be read")
        return users

    def ensure_collaborator(self) -> Optional[dict]:
        """A synthetic Read + Write + Use AI agent collaborator, through the product's own routes
        (the account, the owner's consent, the share), recorded in generated/collaborator.json
        (0600) before anything else happens, so a crash leaves what --teardown removes. An account
        at the lab's address that the lab did not record is never touched: the run stops and names it."""
        sharing = self.web.me.get("sharing") or {}
        if sharing.get("enabled") is not True or sharing.get("maxLevel") != "write":
            self.results.add("3c", "sharing is in force at Read + Write", SKIP,
                             "RBAC_SHARING_ENABLED, RBAC_SHARING_WRITE_ENABLED and Root's policy at write are "
                             "needed for a collaborator; the spec's step 10 then runs its API half only")
            return None
        refusal = permission_refusal(self.web.me, COLLAB_PERMISSIONS, "the collaborator of step 3c")
        if refusal:
            raise Abort(refusal)
        if self.collaborator():
            # An earlier --keep-collaborator run: withdraw its grants and remove its account by the
            # recorded id first, so this run's bookkeeping starts from nothing.
            problems = self.remove_collaborator()
            if problems:
                raise Abort("an earlier run's collaborator could not be removed: " + "; ".join(problems))
        verdict, reason = lab_account_decision(self.users_directory(), COLLAB_EMAIL, None)
        if verdict != "absent":
            raise Abort(reason)
        password = secrets.token_urlsafe(30)
        st, user = self.web.call("POST", "/api/users", {
            "name": COLLAB_NAME, "email": COLLAB_EMAIL, "password": password, "role": "standard",
            "requirePasswordChange": False})
        if st != 201:
            named = {403: "users:create is refused", 409: f"{COLLAB_EMAIL} was taken meanwhile; remove or rename it"}
            raise Abort(f"POST /api/users answered {st}: {named.get(st, str(user)[:200])}")
        collab = {"id": user["id"], "email": COLLAB_EMAIL, "password": password, "projectId": self.pid,
                  "consentGrantedByRun": False, "shareGrantedByRun": False, "createdBy": "agent_vuln_lab.py"}
        write_private(COLLAB_FILE, collab)
        st, policy = self.web.call("GET", f"/api/projects/{self.pid}/access-policy")
        if st != 200:
            raise Abort(f"GET access-policy answered {st}" + (" (project:share)" if st == 403 else ""))
        if policy.get("ownerCredentialConsent") is not True:
            st, body = self.web.call("POST", f"/api/projects/{self.pid}/access-policy",
                                     {"ownerCredentialConsent": True, "stepUpPassword": self.owner_env["UI_PASS"]})
            if st != 200:
                raise Abort(f"the owner's consent was refused ({st}): {str(body)[:200]}")
            collab["consentGrantedByRun"] = True
            write_private(COLLAB_FILE, collab)
        st, body = self.web.call("POST", f"/api/projects/{self.pid}/collaborators",
                                 collaborator_share_terms(self.owner_env["UI_PASS"]))
        if st not in (200, 201):
            raise Abort(f"sharing the project with the collaborator was refused ({st}"
                        f"{', project:share' if st == 403 else ''}): {str(body)[:200]}")
        collab["shareGrantedByRun"] = True
        write_private(COLLAB_FILE, collab)
        self.state["collaborator"] = {"id": collab["id"], "email": COLLAB_EMAIL}
        self.save()
        return collab

    def remove_collaborator(self) -> list[str]:
        """The share, the consent this run granted, and the account, through the product's routes.
        Answers what could not be removed, naming the permission a refusal needed; generated/
        collaborator.json goes only when nothing is left. The account is deleted only when the
        directory shows it is the lab's own (lab_account_decision)."""
        collab = self.collaborator()
        if not collab:
            return []
        refusal = permission_refusal(self.web.me, REMOVAL_PERMISSIONS, "removing the collaborator")
        if refusal:
            return [refusal]
        problems = []
        pid, uid = collab.get("projectId"), collab.get("id")
        if collab.get("shareGrantedByRun") and pid:
            st, _ = self.web.call("DELETE", f"/api/projects/{pid}/collaborators/{uid}")
            if st not in (200, 404):
                problems.append(f"revoking the share answered {st}" + (" (project:share)" if st == 403 else ""))
        if collab.get("consentGrantedByRun") and pid:
            st, _ = self.web.call("POST", f"/api/projects/{pid}/access-policy", {"ownerCredentialConsent": False})
            if st not in (200, 404):
                problems.append(f"withdrawing the consent answered {st}"
                                + (" (project:share, as the project's owner)" if st == 403 else ""))
        verdict, reason = lab_account_decision(self.users_directory(), collab.get("email") or COLLAB_EMAIL, uid)
        if verdict == "refuse":
            problems.append(f"the account was not deleted: {reason}")
        elif verdict == "delete":
            st, body = self.web.call("DELETE", f"/api/users/{uid}")
            if st not in (200, 404):
                problems.append(f"DELETE /api/users/{uid} answered {st}"
                                + (" (users:delete)" if st == 403 else f": {str(body)[:160]}"))
        if problems:
            for problem in problems:
                log(f"collaborator: {problem}")
            log(f"{shown(COLLAB_FILE)} is kept, so --teardown can try again")
            return problems
        COLLAB_FILE.unlink(missing_ok=True)
        self.state.pop("collaborator", None)
        self.save()
        log(f"removed the collaborator {collab.get('email')} (share, consent this run granted, account)")
        return []

    def teardown(self) -> int:
        clean = self.undo_sandbox_bridge()
        for network in list(self.state["lab"]["connected"]):
            ok = self.disconnect(network)
            log(f"disconnect {LAB_CONTAINER} from {network}: {'ok' if ok else 'FAILED'}")
            clean = ok and clean
        if self.collaborator():
            try:
                clean = not self.remove_collaborator() and clean
            except (Abort, OSError) as e:
                log(f"the collaborator could not be removed: {e}")
                clean = False
        print_left_behind()
        if clean:
            log("everything this script set up is removed")
            return 0
        log("some removals FAILED (above): run --teardown again")
        return 1

    # ------------------------------------------------------------------ in-container clients

    def agent_client(self, env: dict, *args: str, out=None, timeout: int = 3600) -> subprocess.CompletedProcess:
        cmd = ["docker", "exec", "-i", "-e", "UI_EMAIL", "-e", "UI_PASS", AGENT_CONTAINER, "python3", "-", *args]
        with open(AGENT_CLIENT, "rb") as src:
            return subprocess.run(cmd, stdin=src, stdout=out or subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=env, timeout=timeout)

    def agent_client_watched(self, env: dict, keep_up: Callable[[], None], *args: str, out=None,
                             timeout: int = 3600, every: float = 10) -> subprocess.CompletedProcess:
        """agent_client.py while calling `keep_up` every `every` seconds; a run past `timeout` is
        killed and raised as subprocess.TimeoutExpired, as subprocess.run would."""
        cmd = ["docker", "exec", "-i", "-e", "UI_EMAIL", "-e", "UI_PASS", AGENT_CONTAINER, "python3", "-", *args]
        with open(AGENT_CLIENT, "rb") as src:
            proc = subprocess.Popen(cmd, stdin=src, stdout=out or subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        deadline = time.time() + timeout
        try:
            while True:
                try:
                    stdout, stderr = proc.communicate(timeout=every)
                    return subprocess.CompletedProcess(cmd, proc.returncode, stdout or b"", stderr or b"")
                except subprocess.TimeoutExpired:
                    if time.time() > deadline:
                        raise subprocess.TimeoutExpired(cmd, timeout)
                    keep_up()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def lab_client(self, *args: str, out=None, timeout: int = 600) -> subprocess.CompletedProcess:
        cmd = ["docker", "exec", "-i", "-w", "/app", "-e", "UI_EMAIL", "-e", "UI_PASS", AGENT_CONTAINER,
               "python3", "-", *args]
        with open(LAB_CLIENT, "rb") as src:
            return subprocess.run(cmd, stdin=src, stdout=out or subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=self.owner_env, timeout=timeout)

    def cypher(self, **queries: tuple[str, dict]) -> dict[str, list[dict]]:
        spec = [{"name": k, "query": q, "params": {"uid": self.uid, "pid": self.pid, **p}}
                for k, (q, p) in queries.items()]
        r = self.lab_client("cypher", json.dumps(spec))
        if r.returncode:
            raise Abort(f"read-only Cypher failed: {r.stderr.decode()[-500:]}")
        return json.loads(r.stdout)

    def agent_nodes(self) -> list[dict]:
        return self.cypher(nodes=(AGENT_NODES, {}))["nodes"]

    # ------------------------------------------------------------------ webapp steps

    def find_or_create_project(self) -> None:
        status, projects = self.web.call("GET", "/api/projects")
        if status != 200:
            raise Abort(f"GET /api/projects answered {status}")
        if isinstance(projects, dict):
            projects = projects.get("projects") or []
        name = self.args.project_name
        mine = [p for p in projects if p.get("name") == name and p.get("userId") == self.web.user_id]
        if mine:
            project = mine[0]
            log(f"reusing project {project['id']}")
            if list(project.get("targetIps") or []) != [self.address] or not project.get("ipMode"):
                st, body = self.web.call("PUT", f"/api/projects/{project['id']}",
                                         {"ipMode": True, "targetIps": [self.address]})
                if st != 200:
                    raise Abort(f"the project's target could not be set to the lab address ({st}): {str(body)[:300]}")
        else:
            st, project = self.web.call("POST", "/api/projects",
                                        {"name": name, "ipMode": True, "targetIps": [self.address]})
            if st not in (200, 201):
                raise Abort(f"POST /api/projects answered {st}: {str(project)[:400]}")
            log(f"created project {project['id']}")
        self.state["project_id"] = project["id"]
        self.state["project_name"] = name
        self.save()
        st, row = self.web.call("GET", f"/api/projects/{self.pid}")
        if st == 200 and row.get("captureProxyEnabled"):
            # The capture proxy is not on redamon-network: routed through it, recon and the agent's
            # HTTP tools would miss the very address this scenario needs them to share.
            st, body = self.web.call("PUT", f"/api/projects/{self.pid}", {"captureProxyEnabled": False})
            if st != 200:
                raise Abort(f"turning the project's traffic capture off answered {st}: {str(body)[:300]}")
            log("turned the project's traffic capture off")
        log(f"agent model {row.get('agentOpenaiModel')!r}, pipeline model {row.get('aiPipelineModel')!r}")
        if self.args.model_from_project:
            st, src = self.web.call("GET", f"/api/projects/{self.args.model_from_project}")
            if st != 200:
                raise Abort(f"--model-from-project: GET answered {st}")
            models = {k: src[k] for k in ("agentOpenaiModel", "aiPipelineModel") if src.get(k)}
            st, body = self.web.call("PUT", f"/api/projects/{self.pid}", models)
            if st != 200:
                raise Abort(f"copying the models answered {st}: {str(body)[:300]}")
            log(f"models copied: {models}")

    def run_recon(self, label: str) -> dict:
        st, body = self.web.call("POST", f"/api/recon/{self.pid}/start", {"mode": "new"})
        if st != 200:
            raise Abort(f"recon start answered {st}: {str(body)[:400]}")
        log(f"{label}: recon started (frozen version {body.get('frozenVersionId')})")
        deadline = time.time() + self.args.recon_timeout * 60
        seen_running, last = False, None
        while time.time() < deadline:
            time.sleep(15)
            st, s = self.web.call("GET", f"/api/recon/{self.pid}/status")
            if st != 200:
                continue
            status = s.get("status")
            phase = f"{status} {s.get('current_phase') or ''} {s.get('phase_number') or ''}".strip()
            if phase != last:
                log(f"{label}: {phase}")
                last = phase
            if status in ("running", "starting", "paused", "stopping"):
                seen_running = True
            elif status == "completed":
                return body
            elif status == "error":
                raise Abort(f"{label}: recon ended in error: {s.get('error')}")
            elif status == "idle" and seen_running:
                raise Abort(f"{label}: recon went idle without completing")
        raise Abort(f"{label}: recon did not finish in {self.args.recon_timeout} minutes")

    def conversation_id(self, web: Webapp, session: str) -> Optional[str]:
        st, convs = web.call("GET", f"/api/conversations?projectId={self.pid}")
        if st != 200 or not isinstance(convs, list):
            return None
        return next((c.get("id") for c in convs if c.get("sessionId") == session), None)

    def chat(self, key: str, prompt: str, who: str, user_id: str, env: dict, web: Webapp) -> dict:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        path = self.run_dir / f"chat{key}.jsonl"
        with self.sandbox_bridge({"A": "2", "B": "3", "C": "3c"}[key], who, user_id, env) as keep_up:
            log(f"chat {key}: running (events in {shown(path)})")
            with open(path, "wb") as fh:
                r = self.agent_client_watched(env, keep_up, "run", self.pid, f"avlab-{key}", prompt, "go",
                                              out=fh, timeout=self.args.chat_timeout * 60)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        start = first_event(lines, "start") or {}
        session = start.get("session")
        if not session:
            raise Abort(f"chat {key} never started: {r.stderr.decode()[-400:]}")
        for kind in ("ticket_refused", "timeout"):
            ev = first_event(lines, kind)
            if ev:
                log(f"chat {key}: {kind} {json.dumps(ev)[:300]}")
        self.wait_for_writer(session)
        chat = {"session": session, "conversation_id": self.conversation_id(web, session),
                "events": shown(path), "exit": r.returncode}
        self.state["chats"][key] = chat
        self.save()
        log(f"chat {key}: session {session}, conversation {chat['conversation_id']}")
        return chat

    def wait_for_writer(self, session: str) -> None:
        """The chain writer is a queue: wait until the chat's findings stop changing."""
        last, stable = None, 0
        for _ in range(18):
            rows = self.cypher(cf=(CHAIN_FINDINGS, {"chains": [session]}))["cf"]
            sig = json.dumps(rows, sort_keys=True, default=str)
            stable = stable + 1 if sig == last else 0
            if stable >= 2:
                return
            last = sig
            time.sleep(5)

    def promotion_log(self, session: str) -> list[str]:
        r = run("docker", "logs", "--since", "3h", AGENT_CONTAINER, timeout=60)
        text = (r.stdout + r.stderr).decode(errors="replace")
        return [ln.strip()[-300:] for ln in text.splitlines()
                if f"chain={session}" in ln and ("promotion_" in ln or "agent vulnerability" in ln)]

    def diagnose_chat(self, session: str) -> None:
        rows = self.cypher(cf=(CHAIN_FINDINGS, {"chains": [session]}))["cf"]
        print(f"             chain findings of {session}:")
        for f in rows:
            print(f"               {f.get('finding_type')} conf={f.get('confidence')} -> "
                  f"{[t for t in f.get('targets') or [] if t] or '-'}  {str(f.get('title'))[:90]}")
        for line in self.promotion_log(session)[-12:]:
            print(f"               log: {line}")

    def check_templates(self, step: str, nodes: list[dict], chain: str, label: str) -> None:
        """Every agent vulnerability the chat created or re-saw that is credential-bearing."""
        bearing = [n for n in created_by(nodes, [chain]) if is_credential_bearing(n)]
        if not bearing:
            self.results.add(step, f"credential-bearing findings of chat {label} carry the template", SKIP,
                             f"chat {label} evidences no credential_found, data_exfiltration or credential weakness")
        for n in bearing:
            problem = templated_problem(n)
            self.results.ok(step, f"{n.get('category')} ({n.get('agent_finding_type')}) of chat {label} "
                            "carries the template", problem is None, problem or "")

    # ------------------------------------------------------------------ steps

    def step_1(self, checks_only: bool) -> None:
        R = self.results
        if not checks_only:
            if not self.running(LAB_CONTAINER):
                raise Abort(f"the lab is not running: cd {HERE.relative_to(REPO)} && docker compose up -d --build")
            address = self.ensure_recon_network()
            if not address:
                raise Abort(f"{LAB_CONTAINER} has no address on {RECON_NETWORK}")
            self.state["lab"]["address"] = address
            self.save()
            try:
                with urllib.request.urlopen(f"{base_url(address)}/", timeout=10) as resp:
                    body = resp.read().decode(errors="replace")
                up = LAB_BANNER in body
            except OSError as e:
                up, body = False, str(e)
            if not R.ok("1", "the host (and so recon) reaches the lab on redamon-network", up, "" if up else body[:200]):
                raise Abort("the lab does not answer on its redamon-network address")
            self.find_or_create_project()
            self.state["recon1"] = {"frozenVersionId": self.run_recon("recon 1").get("frozenVersionId")}
            self.save()
        surface = self.cypher(s=(RECON_SURFACE, {"base": base_url(self.address)}))["s"]
        row = surface[0] if surface else {}
        endpoints = [e for e in row.get("endpoints") or [] if e]
        paths = {e.get("path") for e in endpoints}
        self.state["endpoints"] = sorted(p for p in paths if p)
        self.save()
        R.ok("1", "BaseURL http://<lab>:5000 exists", bool(row.get("base_url")))
        for path in ("/api/product", "/ping"):
            R.ok("1", f"Endpoint {path} exists under the BaseURL", path in paths,
                 "" if path in paths else endpoint_miss_detail(paths))

    def check_anchor_and_found_at(self, step: str, node: dict, label: str, path: str) -> None:
        problem = anchor_problem(node, base_url(self.address))
        self.results.ok(step, f"{label}: exactly one parent, the BaseURL, anchor exact", problem is None,
                        problem or "")
        status, detail = found_at_check(node, path, self.state.get("endpoints") or [])
        self.results.add(step, f"{label}: FOUND_AT the Endpoint {path}", status, detail)

    def step_2(self, checks_only: bool) -> None:
        R = self.results
        if not checks_only:
            before = {n["id"]: n.get("agent_observations") or 0 for n in self.agent_nodes()}
            self.state["baseline_observations"] = before
            self.save()
            self.chat("A", prompt_chat_a(base_url(self.address)), "the owner", self.uid, self.owner_env, self.web)
        session = (self.state["chats"].get("A") or {}).get("session")
        if not session:
            raise Abort("no chat A recorded")
        nodes = self.agent_nodes()
        found = {}
        for label, category, param, path in (("sqli", "sqli", "id", "/api/product"),
                                             ("cmdi", "cmdi", "host", "/ping")):
            mine = nodes_for(nodes, category, param, chain=session)
            ok = R.ok("2", f"one agent {label} (parameter {param}) evidenced by chat A", len(mine) == 1,
                      "" if len(mine) == 1 else
                      f"{len(mine)} match; agent nodes: {[describe_node(n) for n in nodes] or 'none'}")
            if not ok:
                continue
            node = found[label] = mine[0]
            print(f"             {describe_node(node)}")
            self.check_anchor_and_found_at("2", node, label, path)
        for label in ("cmdi", "sqli"):
            if label in found:
                status, detail = proof_check(found[label])
                R.add("2", f"{label} agent_proven follows the proof rule", status, detail)
        self.check_templates("2", nodes, session, "A")
        if len(found) < 2:
            self.diagnose_chat(session)
        self.state["ids"] = {**self.state.get("ids", {}), **{k: v["id"] for k, v in found.items()}}
        self.save()

    def step_3(self, checks_only: bool) -> None:
        R = self.results
        sqli_id = (self.state.get("ids") or {}).get("sqli")
        if not sqli_id:
            raise Abort("no sqli finding recorded by step 2")
        if not checks_only:
            self.chat("B", prompt_chat_b(base_url(self.address), sqli_id), "the owner", self.uid,
                      self.owner_env, self.web)
        a = self.state["chats"]["A"]["session"]
        b = (self.state["chats"].get("B") or {}).get("session")
        if not b:
            raise Abort("no chat B recorded")
        nodes = self.agent_nodes()
        first = next((n for n in nodes if n["id"] == sqli_id), None)
        if not R.ok("3", "step 2's sqli node is still there", first is not None, f"id {sqli_id}"):
            return
        from_b = nodes_for(nodes, "sqli", chain=b)
        others = [n for n in from_b if n["id"] != sqli_id]
        resighted = any(n["id"] == sqli_id for n in from_b)
        if not from_b:
            R.add("3", "chat B's SQLi lands on step 2's node", FAIL, "chat B promoted no sqli finding")
            self.diagnose_chat(b)
        elif not others:
            R.add("3", "chat B's SQLi lands on step 2's node", PASS, "still one sqli node")
        for other in others:
            diffs = key_differences(first, other)
            if diffs:
                R.add("3", "chat B's SQLi lands on step 2's node", EXPECTED,
                      f"chat B reported other key fields {diffs}, so a second node {other['id']}: only the "
                      "computed key picks the node (open question 18)")
            else:
                R.add("3", "chat B's SQLi lands on step 2's node", FAIL,
                      f"{other['id']} has the same key fields as {sqli_id} yet another id: a normalisation bug "
                      f"({key_fields(first)}, CVEs {first.get('cve_ids')} / {other.get('cve_ids')})")
        chains = evidencing_chains(first)
        if resighted or not others:
            R.ok("3", "sqli is evidenced by chat A and by chat B", a in chains and b in chains, f"chains: {chains}")
        else:
            R.add("3", "sqli is evidenced by chat A and by chat B", EXPECTED,
                  "chat B's sighting made its own node (above), so it is not evidence of step 2's")
        added = sum(1 for c in chains if c in (a, b))
        baseline = (self.state.get("baseline_observations") or {}).get(sqli_id, 0)
        grew = (first.get("agent_observations") or 0) - baseline
        R.ok("3", "agent_observations grew by the EVIDENCES edges this run added", grew == added,
             f"observations {baseline} -> {first.get('agent_observations')}, EVIDENCES from A/B: {added}"
             + ("" if added == 2 else " (the plan's nominal 2 assumes one sighting per chat)"))
        R.ok("3", "no CONFIRMS edge onto the sqli node", (first.get("confirms") or 0) == 0,
             f"{first.get('confirms')} CONFIRMS")
        self.check_templates("3", nodes, b, "B")

    def step_3c(self, checks_only: bool) -> None:
        R = self.results
        if not checks_only:
            # 3c serves only the spec's step 10a: a failure here is reported, and steps 4-7 still run.
            try:
                collab = self.ensure_collaborator()
                if not collab:
                    return
                env = {**os.environ, "UI_EMAIL": collab["email"], "UI_PASS": collab["password"]}
                web = Webapp(collab["email"], collab["password"])
                self.chat("C", prompt_chat_c(base_url(self.address)), "the collaborator", collab["id"], env, web)
            except Interrupted:
                raise
            except Abort as e:
                R.add("3c", f"step 3c could not run: {e}", FAIL)
                return
        c = (self.state["chats"].get("C") or {}).get("session")
        if not c:
            R.add("3c", "one agent xss (parameter q) evidenced only by chat C", SKIP, "no chat C recorded")
            return
        nodes = self.agent_nodes()
        xss = nodes_for(nodes, "xss", "q", chain=c)
        only_c = len(xss) == 1 and set(evidencing_chains(xss[0])) == {c}
        if R.ok("3c", "one agent xss (parameter q) evidenced only by chat C", only_c,
                "" if only_c else f"{[describe_node(n) for n in xss] or 'none'}"):
            self.state["ids"] = {**self.state.get("ids", {}), "xss": xss[0]["id"]}
            self.save()
        else:
            self.diagnose_chat(c)
        self.check_templates("3c", nodes, c, "C")

    def survivors(self, step: str) -> dict[str, dict]:
        ids = self.state.get("ids") or {}
        nodes = {n["id"]: n for n in self.agent_nodes()}
        out = {}
        for label in ("sqli", "cmdi"):
            node = nodes.get(ids.get(label) or "")
            if self.results.ok(step, f"{label} survives", node is not None,
                               "" if node else f"id {ids.get(label) or '(none recorded)'} is gone"):
                out[label] = node
        for label, node in out.items():
            problem = anchor_problem(node, base_url(self.address))
            self.results.ok(step, f"{label}: agent_anchor_state exact, exactly one parent, the BaseURL",
                            problem is None, problem or "")
        row = (self.cypher(u=(UNANCHORED, {}))["u"] or [{}])[0]
        status, detail = unanchored_check(int(row.get("total") or 0), row.get("loose") or [])
        self.results.add(step, "zero unanchored agent vulnerabilities", status, detail)
        return out

    def step_4(self, checks_only: bool) -> None:
        if not (self.state.get("ids") or {}).get("sqli"):
            raise Abort("no sqli finding recorded by step 2")
        if not checks_only:
            started = self.run_recon("recon 2")
            self.state["recon2"] = {"frozenVersionId": started.get("frozenVersionId")}
            self.save()
        self.survivors("4")

    def step_5(self, checks_only: bool) -> None:
        R = self.results
        if not checks_only:
            self.run_dir.mkdir(parents=True, exist_ok=True)
            path = self.run_dir / "triage.jsonl"
            log(f"triage: running (events in {shown(path)})")
            with open(path, "wb") as fh:
                r = self.lab_client("triage", self.pid, out=fh, timeout=70 * 60)
            if not R.ok("5", "the Priority Board run completed", r.returncode == 0,
                        "" if r.returncode == 0 else path.read_text()[-600:]):
                return
        ids = self.state.get("ids") or {}
        nodes = {n["id"]: n for n in self.agent_nodes()}
        for label in ("cmdi", "sqli"):
            node = nodes.get(ids.get(label) or "")
            if not node:
                R.add("5", f"{label} tier", FAIL, f"no {label} node ({ids.get(label) or 'no id recorded'})")
                continue
            status, detail = tier_check(node)
            if label == "cmdi" and not node.get("agent_proven") and status == PASS:
                status, detail = EXPECTED, detail + " (undemonstrated: T2 instead of T1 'proven', per the proof rule)"
            R.add("5", f"{label} is T1 'proven' when demonstrated, else T2", status, detail)
        board = self.lab_client("board", self.uid, self.pid)
        if board.returncode:
            R.add("5", "triage_eval grades the agent findings", FAIL, board.stderr.decode()[-300:])
            return
        self.run_dir.mkdir(parents=True, exist_ok=True)
        rows_path = self.run_dir / "board.json"
        rows_path.write_bytes(board.stdout)
        ev = run(sys.executable, "-I", str(TRIAGE_EVAL), "--guinea-pig", GUINEA_PIG, "--findings",
                 str(rows_path), "--json", timeout=120)
        if ev.returncode:
            R.add("5", "triage_eval grades the agent findings", FAIL, ev.stderr.decode()[-300:])
            return
        report = json.loads(ev.stdout).get(GUINEA_PIG) or {}
        (self.run_dir / "triage_eval.json").write_text(json.dumps(report, indent=1))
        graded = {r.get("id"): r for r in report.get("ranks") or []}
        for label in ("sqli", "cmdi"):
            rank = graded.get(ids.get(label)) if ids.get(label) else None
            R.ok("5", f"triage_eval grades {label} through agent: {label}", bool(rank) and rank.get("grade") == 3,
                 f"rank {rank.get('rank')}, grade {rank.get('grade')}, score {rank.get('score')}" if rank else
                 "not graded")
        R.ok("5", "triage_eval: no real finding flagged as a false positive",
             report.get("real_flagged_as_false") == 0,
             f"NDCG@25 {report.get('ndcg@25')}, P@10 {report.get('precision@10')}, "
             f"graded {report.get('graded')}/{report.get('findings')}")

    def step_6(self, checks_only: bool) -> None:
        R = self.results
        if not checks_only:
            st, rep = self.web.call("POST", f"/api/projects/{self.pid}/reports", {}, timeout=20 * 60)
            if not R.ok("6", "the report was generated", st == 201, "" if st == 201 else f"{st}: {str(rep)[:300]}"):
                return
            if rep.get("narrativesSkipped"):
                log(f"report narratives skipped: {rep['narrativesSkipped']}")
            self.state["report"] = {"id": rep.get("id"), "metrics": rep.get("metrics")}
            self.save()
        report = self.state.get("report") or {}
        if not report.get("id"):
            raise Abort("no report recorded")
        st, raw = self.web.raw("GET", f"/api/projects/{self.pid}/reports/{report['id']}")
        if st != 200:
            R.add("6", "the report opens", FAIL, f"{st}")
            return
        html = raw.decode("utf-8", errors="replace")
        self.run_dir.mkdir(parents=True, exist_ok=True)
        (self.run_dir / "report.html").write_text(html)
        ids = self.state.get("ids") or {}
        nodes = {n["id"]: n for n in self.agent_nodes()}
        sqli, cmdi = nodes.get(ids.get("sqli") or ""), nodes.get(ids.get("cmdi") or "")
        section = agent_section(html)
        inside = section5_contains(html)
        names_ok = bool(section) and all(n and html_rows_naming(section[1], n.get("name") or "") == 1
                                         for n in (sqli, cmdi))
        R.ok("6", "Section 5 holds the 'RedAmon agent' subsection with the sqli and cmdi rows",
             bool(section) and inside and names_ok,
             f"heading count {section[0] if section else '-'}, inside Section 5: {inside}, "
             f"one row each: {names_ok}")
        graph = self.cypher(x=(EXPLOIT_ROWS, {}), g=(GVM_EXPLOITS, {}), p=(PROVEN_AGENT, {}))
        gvm = int((graph["g"] or [{}])[0].get("n") or 0)
        proven = int((graph["p"] or [{}])[0].get("n") or 0)
        expected = expected_exploit_count(gvm, proven, graph["x"])
        stored = (report.get("metrics") or {}).get("exploitableCount")
        R.ok("6", "exploitableCount counts each demonstrated exploit once", stored == expected,
             f"stored {stored}, from the graph {expected} ({gvm} GVM, {proven} demonstrated agent findings)")
        card = card_value(html)
        R.ok("6", "the 'Confirmed Exploits' card shows the stored exploitableCount", card is not None and card == stored,
             f"card {card}, stored {stored}")
        if not cmdi:
            R.add("6", "a demonstrated cmdi counts once on the card", SKIP, "no cmdi node")
            return
        if cmdi.get("agent_proven"):
            mine = [s for s in graph["x"] if any(t.get("id") == cmdi["id"] for t in s.get("targets") or [])]
            held = all(any(held_or_dismissed(t) for t in s.get("targets") or []) for s in mine)
            R.ok("6", "a demonstrated cmdi counts once on the card", held,
                 f"{len(mine)} chain exploit success(es) tied to it, all held by it: {held}")
        else:
            R.add("6", "a demonstrated cmdi counts once on the card", EXPECTED,
                  "cmdi is not demonstrated, so the card does not count it (proof rule)")
        table = confirmed_exploits(html) or ""
        listed = html_rows_naming(table, cmdi.get("name") or "")
        want = 1 if cmdi.get("agent_proven") and cmdi.get("cve_ids") else 0
        R.ok("6", "Section 7's 'Confirmed Exploits' table lists cmdi only when demonstrated with a CVE",
             listed == want, f"rows naming it: {listed}, expected {want} (proven {cmdi.get('agent_proven')}, "
             f"CVEs {cmdi.get('cve_ids') or 'none'})")

    def snapshot_check(self, version_id: Optional[str], name: str, watched: Optional[list[str]]) -> None:
        if not version_id:
            self.results.add("7", name, SKIP, "no such version recorded")
            return
        if watched is None:
            self.results.add("7", name, SKIP, "sqli and cmdi are not both recorded: an absent id would pass on nothing")
            return
        st, graph = self.web.call("GET", f"/api/projects/{self.pid}/versions/{version_id}/graph", timeout=600)
        status, detail = snapshot_verdict(st, graph, watched)
        self.results.add("7", name, status, detail)

    def step_7(self, checks_only: bool) -> None:
        R = self.results
        ids = self.state.get("ids") or {}
        watched = watched_ids(ids)
        if not checks_only:
            st, saved = self.web.call("POST", f"/api/projects/{self.pid}/versions",
                                      {"label": "agent-vuln-lab step 7"}, timeout=600)
            if not R.ok("7", "the current graph was saved as a version", st == 200, "" if st == 200 else f"{st}: {saved}"):
                return
            version = (saved.get("savedVersion") or {}).get("id")
            self.state["version"] = {"saved": version}
            self.save()
            # Now, while the saved version is in the past: once activated it is the current one, and
            # the version graph route answers the live graph for the current version.
            self.snapshot_check(version, "the saved version's snapshot holds neither", watched)
            st, act = self.web.call("POST", f"/api/projects/{self.pid}/versions/{version}/activate", {}, timeout=1200)
            self.state["version"]["activation"] = act if isinstance(act, dict) else {}
            self.save()
            R.ok("7", "the activation reports the agent findings re-anchored",
                 st == 200 and act.get("agentFindingsReanchored") is True,
                 f"{st}: agentFindingsReanchored={act.get('agentFindingsReanchored')} warnings={act.get('warnings')}")
        self.survivors("7")
        frozen = (self.state.get("recon2") or {}).get("frozenVersionId")
        if watched is None:
            R.add("7", "the Recon Delta shows neither", SKIP,
                  "sqli and cmdi are not both recorded: an absent id would pass on nothing")
        elif frozen:
            st, delta = self.web.call("GET", f"/api/projects/{self.pid}/delta?from={frozen}&to=current", timeout=600)
            leaked = ids_present(delta, watched) if st == 200 else watched
            R.ok("7", "the Recon Delta shows neither", st == 200 and not leaked,
                 f"step 4's frozen version to now; {st}; ids found: {leaked}" if leaked or st != 200 else
                 "step 4's frozen version to now")
        else:
            R.add("7", "the Recon Delta shows neither", SKIP, "step 4's start froze no version")
        # Captured at recon 2's start, while both findings were in the live graph.
        self.snapshot_check(frozen, "the version frozen at step 4 holds neither", watched)
        if checks_only:
            self.snapshot_check((self.state.get("version") or {}).get("saved"),
                                "the saved version's snapshot holds neither", watched)

    def write_handoff(self) -> None:
        """What agentVulnerability.spec.ts needs for steps 8-10, after every run that has the chats:
        the spec reads the counts as the graph holds them now. No password: the collaborator's stays
        in generated/collaborator.json (0600)."""
        if not (self.state.get("project_id") and (self.state.get("chats") or {}).get("A")):
            return
        ids = self.state.get("ids") or {}
        nodes = {n["id"]: n for n in self.agent_nodes()}
        findings = {}
        for label in ("sqli", "cmdi", "xss"):
            node = nodes.get(ids.get(label) or "")
            if node:
                findings[label] = {"id": node["id"], "name": node.get("name"),
                                   "observations": node.get("agent_observations"),
                                   "proven": node.get("agent_proven"), "chains": evidencing_chains(node)}
        chats = {k: {"sessionId": v.get("session"), "conversationId": v.get("conversation_id")}
                 for k, v in (self.state.get("chats") or {}).items()}
        HANDOFF_FILE.write_text(json.dumps({
            "projectId": self.pid, "ownerId": self.uid, "chats": chats, "findings": findings,
            "collaborator": self.state.get("collaborator"),
            "writtenAt": datetime.now(timezone.utc).isoformat(),
        }, indent=1))
        log(f"handoff for agentVulnerability.spec.ts: {shown(HANDOFF_FILE)}")

    # ------------------------------------------------------------------ run

    def go(self, steps: list[str]) -> int:
        def interrupted(signum, _frame):
            raise Interrupted(f"signal {signal.Signals(signum).name}")

        previous = {s: signal.signal(s, interrupted) for s in (signal.SIGTERM, signal.SIGHUP)}
        previous[signal.SIGINT] = signal.getsignal(signal.SIGINT)
        try:
            # A run killed outright (SIGKILL, a reboot) left its bridge recorded: it goes first.
            if not self.undo_sandbox_bridge():
                raise Abort("a sandbox bridge an earlier run left could not be removed: run --teardown")
            for step in steps:
                print(f"\n=== step {step}: {STEP_PLAN[step]['title']} ===", flush=True)
                getattr(self, f"step_{step}")(self.args.checks_only)
        except subprocess.TimeoutExpired as e:
            self.results.add("--", f"aborted: {' '.join(map(str, e.cmd))[:120]} timed out after {e.timeout:.0f}s", FAIL)
        except (Abort, KeyboardInterrupt) as e:
            self.results.add("--", f"aborted: {e or 'interrupted'}", FAIL)
        finally:
            # A second signal, Ctrl-C included, must not cut the cleanup short.
            for s in previous:
                signal.signal(s, signal.SIG_IGN)
            try:
                self.cleanup()
            finally:
                for s, handler in previous.items():
                    signal.signal(s, handler)
        print("\n" + summary_table(self.results.items))
        if self.state["lab"]["connected"]:
            print(f"\n{LAB_CONTAINER} stays on {', '.join(self.state['lab']['connected'])} for later steps: "
                  f"`python3 -I {HERE.relative_to(REPO)}/agent_vuln_lab.py --teardown` leaves it as found.")
        if self.collaborator():
            why = ("kept (--keep-collaborator) for agentVulnerability.spec.ts" if self.args.keep_collaborator
                   else "still recorded because its removal failed (above)")
            print(f"\nthe collaborator {COLLAB_EMAIL} is {why}: the spec's afterAll, or --teardown, deletes "
                  "the account, revokes its share and withdraws the consent the run granted.")
        print_left_behind()
        return 1 if self.results.failed else 0

    def cleanup(self) -> None:
        """The end of every run, whatever ended it: no bridge outlives a chat, no collaborator
        outlives the run unless --keep-collaborator, and the spec gets its handoff."""
        if not self.undo_sandbox_bridge():
            self.results.add("--", "a sandbox relay or connection could not be removed: run --teardown", FAIL)
        if self.collaborator() and not self.args.keep_collaborator and not self.args.checks_only:
            try:
                for problem in self.remove_collaborator():
                    self.results.add("--", f"the collaborator could not be removed: {problem}", FAIL)
            except (Abort, OSError) as e:
                self.results.add("--", f"the collaborator could not be removed ({e}): run --teardown", FAIL)
        try:
            self.write_handoff()
        except (Abort, OSError, ValueError, subprocess.SubprocessError) as e:
            log(f"no handoff written: {e}")


def print_left_behind() -> None:
    print("\nleft behind on purpose (the record of the run):")
    for line in LEFT_BEHIND:
        print(f"  - {line}")


def dry_run(steps: list[str], args: argparse.Namespace) -> int:
    print("DRY RUN: nothing is contacted, started or changed.\n")
    creds = credentials_from_env_file(REPO / ".env")
    print(f"repository .env: UI_LOGIN_USERNAME {'present' if creds.get('UI_EMAIL') else 'MISSING'}, "
          f"UI_LOGIN_PASSWORD {'present' if creds.get('UI_PASS') else 'MISSING'}")
    print(f"project name: {args.project_name!r}; recon timeout {args.recon_timeout} min; "
          f"chat timeout {args.chat_timeout} min; state {shown(STATE_FILE)}"
          f" ({'exists' if STATE_FILE.is_file() else 'none yet'})")
    for f in (AGENT_CLIENT, LAB_CLIENT, TRIAGE_EVAL, ENDPOINT_PATHS):
        print(f"  {'ok     ' if f.is_file() else 'MISSING'} {f.relative_to(REPO)}")
    for step in steps:
        plan = STEP_PLAN[step]
        print(f"\n=== step {step}: {plan['title']} ===")
        mode = "checks only" if args.checks_only else "actions then checks"
        print(f"  ({mode})")
        if not args.checks_only:
            for a in plan["actions"]:
                print(f"  do     {a}")
        for c in plan["checks"]:
            print(f"  check  {c}")
    print("\nprompts (<lab> is the lab's redamon-network address, resolved at run time):")
    print(f"  A: {prompt_chat_a('http://<lab>:5000')}")
    print(f"  B: {prompt_chat_b('http://<lab>:5000', '<sqli id>')}")
    print(f"  C: {prompt_chat_c('http://<lab>:5000')}")
    if not args.checks_only:
        collab = ("the collaborator, its share and the consent the run granted stay for "
                  "agentVulnerability.spec.ts (its afterAll or --teardown removes them)"
                  if args.keep_collaborator else "no collaborator is created (step 3c needs --keep-collaborator)")
        print("\nafter the run: every sandbox relay and connection is already gone (each lasts one chat); "
              f"{collab}; --teardown also disconnects redamon-network when this script connected it.")
    print_left_behind()
    return 0


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--steps", default="1-7", help="steps to run, e.g. 1-7, 2,3, 4-7, 3c (default 1-7)")
    ap.add_argument("--checks-only", action="store_true", help="only the checks, from generated/state.json")
    ap.add_argument("--dry-run", action="store_true", help="print the plan and the checks; touch nothing")
    ap.add_argument("--teardown", action="store_true",
                    help="undo what the script set up: networks, relays, the collaborator; exit 1 if one fails")
    ap.add_argument("--project-name", default=DEFAULT_PROJECT_NAME, help="reused by name when it exists")
    ap.add_argument("--model-from-project", default="",
                    help="copy agentOpenaiModel and aiPipelineModel from this project id of yours")
    ap.add_argument("--keep-collaborator", action="store_true",
                    help="run step 3c and keep its collaborator for the spec's step 10a (removed by the "
                         "spec's afterAll or --teardown)")
    ap.add_argument("--recon-timeout", type=int, default=120, help="minutes per full recon (default 120)")
    ap.add_argument("--chat-timeout", type=int, default=50, help="minutes per chat (default 50)")
    return ap.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    try:
        steps = parse_steps(args.steps, collaborator=args.keep_collaborator)
    except ValueError as e:
        print(f"--steps: {e}", file=sys.stderr)
        return 2
    if args.dry_run:
        return dry_run(steps, args)
    lab = Lab(args)
    if args.teardown:
        return lab.teardown()
    return lab.go(steps)


if __name__ == "__main__":
    sys.exit(main())
