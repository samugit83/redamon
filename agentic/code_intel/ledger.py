"""The white-box coverage ledger: route x vulnerability class, with what code and live said.

It is recomputed every think turn from the run's own history (the execution trace and the
chain findings), so nothing here has to be written back by a tool:

- a code_analyst call that named `entrypoint` and `vuln_class` -> code_safe / code_suspect
- a code_coverage call -> the status it records (live_refuted, live_blocked, untestable, ...)
- a chain finding whose URL matches a route and whose weakness maps to a class -> live_confirmed

Code hypotheses live here and NEVER in chain_findings_memory: detect_chain_advance treats a
new chain finding as progress (it would hide a session that only reads), and a chain
finding's related_finding_ids becomes a CONFIRMS edge the Priority Board reads as proven.

The ledger also counts code calls since the last target-facing call, for the
anti-analysis-paralysis nudge.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from code_intel import CODE_TOOL_NAMES
from code_intel.index import norm_path

#: Tools that never touch the target: they neither count as a live probe nor as a code call.
NON_TARGET_TOOLS = frozenset({
    "query_graph", "graph_schema", "graph_summary", "web_search", "cve_intel", "shodan", "google_dork",
    "tradecraft_lookup", "tradecraft_search", "tradecraft_ask", "wordlists", "execute_osv_scanner",
    "execute_guarddog", "msf_restart",
})
LIVE_STATUSES = ("live_confirmed", "live_refuted", "live_blocked", "divergent", "untestable")
CLASS_ORDER = ("cmd", "code", "sqli", "deser", "ssti", "ssrf", "file", "authz", "authn", "xxe", "xss",
               "redirect", "secret", "nosqli", "config", "other")
_CLASS_WORDS = [
    ("nosqli", r"nosql"),
    ("sqli", r"sql|sqli"),
    ("cmd", r"command|cmd|os.?inject|shell|rce|remote.?code"),
    ("ssti", r"ssti|template"),
    ("ssrf", r"ssrf|server.?side.?request"),
    ("file", r"path.?travers|lfi|rfi|directory.?travers|file.?(read|inclu|upload|disclos)|\bfile\b"),
    ("deser", r"deserial|pickle|unserial"),
    ("xxe", r"xxe|xml.?external"),
    ("authz", r"idor|bola|access.?control|authoriz|privilege|ownership|horizontal|vertical|authz"),
    ("authn", r"authent|auth.?bypass|jwt|session|login|password|credential|token|brute"),
    ("xss", r"xss|cross.?site.?script"),
    ("redirect", r"redirect"),
    ("secret", r"secret|hardcoded|api.?key|exposed.?key"),
    ("code", r"\beval\b|code.?inject"),
]
_CONFIRMING_TYPES = {"vulnerability_confirmed", "exploit_success", "access_gained", "privilege_escalation",
                     "credential_found", "data_exfiltration", "remote_code_execution", "session_hijacked",
                     "information_disclosure", "lateral_movement"}
_HEADER = re.compile(r"\[code_analyst\] intent=(\S+) verdict=(\S+) confidence=(\S+)")
#: A live answer that refuses: a 4xx/5xx status line or a blocking page's wording.
_REFUSAL = re.compile(r"(?i)HTTP/\d(?:\.\d)?\s+(?:40[0-9]|429|5\d\d)\b|\b(?:request blocked|blocked by|access denied|"
                      r"forbidden|not allowed|rejected by|web application firewall)\b")
_URL_PATH = re.compile(r"(?i)\bhttps?://[^/\s'\"]+(/[^\s'\"?#]*)")
#: A path token wherever a live step names one: a URL's path, a raw request line (`GET /search?q=`),
#: a quoted literal or an f-string piece (`f"{BASE}/search"`) in execute_code, a line of its output.
#: Only a token the suspect route's own regex matches counts, so `/etc/passwd` never does.
_PATH_TOKEN = re.compile(r"(?<![\w.\-/:])(/[A-Za-z0-9_\-.~%@/]*)")
#: Refused live requests to a route the code marked suspect before the ledger suspects a divergence.
SUSPECT_REFUSALS = 3


def norm_class(text: str) -> str:
    t = (text or "").strip().lower()
    if t in CLASS_ORDER:
        return t
    for cls, rx in _CLASS_WORDS:
        if re.search(rx, t):
            return cls
    return re.sub(r"[^a-z0-9_]+", "_", t)[:24] or "other"


def norm_entry(text: str) -> str:
    """'get  /api/x?a=1' or 'https://h/api/x' -> 'GET /api/x'."""
    t = (text or "").strip()
    m = re.match(r"^([A-Za-z]+)\s+(\S+)", t)
    method, path = (m.group(1).upper(), m.group(2)) if m else ("ANY", t)
    if "://" in path:
        path = urlsplit(path).path or "/"
    path = path.split("?", 1)[0].split("#", 1)[0] or "/"
    return f"{method} {norm_path(path)}"


def _route_regex(path: str):
    out = []
    for seg in path.strip("/").split("/"):
        if seg.startswith(":"):
            out.append(r"[^/]+" if not seg.endswith("*") else r".+")
        else:
            out.append(re.escape(seg))
    return re.compile("^/" + "/".join(out) + "/?$")


def match_route(routes: list[dict], method: str, path: str) -> Optional[str]:
    p = norm_path(path.split("?", 1)[0] or "/")
    method = (method or "ANY").upper()
    best = None
    for r in routes:
        if r["method"] not in (method, "ANY") and method != "ANY":
            continue
        if r["path"] == p:
            return r["id"]
        if best is None and _route_regex(r["path"]).match(p):
            best = r["id"]
    return best


@dataclass
class Ledger:
    rows: dict = field(default_factory=dict)          # "METHOD /path::cls" -> row
    routes_total: int = 0
    code_calls_since_live: int = 0
    live_probes: int = 0
    code_calls: int = 0
    analyst_calls: int = 0
    pending_divergence: Optional[str] = None
    #: A route the code marked suspect whose later live requests were all refused, and how often: the
    #: model may not notice the contradiction itself, so the ledger raises it (M15).
    suspected_divergence: Optional[str] = None
    suspected_refusals: int = 0
    seeds: list = field(default_factory=list)

    def counts(self) -> dict:
        c: dict[str, int] = {}
        for r in self.rows.values():
            c[r["status"]] = c.get(r["status"], 0) + 1
        return c


def _put(rows: dict, entry: str, cls: str, status: str, iteration: int, note: str = "", code_ref: str = "") -> None:
    key = f"{entry}::{cls}"
    row = rows.get(key)
    if row and row["status"] in LIVE_STATUSES and status in ("code_safe", "code_suspect", "untested"):
        row["last_iteration"] = max(row["last_iteration"], iteration)
        return
    rows[key] = {"entrypoint": entry, "vuln_class": cls, "status": status, "last_iteration": iteration,
                 "note": note[:160] or (row or {}).get("note", ""), "code_ref": code_ref or (row or {}).get("code_ref", "")}


def _entry_path(entry: str) -> str:
    return entry.split(" ", 1)[1] if " " in entry else entry


def _refused_for(step: dict, path_rx) -> bool:
    """The live step sent a request to that route and the answer refused it. A step that sent many
    (a script's matrix of payloads) counts once."""
    args = step.get("tool_args") or {}
    text = " ".join(str(v) for v in args.values()) if isinstance(args, dict) else str(args)
    out = str(step.get("tool_output") or "")
    paths = [m.group(1) or "/" for m in _URL_PATH.finditer(text)]
    paths += [m.group(1) for m in _PATH_TOKEN.finditer(text + "\n" + out[:20000])]
    if not any(path_rx.match(norm_path(p)) for p in paths if p):
        return False
    return bool(_REFUSAL.search(out))


def compute(state: dict, routes: list[dict]) -> Ledger:
    led = Ledger(routes_total=len(routes), seeds=list(state.get("wb_seeds") or []))
    # key "METHOD /path::cls" -> [iteration the code marked it suspect, path regex, refusals since]
    suspects: dict[str, list] = {}
    for s in led.seeds:
        _put(led.rows, s["entrypoint"], s["vuln_class"], "untested", 0, s.get("why", ""), s.get("code_ref", ""))
    for step in state.get("execution_trace") or []:
        tool = step.get("tool_name") or ""
        if not tool:
            continue
        it = int(step.get("iteration") or 0)
        args = step.get("tool_args") or {}
        out = step.get("tool_output") or ""
        if tool in CODE_TOOL_NAMES:
            led.code_calls += 1
            led.code_calls_since_live += 1
        elif tool.startswith(("fs_", "job_")) or tool in NON_TARGET_TOOLS:
            pass
        else:
            led.live_probes += 1
            led.code_calls_since_live = 0
            for sus in suspects.values():
                if it >= sus[0] and _refused_for(step, sus[1]):
                    sus[2] += 1
        if tool == "code_analyst":
            led.analyst_calls += 1
            m = _HEADER.search(out)
            intent = (args.get("intent") or (m.group(1) if m else "")).strip()
            ent, cls = args.get("entrypoint"), args.get("vuln_class")
            if intent == "explain_divergence":
                # Asking why the live target disagrees is recording the divergence: on the route the
                # call names, else on the one the ledger suspected.
                led.pending_divergence = None
                key = f"{norm_entry(ent)}::{norm_class(cls)}" if ent and cls else _suspected_key(suspects)
                if key:
                    e, c = key.split("::", 1)
                    _put(led.rows, e, c, "divergent", it, "explained by code_analyst")
                    suspects.pop(key, None)
            elif m and ent and cls:
                verdict, conf = m.group(2), m.group(3)
                status = {"vulnerable": "code_suspect", "inconclusive": "code_suspect", "safe": "code_safe"}.get(verdict)
                if status:
                    e, c = norm_entry(ent), norm_class(cls)
                    _put(led.rows, e, c, status, it, f"analyst: {verdict}/{conf}")
                    if status == "code_suspect":
                        suspects.setdefault(f"{e}::{c}", [it, _route_regex(_entry_path(e)), 0])
        elif tool == "code_coverage" and step.get("success", True) and out.startswith("[code_coverage]"):
            ent, cls, st = args.get("entrypoint"), args.get("vuln_class"), (args.get("status") or "").lower()
            if ent and cls and st:
                key_entry, key_cls = norm_entry(ent), norm_class(cls)
                _put(led.rows, key_entry, key_cls, st, it, (args.get("note") or "")[:160])
                if st in LIVE_STATUSES:
                    suspects.pop(f"{key_entry}::{key_cls}", None)   # an outcome is recorded
                led.pending_divergence = f"{key_entry} ({key_cls})" if st == "divergent" else (
                    None if led.pending_divergence == f"{key_entry} ({key_cls})" else led.pending_divergence)
    for f in state.get("chain_findings_memory") or []:
        if not isinstance(f, dict):
            continue
        url = f.get("url") or ""
        if not url or (f.get("finding_type") or "") not in _CONFIRMING_TYPES:
            continue
        if f.get("evidence_basis") == "code":   # only code tools ran: nothing was confirmed live
            continue
        path = urlsplit(url).path if "://" in url else url
        cls = norm_class(f.get("weakness") or f.get("title") or f.get("finding_type") or "")
        rid = match_route(routes, f.get("http_method") or "ANY", path or "/")
        entry = rid or norm_entry(f"{(f.get('http_method') or 'ANY')} {path or '/'}")
        locations = f.get("code_locations") or []
        _put(led.rows, entry, cls, "live_confirmed", int(f.get("step_iteration") or 0),
             (f.get("title") or "")[:120], str(locations[0]) if locations else "")
    if led.pending_divergence is None:
        for key, (it, _rx, refused) in suspects.items():
            row = led.rows.get(key)
            if refused >= SUSPECT_REFUSALS and not (row and row["status"] in LIVE_STATUSES):
                e, c = key.split("::", 1)
                led.suspected_divergence, led.suspected_refusals = f"{e} ({c})", refused
                # Recorded whether or not the model records it, so the coverage line, Deep Think and
                # the report's Divergences list carry it; the nudge stays until the model explains it
                # or records an outcome of its own.
                _put(led.rows, e, c, "divergent", it,
                     f"suspected by the ledger: the code analyst called it vulnerable, {refused} live requests "
                     "were refused, and the session has not explained why")
                break
    return led


def _suspected_key(suspects: dict) -> Optional[str]:
    """The suspect route with the most refused live requests, if any was refused at all."""
    best = max(suspects.items(), key=lambda kv: kv[1][2], default=None)
    return best[0] if best and best[1][2] > 0 else None


def render(led: Ledger, sha7: str, *, limit_rows: int = 4) -> str:
    c = led.counts()
    analysed = sum(v for k, v in c.items() if k != "untested")
    touched = {r["entrypoint"] for r in led.rows.values() if r["status"] != "untested"}
    untouched = max(0, led.routes_total - len(touched))
    head = (f"WHITE-BOX COVERAGE (snapshot {sha7}): {led.routes_total} routes · {analysed} pairs analysed · "
            f"{c.get('code_suspect', 0)} suspect · {c.get('live_confirmed', 0)} confirmed · "
            f"{c.get('live_refuted', 0) + c.get('live_blocked', 0)} refuted/blocked · {c.get('divergent', 0)} divergent · "
            f"{c.get('code_safe', 0)} safe in code · {untouched} routes untouched")
    lines = [head]
    hot = [r for r in led.rows.values() if r["status"] in ("code_suspect", "divergent")]
    hot.sort(key=lambda r: (r["status"] != "divergent", -r["last_iteration"]))
    if hot:
        lines.append("Open: " + "; ".join(f"{r['entrypoint']} {r['vuln_class']} [{r['status']}]" for r in hot[:limit_rows]))
    nxt = [r for r in led.rows.values() if r["status"] == "untested"]
    if nxt:
        lines.append("Next by value: " + "; ".join(
            f"{r['entrypoint']} [{r['vuln_class']}{': ' + r['note'] if r['note'] else ''}]" for r in nxt[:3]))
    lines.append("Pass entrypoint + vuln_class to code_analyst, and record live outcomes with code_coverage, so this ledger stays true.")
    return "\n".join(lines)


SEVERITY = {"cmd": 10, "code": 10, "deser": 9, "sqli": 9, "ssti": 9, "ssrf": 8, "file": 8, "authz": 8, "authn": 7,
            "xxe": 7, "secret": 6, "nosqli": 8, "xss": 5, "redirect": 3, "config": 2}


def seed_pairs(index: dict, brief: Optional[dict], objective: str = "", limit: int = 8) -> list[dict]:
    """At most `limit` (route, class) pairs to start from, most valuable first."""
    routes = index.get("routes") or []
    by_id = {r["id"]: r for r in routes}
    cands: dict[str, dict] = {}
    obj = (objective or "").lower()

    def add(entry_id: str, cls: str, why: str, code_ref: str, auth: str):
        if entry_id not in by_id and not entry_id.startswith(("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "ANY ")):
            return
        cls = norm_class(cls)
        key = f"{entry_id}::{cls}"
        score = SEVERITY.get(cls, 3) + (4 if "none" in (auth or "").lower() or auth == "none seen" else 0)
        if cls and (cls in obj or any(re.search(rx, obj) for c, rx in _CLASS_WORDS if c == cls)):
            score += 6
        if key not in cands or cands[key]["score"] < score:
            cands[key] = {"entrypoint": entry_id, "vuln_class": cls, "why": why[:80], "code_ref": code_ref, "score": score}

    if brief:
        for s in brief.get("sinks") or []:
            for rf in s.get("reachable_from") or []:
                rid = match_route(routes, rf.split()[0] if " " in rf else "ANY", rf.split()[-1]) if rf else None
                auth = by_id.get(rid, {}).get("auth", "") if rid else ""
                add(rid or norm_entry(rf), s.get("class") or "other", s.get("defense_seen") or "", s.get("location") or "", auth)
    file_routes: dict[str, list] = {}
    for r in routes:
        file_routes.setdefault(r["file"], []).append(r)
    for lead in index.get("leads") or []:
        if lead["kind"] != "sink":
            continue
        rs = file_routes.get(lead["file"]) or []
        # The route whose handler starts closest above the lead.
        above = [r for r in rs if r["line"] <= lead["line"]]
        r = max(above, key=lambda x: x["line"]) if above else None
        if r:
            add(r["id"], lead["class"], lead["rule"], f"{lead['file']}:{lead['line']}", r["auth"])
    for r in routes:
        if r["auth"] != "none seen" and re.search(r"admin|user|account|order|delete|export|internal|debug", r["path"]):
            add(r["id"], "authz", "guarded route: check the guard and ownership", f"{r['file']}:{r['line']}", r["auth"])
    out = sorted(cands.values(), key=lambda d: -d["score"])[:limit]
    return out


def seed_todos(seeds: list[dict]) -> list[dict]:
    from state import TodoItem

    todos = []
    for s in seeds:
        todos.append(TodoItem(
            description=f"White-box check: {s['vuln_class']} on {s['entrypoint']}",
            priority="high" if s.get("score", 0) >= 12 else "medium",
            notes=f"code: {s.get('code_ref') or '?'}; ask code_analyst (entrypoint, vuln_class) then probe live",
        ).model_dump())
    return todos
