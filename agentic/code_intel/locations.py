"""Where in the code a chain finding lives, checked against the run's snapshot.

In a white-box session the model may cite the code behind a finding (file, line, role,
symbol). The parser only reshapes what it wrote (`coerce`); the think nodes then keep a
location only when its file is in the bound snapshot and has that line (`apply`), so the
graph, the Priority Board and CypherFix never receive an invented path. The evidence basis
is decided here from the step, never taken from the model: `live` (a live step, no verified
location), `both` (a live step and verified code), `code` (only code tools ran, so nothing
was tested live and the finding proves nothing).

Without a bound snapshot (black-box, the switch off, or a failed bind) every location is
dropped and the basis stays empty, so black-box findings are written exactly as before.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Iterable, Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

ROLES = ("root_cause", "sink", "source", "missing_check", "related")
MAX_PER_FINDING = 8
#: A file this large is not read to count its lines; a location in it is dropped.
MAX_FILE_BYTES = 8 * 1024 * 1024

BASIS_LIVE = "live"
BASIS_BOTH = "both"
BASIS_CODE = "code"
BASES = (BASIS_LIVE, BASIS_BOTH, BASIS_CODE)

#: `path:line`, `path:start-end`, optionally ` (role symbol)`: the one stored shape, which the
#: webapp parses back (webapp/src/lib/codeLocations.ts).
STORED = re.compile(r"^(?P<path>[^\n]{1,512}?):(?P<start>\d{1,7})(?:-(?P<end>\d{1,7}))?"
                    r"(?: \((?P<role>[a-z_]{1,20})(?: (?P<symbol>[^\s()]{1,80}))?\))?$")
_TEXT = re.compile(r"^\s*(?P<path>[^\s:#][^\n:#]{0,511}?)\s*(?::|#L|\s+line\s+)(?P<start>\d{1,7})"
                   r"(?:\s*-\s*L?(?P<end>\d{1,7}))?", re.IGNORECASE)
_SYMBOL = re.compile(r"^[A-Za-z_$][\w$.:<>\[\]-]{0,79}$")


def _role(value) -> str:
    text = re.sub(r"[\s-]+", "_", str(value or "").strip().lower())
    if not text:
        return ""
    return text if text in ROLES else "related"


def _symbol(value) -> str:
    text = str(value or "").strip()
    return text if _SYMBOL.match(text) else ""


def _line(value) -> Optional[int]:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return n if 0 < n < 10_000_000 else None


def format_location(path: str, start: int, end: Optional[int] = None, role: str = "", symbol: str = "") -> str:
    text = f"{path}:{start}" + (f"-{end}" if end and end > start else "")
    if role or symbol:
        text += f" ({role or 'related'}{' ' + symbol if symbol else ''})"
    return text


def parse_location(text) -> Optional[dict]:
    """The stored string back into its parts, or None."""
    m = STORED.match(str(text or ""))
    if not m:
        return None
    start = int(m["start"])
    end = int(m["end"]) if m["end"] else None
    return {"path": m["path"], "start": start, "end": end if end and end > start else None,
            "role": m["role"] or "", "symbol": m["symbol"] or ""}


def _one(item) -> Optional[dict]:
    if isinstance(item, dict):
        path = item.get("file") or item.get("path") or item.get("filename") or ""
        start = _line(item.get("line") if item.get("line") is not None else item.get("start_line", item.get("start")))
        end = _line(item.get("end_line", item.get("end")))
        role, symbol = item.get("role"), item.get("symbol") or item.get("function")
    elif isinstance(item, str):
        m = _TEXT.match(item)
        if not m:
            return None
        path, start, end = m["path"], _line(m["start"]), _line(m["end"])
        rest = item[m.end():].strip(" ()")
        bits = rest.split()
        role = bits[0] if bits else ""
        symbol = bits[1] if len(bits) > 1 else ""
        if role and _role(role) == "related" and role.lower() != "related" and not symbol:
            role, symbol = "", role
    else:
        return None
    path = str(path or "").strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    if not path or start is None or len(path) > 512 or "\x00" in path or "\n" in path:
        return None
    return {"path": path, "start": start, "end": end if end and end > start else None,
            "role": _role(role), "symbol": _symbol(symbol)}


def coerce(value) -> list:
    """The model's code_locations (dicts or `file:line` strings) as stored strings, unverified,
    each once, at most MAX_PER_FINDING. Never raises: a malformed entry is dropped, not the
    decision."""
    items = value if isinstance(value, list) else ([value] if isinstance(value, (str, dict)) else [])
    out: list = []
    for item in items:
        try:
            loc = _one(item)
        except Exception:  # noqa: BLE001 - a model's shape must never fail the decision
            loc = None
        if loc is None:
            continue
        text = format_location(loc["path"], loc["start"], loc["end"], loc["role"], loc["symbol"])
        if text not in out:
            out.append(text)
        if len(out) >= MAX_PER_FINDING:
            break
    return out


def _line_count(path) -> Optional[int]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def verify(snap, locations: Iterable) -> list:
    """The locations whose file is in the snapshot and has the cited line, re-written with the
    snapshot's own relative path; an end past the file's last line is cut to it."""
    from code_intel import tools

    out: list = []
    for text in locations or ():
        loc = parse_location(text)
        if loc is None:
            continue
        try:
            full = tools.resolve(snap.src, loc["path"], allow_root=False)
        except tools.CodeToolError:
            continue
        if not full.is_file():
            continue
        total = _line_count(full)
        if not total or loc["start"] > total:
            continue
        end = min(loc["end"], total) if loc["end"] else None
        kept = format_location(tools._rel(snap.src, full), loc["start"], end, loc["role"], loc["symbol"])
        if kept not in out:
            out.append(kept)
    return out[:MAX_PER_FINDING]


def _bound():
    try:
        from code_intel import session
        return session.bound()
    except Exception:  # noqa: BLE001 - no snapshot means black-box behaviour, never an error
        return None


def code_only(tool_names: Iterable) -> bool:
    """True when every tool the step ran is a code tool: nothing was sent to the target."""
    from code_intel import CODE_TOOL_NAMES

    names = [str(n or "") for n in (tool_names or ()) if n]
    return bool(names) and all(n in CODE_TOOL_NAMES for n in names)


def _get(cf, name, default=None):
    return cf.get(name, default) if isinstance(cf, dict) else getattr(cf, name, default)


def _set(cf, name, value) -> None:
    if isinstance(cf, dict):
        cf[name] = value
    else:
        setattr(cf, name, value)


#: The code analyst's roles (analyst.CodeLocation) in a finding's words.
_ANALYST_ROLES = {"sink": "sink", "source": "source", "guard": "missing_check", "sanitizer": "missing_check",
                  "entrypoint": "related", "config": "related"}
_ANALYSIS = re.compile(r"<<<UNTRUSTED_CODE_ANALYSIS id=(\w+)>>>\n(.*?)\n<<<END_UNTRUSTED_CODE_ANALYSIS id=\1>>>", re.S)


def from_analyst(trace, url: str) -> list:
    """The verified citations of the latest code_analyst answer about the route `url` names, as stored
    strings (unverified here: `apply` checks them against the snapshot again). A finding the model wrote
    without code_locations still points at the code the analyst traced for it. An answer that called the
    route safe gives none: its citations are not a root cause."""
    from code_intel.index import norm_path
    from code_intel.ledger import _route_regex

    text = str(url or "")
    path = urlsplit(text).path if "://" in text else text.split("?", 1)[0]
    if not path.startswith("/"):
        return []
    path = norm_path(path)
    for step in reversed(list(trace or [])):
        if not isinstance(step, dict) or step.get("tool_name") != "code_analyst":
            continue
        args = step.get("tool_args") or {}
        entry = str(args.get("entrypoint") or "") if isinstance(args, dict) else ""
        route = entry.split(" ", 1)[1] if " " in entry else entry
        if not route.startswith("/") or not _route_regex(norm_path(route)).match(path):
            continue
        m = _ANALYSIS.search(str(step.get("tool_output") or ""))
        try:
            answer = json.loads(m.group(2)) if m else {}
        except ValueError:
            answer = {}
        if not isinstance(answer, dict) or answer.get("verdict") not in ("vulnerable", "inconclusive"):
            continue
        cited = [{"file": c.get("file"), "line": c.get("start_line"), "end_line": c.get("end_line"),
                  "role": _ANALYST_ROLES.get(str(c.get("role") or ""), "related"), "symbol": c.get("symbol")}
                 for c in answer.get("code_locations") or [] if isinstance(c, dict) and c.get("verified") is True]
        return coerce(cited)
    return []


def apply(findings, tool_names: Iterable = (), trace=None) -> None:
    """Verify each finding's code_locations against the run's snapshot and stamp its
    evidence basis, in place. A finding with none of its own, on a route the code analyst traced
    (`trace`: the run's steps), takes that answer's verified citations. Black-box: locations
    emptied, basis empty."""
    if not findings:
        return
    snap = _bound()
    only_code = code_only(tool_names)
    for cf in findings:
        try:
            locs = verify(snap, _get(cf, "code_locations") or []) if snap is not None else []
            if snap is not None and not locs and trace:
                locs = verify(snap, from_analyst(trace, _get(cf, "url") or ""))
        except Exception as exc:  # noqa: BLE001 - a failed check keeps no location, never fails the step
            logger.warning("code location check failed: %s", type(exc).__name__)
            locs = []
        _set(cf, "code_locations", locs)
        _set(cf, "evidence_basis", "" if snap is None else
             BASIS_CODE if only_code else BASIS_BOTH if locs else BASIS_LIVE)


def for_exploit(chain_findings, overlap_types, weakness: str = "", tool_names: Iterable = ()) -> dict:
    """The code locations and basis of an exploit success, from the findings of the same
    analysis it stands for: the exploit-type ones the think node skips once it is written,
    else the ones on the same weakness. Call after `apply`."""
    snap = _bound()
    if snap is None:
        return {"code_locations": [], "evidence_basis": ""}
    weak = str(weakness or "").strip().lower()
    picked: list = []
    for wanted in (lambda cf: _get(cf, "finding_type") in overlap_types,
                   lambda cf: bool(weak) and str(_get(cf, "weakness") or "").lower() == weak):
        for cf in chain_findings or ():
            if wanted(cf):
                for loc in _get(cf, "code_locations") or []:
                    if loc not in picked:
                        picked.append(loc)
        if picked:
            break
    picked = picked[:MAX_PER_FINDING]
    basis = BASIS_CODE if code_only(tool_names) else BASIS_BOTH if picked else BASIS_LIVE
    return {"code_locations": picked, "evidence_basis": basis}


#: The graph properties that carry them. A run with no bound snapshot (black-box, or a white-box
#: run that failed closed) never reads them back through its graph queries (tools.py
#: query_graph): an earlier white-box session's findings must not teach it the code.
GRAPH_PROPS = frozenset({"code_locations", "evidence_basis", "agent_code_locations", "agent_evidence_basis"})
_GRAPH_NAMED = re.compile(r"\b(" + "|".join(sorted(GRAPH_PROPS, key=len, reverse=True)) + r")\b")
GRAPH_REFUSAL = ("The query names {names}: where a white-box session placed a finding in the project's "
                 "source code, which only a white-box session reads. Query the finding without it.")


def graph_props_hidden() -> bool:
    return _bound() is None


def graph_props_named(cypher: str) -> list:
    return sorted(set(_GRAPH_NAMED.findall(cypher or "")))


def strip_graph_props(value):
    """`value` without the code-location keys in any dict at any depth."""
    if isinstance(value, dict):
        return {k: strip_graph_props(v) for k, v in value.items() if k not in GRAPH_PROPS}
    if isinstance(value, (list, tuple)):
        return type(value)(strip_graph_props(v) for v in value)
    return value


def merge(old, new, cap: int = 10) -> list:
    """`old` then the valid new locations `old` lacks, each once, at most `cap`."""
    out: list = []
    for text in list(old or ()) + list(new or ()):
        text = str(text or "")
        if STORED.match(text) and text not in out:
            out.append(text)
    return out[:cap]
