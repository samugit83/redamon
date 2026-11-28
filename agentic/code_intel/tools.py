"""The read-only code_* primitives, jailed to the run's bound snapshot.

Every path a model names is resolved under the snapshot's `src/` (absolute paths, `..`
and symlinks refused), every search runs in a capped child, and every result that holds
code-derived text is fenced as SOURCE_CODE: comments and strings in a target's code are
attacker-controllable, exactly like tool output. The tools send no traffic and write
nothing, so they are not dangerous in any phase; they exist only in a white-box session.
"""
from __future__ import annotations

import asyncio
import fnmatch
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Optional

from code_intel import session, store
from prompt_safety import wrap_untrusted

logger = logging.getLogger(__name__)

MAX_READ_LINES = 300
MAX_OUTPUT_CHARS = 64 * 1024
MAX_GREP_MATCHES = 200
MAX_TREE_ENTRIES = 500
MAX_FIND = 300
GREP_TIMEOUT_S = 25
#: Every ripgrep call. The snapshot is attacker-influenced code: a planted `.ignore`/`.rgignore`
#: would otherwise hide files from the search, and dotfiles (`.env`, `.github/`) would never be
#: searched although the index lists them. `--no-config` keeps RIPGREP_CONFIG_PATH out.
RG_BASE = ("rg", "--no-config", "--no-follow", "--hidden", "--no-ignore")

COVERAGE_STATUSES = ("code_safe", "code_suspect", "live_confirmed", "live_refuted", "divergent",
                     "live_blocked", "untestable", "untested")


class CodeToolError(ValueError):
    pass


def _snap():
    snap = session.bound()
    if snap is None:
        note = session.mode().notice
        raise CodeToolError(note or "White-box is not active in this session: there is no source code to read.")
    return snap


MAX_PATH_CHARS = 1024


def resolve(src: Path, rel: Optional[str], *, allow_root: bool = True) -> Path:
    base = src.resolve()
    text = (rel or "").strip()
    if len(text) > MAX_PATH_CHARS or "\x00" in text:
        raise CodeToolError(f"Path is longer than {MAX_PATH_CHARS} characters or holds a NUL byte.")
    if text in ("", ".", "./", "/"):
        if allow_root:
            return base
        raise CodeToolError("A file path is required.")
    if text.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", text):
        text = text.lstrip("/")
    cand = (base / text).resolve()
    if cand != base and base not in cand.parents:
        raise CodeToolError(f"Path '{rel}' is outside the snapshot.")
    if cand.is_symlink():
        raise CodeToolError(f"Path '{rel}' is a link, which the snapshot never follows.")
    return cand


def _rel(src: Path, p: Path) -> str:
    base = src.resolve()
    return "." if p == base else str(p.relative_to(base))


def _int_arg(value, default: int, name: str) -> int:
    """A whole number from a model argument ("12", 12, 12.0), or a CodeToolError saying which one."""
    if value is None or value == "":
        return default
    try:
        return int(float(value)) if isinstance(value, (int, float)) else int(str(value).strip())
    except (TypeError, ValueError):
        raise CodeToolError(f"`{name}` must be a whole number, not {str(value)[:40]!r}.")


def _cap(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[output truncated at {limit} characters]"


def _fence(text: str, header: str = "") -> str:
    body = wrap_untrusted(_cap(text), label="SOURCE_CODE")
    return f"{header}\n{body}" if header else body


# --------------------------------------------------------------------------- primitives

def code_tree(path: str = ".", depth: int = 3) -> str:
    snap = _snap()
    root = resolve(snap.src, path)
    if not root.is_dir():
        raise CodeToolError(f"'{path}' is not a folder in the snapshot.")
    depth = max(1, min(_int_arg(depth, 3, "depth"), 8))
    lines: list[str] = []
    count = 0

    def walk(d: Path, level: int, prefix: str):
        nonlocal count
        try:
            entries = sorted(d.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError:
            return
        for e in entries:
            if count >= MAX_TREE_ENTRIES or e.is_symlink():
                continue
            count += 1
            if e.is_dir():
                n = sum(1 for _ in e.rglob("*") if _.is_file()) if level >= depth else None
                lines.append(f"{prefix}{e.name}/" + (f"  ({n} files)" if n is not None else ""))
                if level < depth:
                    walk(e, level + 1, prefix + "  ")
            else:
                try:
                    size = e.stat().st_size
                except OSError:
                    size = 0
                lines.append(f"{prefix}{e.name}  {size}B")

    walk(root, 1, "")
    head = f"Snapshot {snap.label}@{snap.sha7}: tree of {_rel(snap.src, root)} (depth {depth})"
    if count >= MAX_TREE_ENTRIES:
        lines.append(f"[stopped at {MAX_TREE_ENTRIES} entries: narrow `path`]")
    return _fence("\n".join(lines) or "(empty)", head)


def code_find(glob: str, path: str = ".") -> str:
    snap = _snap()
    if not glob:
        raise CodeToolError("`glob` is required, e.g. '**/*.py' or '*auth*'.")
    base = resolve(snap.src, path)
    prefix = "" if base == snap.src.resolve() else _rel(snap.src, base).rstrip("/") + "/"
    files = [f["path"] for f in snap.index().get("files", [])]
    pat = glob.strip()
    hits = [p for p in files if p.startswith(prefix) and (
        fnmatch.fnmatch(p, pat) or fnmatch.fnmatch(os.path.basename(p), pat) or fnmatch.fnmatch(p, "*/" + pat))]
    more = len(hits) > MAX_FIND
    out = "\n".join(hits[:MAX_FIND]) or "No files match."
    if more:
        out += f"\n[{len(hits)} matches, first {MAX_FIND} shown]"
    return _fence(out, f"Files matching '{glob}' under {prefix or '.'}:")


def code_grep(pattern: str, path: str = ".", glob: Optional[str] = None, context: int = 0,
              literal: bool = False, case_insensitive: bool = False) -> str:
    snap = _snap()
    if not pattern:
        raise CodeToolError("`pattern` is required.")
    target = resolve(snap.src, path)
    ctx = max(0, min(_int_arg(context, 0, "context"), 10))
    # --sort path: the same search lists its files in the same order every time (ripgrep's threads
    # otherwise decide it), so the first MAX_GREP_MATCHES shown and the answers built on them are stable.
    cmd = [*RG_BASE, "--no-heading", "-n", "--color", "never", "--sort", "path", "--max-count", "50",
           "--max-filesize", "1M", "--max-columns", "400", "--max-columns-preview"]
    if literal:
        cmd.append("-F")
    if case_insensitive:
        cmd.append("-i")
    if ctx:
        cmd += ["-C", str(ctx)]
    if glob:
        cmd += ["--glob", glob]
    cmd += ["-e", pattern, str(target)]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=GREP_TIMEOUT_S,
                             cwd=str(snap.src.resolve()))
    except subprocess.TimeoutExpired:
        raise CodeToolError(f"The search took over {GREP_TIMEOUT_S}s; narrow `path` or `glob`.")
    except FileNotFoundError:
        raise CodeToolError("ripgrep is not installed in the agent image.")
    if res.returncode == 1:
        return f"No matches for {pattern!r} under {_rel(snap.src, target)}."
    if res.returncode > 1:
        raise CodeToolError(f"Invalid search: {res.stderr.strip()[:300]}")
    base = str(snap.src.resolve()) + "/"
    lines = [ln.replace(base, "") for ln in res.stdout.splitlines()]
    matches = [ln for ln in lines if re.match(r"^[^:]+:\d+:", ln)]
    shown, out = 0, []
    for ln in lines:
        if re.match(r"^[^:]+:\d+:", ln):
            shown += 1
            if shown > MAX_GREP_MATCHES:
                break
        out.append(ln)
    head = f"{len(matches)} matching lines for {pattern!r} under {_rel(snap.src, target)}"
    if len(matches) > MAX_GREP_MATCHES:
        head += f" (first {MAX_GREP_MATCHES} shown)"
    return _fence("\n".join(out), head + ":")


def read_lines(snap, path: str, start_line: int = 1, end_line: Optional[int] = None) -> tuple[str, int, int, int]:
    full = resolve(snap.src, path, allow_root=False)
    if not full.is_file():
        raise CodeToolError(f"No file '{path}' in the snapshot. Use code_find to locate it.")
    try:
        text = full.read_text(encoding="utf-8", errors="replace")
    except OSError:
        raise CodeToolError(f"'{path}' cannot be read.")
    lines = text.splitlines()
    total = len(lines)
    start = max(1, _int_arg(start_line, 1, "start_line"))
    end = _int_arg(end_line, 0, "end_line") or start + MAX_READ_LINES - 1
    end = min(total, end, start + MAX_READ_LINES - 1)
    width = len(str(end or 1))
    body = "\n".join(f"{i:>{width}}  {lines[i - 1][:500]}" for i in range(start, end + 1)) if total else ""
    return body, start, end, total


def code_read(path: str, start_line: int = 1, end_line: Optional[int] = None) -> str:
    snap = _snap()
    body, start, end, total = read_lines(snap, path, start_line, end_line)
    head = f"{path} lines {start}-{end} of {total}"
    if end < total:
        head += f" (at most {MAX_READ_LINES} lines per call; ask code_analyst instead of reading whole files)"
    return _fence(body or "(empty file)", head + ":")


def code_symbols(path: str) -> str:
    snap = _snap()
    full = resolve(snap.src, path, allow_root=False)
    rel = _rel(snap.src, full)
    rows = []
    for name, locs in (snap.index().get("symbols") or {}).items():
        for loc in locs:
            if loc[0] == rel:
                rows.append((loc[1], loc[3] if len(loc) > 3 else loc[1], loc[2], name))
    rows.sort()
    out = "\n".join(f"{kind} {name}  [{a}-{b}]" for a, b, kind, name in rows[:400]) or "No definitions indexed for this file."
    return _fence(out, f"Definitions in {rel}:")


def code_definition(symbol: str) -> str:
    snap = _snap()
    sym = (symbol or "").strip()
    if not sym:
        raise CodeToolError("`symbol` is required.")
    syms = snap.index().get("symbols") or {}
    locs = syms.get(sym) or syms.get(sym.split(".")[-1]) or []
    if not locs:
        return code_grep(rf"(def|function|class|func|const|let|var)\s+{re.escape(sym.split('.')[-1])}\b")
    parts = []
    for loc in locs[:5]:
        f, a = loc[0], loc[1]
        b = loc[3] if len(loc) > 3 else a + 40
        body, s, e, _t = read_lines(snap, f, a, min(b, a + 80))
        parts.append(f"--- {loc[2]} {sym} at {f}:{a}\n{body}")
    return _fence("\n".join(parts), f"Definition(s) of {sym} ({len(locs)} found):")


def code_references(symbol: str) -> str:
    sym = (symbol or "").strip().split(".")[-1]
    if not re.fullmatch(r"[A-Za-z_$][\w$]*", sym or ""):
        raise CodeToolError("`symbol` must be an identifier.")
    return code_grep(rf"\b{re.escape(sym)}\b")


def _route_line(r: dict) -> str:
    params = f" params={','.join(r['params'])}" if r.get("params") else ""
    return f"{r['method']:6} {r['path']}  -> {r['handler']} {r['file']}:{r['line']}  [{r['auth']}]{params}"


def code_routes(filter: str = "") -> str:
    snap = _snap()
    routes = snap.index().get("routes") or []
    f = (filter or "").strip().lower()
    hits = [r for r in routes if not f or f in r["path"].lower() or f in r["method"].lower()
            or f in r["handler"].lower() or f in r["file"].lower()]
    out = "\n".join(_route_line(r) for r in hits[:150])
    if len(hits) > 150:
        out += f"\n[{len(hits)} routes, first 150 shown: pass `filter`]"
    if not routes:
        out = ("No routes were extracted for this stack. Use code_grep for the framework's routing "
               "calls, or ask code_analyst(intent='map_entrypoints').")
    return _fence(out or "No route matches.", f"Routes in {snap.label}@{snap.sha7} ({len(routes)} total):")


def _route_regex(path: str) -> re.Pattern:
    out = []
    for seg in path.strip("/").split("/"):
        if seg.startswith(":"):
            out.append(r"[^/]+" if not seg.endswith("*") else r".+")
        elif seg == "*":
            out.append(r".+")
        else:
            out.append(re.escape(seg))
    return re.compile("^/" + "/".join(out) + "/?$")


_TRACE_PATTERNS = [
    re.compile(r'File "([^"]+)", line (\d+)'),
    re.compile(r"at (?:[\w$.<>\[\] ]+ )?\(?([^\s()]+\.(?:js|ts|mjs|cjs|jsx|tsx)):(\d+)(?::\d+)?\)?"),
    re.compile(r"([\w./-]+\.(?:php|rb|go|java|py)):(\d+)"),
    re.compile(r"in ([^\s]+\.php) on line (\d+)"),
]


def code_locate(method: str = "", path: str = "", param: str = "", error_text: str = "") -> str:
    snap = _snap()
    idx = snap.index()
    routes = idx.get("routes") or []
    files = [f["path"] for f in idx.get("files", [])]
    out: list[str] = []
    if path:
        p = path.split("?", 1)[0].strip() or "/"
        if p.startswith("http"):
            p = "/" + p.split("://", 1)[-1].split("/", 1)[-1] if "/" in p.split("://", 1)[-1] else "/"
        hits = [r for r in routes if (not method or r["method"] in (method.upper(), "ANY"))
                and _route_regex(r["path"]).match(p)]
        if not hits:
            # A mount prefix the extractor missed: match by suffix.
            hits = [r for r in routes if (not method or r["method"] in (method.upper(), "ANY"))
                    and (p.endswith(r["path"]) and r["path"] != "/")]
        out.append(f"Route match for {method.upper() + ' ' if method else ''}{p}:")
        out += [f"  {_route_line(r)}" for r in hits[:10]] or ["  none (the route may come from a proxy, "
                                                               "another service, or a prefix the index missed)"]
    if param:
        users = [r for r in routes if param in (r.get("params") or [])]
        out.append(f"Routes that read parameter '{param}':")
        out += [f"  {_route_line(r)}" for r in users[:10]] or ["  none indexed"]
        try:
            g = subprocess.run([*RG_BASE, "-n", "--max-count", "5", "--color", "never", "-e",
                                rf"""['"]{re.escape(param)}['"]|\.{re.escape(param)}\b""", str(snap.src.resolve())],
                               capture_output=True, text=True, timeout=GREP_TIMEOUT_S)
            base = str(snap.src.resolve()) + "/"
            first = [ln.replace(base, "") for ln in g.stdout.splitlines()][:15]
            if first:
                out.append(f"First uses of '{param}':")
                out += [f"  {ln[:300]}" for ln in first]
        except Exception:
            pass
    if error_text:
        text = error_text[:4000]
        frames = []
        for rx in _TRACE_PATTERNS:
            for m in rx.finditer(text):
                raw, line = m.group(1), int(m.group(2))
                cand = [f for f in files if raw.endswith("/" + f) or raw == f or f.endswith(raw.lstrip("./"))]
                if not cand:
                    base = os.path.basename(raw)
                    cand = [f for f in files if os.path.basename(f) == base]
                for c in cand[:2]:
                    if (c, line) not in frames:
                        frames.append((c, line))
        if frames:
            out.append("Stack frames mapped into the snapshot:")
            for f, line in frames[:6]:
                body, *_ = read_lines(snap, f, max(1, line - 4), line + 4)
                out.append(f"--- {f}:{line}\n{body}")
        chunks = sorted({c.strip() for c in re.split(r"[\n'\"`{}()<>\[\]:]", text) if len(c.strip()) >= 12},
                        key=len, reverse=True)[:3]
        for chunk in chunks:
            try:
                g = subprocess.run([*RG_BASE, "-n", "-F", "--max-count", "5", "--color", "never",
                                    "-e", chunk[:200], str(snap.src.resolve())],
                                   capture_output=True, text=True, timeout=GREP_TIMEOUT_S)
            except Exception:
                continue
            base = str(snap.src.resolve()) + "/"
            hits = [ln.replace(base, "") for ln in g.stdout.splitlines()][:8]
            if hits:
                out.append(f"Where the text {chunk[:80]!r} appears:")
                out += [f"  {ln[:300]}" for ln in hits]
                break
        if not frames and len(out) and not out[-1].startswith("  "):
            out.append("The error text was not found verbatim; it may be built at run time or come from a library.")
    if not (path or param or error_text):
        raise CodeToolError("Give at least one of `path`, `param` or `error_text`.")
    return _fence("\n".join(out), "Live -> code:")


BRIEF_SECTIONS = ("stack", "entrypoints", "auth", "sinks", "filters", "enablers", "deployment", "blind_spots",
                  "leads", "deps")


def code_brief(section: str = "") -> str:
    snap = _snap()
    sec = (section or "").strip().lower()
    brief_md = store.snapshot_dir(snap.project_id, snap.snapshot_id) / "brief.md"
    idx = snap.index()
    if sec == "leads":
        leads = idx.get("leads") or []
        out = "\n".join(f"[{d['class']}] {d['file']}:{d['line']}  {d['rule']}: {d['snippet']}" for d in leads[:120])
        return _fence(out or "No leads.", f"Leads (regex hits, never findings; {len(leads)} total):")
    if sec == "deps":
        deps = idx.get("deps") or []
        return _fence("\n".join(deps[:400]) or "No dependency manifest found.",
                      f"Dependencies as purls ({len(deps)}; pass them to execute_osv_scanner):")
    if brief_md.is_file():
        text = brief_md.read_text(encoding="utf-8", errors="replace")
        if sec and sec in BRIEF_SECTIONS:
            m = re.search(rf"^## {re.escape(sec)}\b.*?(?=^## |\Z)", text, re.M | re.S | re.I)
            text = m.group(0) if m else f"No '{sec}' section in the brief."
        return _fence(text, f"Code Intelligence Brief for {snap.label}@{snap.sha7}:")
    routes = idx.get("routes") or []
    summary = [f"The brief is not built yet ({snap.brief_status}). Index summary:",
               f"Stack: {', '.join(idx.get('frameworks') or []) or 'unknown'}",
               f"Files: {len(idx.get('files') or [])}  Routes: {len(routes)}  Leads: {len(idx.get('leads') or [])}"]
    summary += [f"  {_route_line(r)}" for r in routes[:25]]
    return _fence("\n".join(summary), "Code index:")


def code_coverage(entrypoint: str = "", vuln_class: str = "", status: str = "", note: str = "") -> str:
    """Record a ledger outcome; the think node applies it from the trace on the next turn."""
    _snap()
    st = (status or "").strip().lower()
    if st not in COVERAGE_STATUSES:
        raise CodeToolError(f"`status` must be one of: {', '.join(COVERAGE_STATUSES)}.")
    if not entrypoint or not vuln_class:
        raise CodeToolError("`entrypoint` (e.g. 'GET /api/search') and `vuln_class` (e.g. 'sqli') are required.")
    return f"[code_coverage] recorded {entrypoint.strip()[:120]} x {vuln_class.strip()[:40]} -> {st}" + (
        f" ({note.strip()[:200]})" if note else "")


_SYNC = {
    "code_tree": code_tree, "code_find": code_find, "code_grep": code_grep, "code_read": code_read,
    "code_symbols": code_symbols, "code_definition": code_definition, "code_references": code_references,
    "code_routes": code_routes, "code_locate": code_locate, "code_brief": code_brief,
    "code_coverage": code_coverage,
}
_ARGS = {
    "code_tree": ("path", "depth"), "code_find": ("glob", "path"),
    "code_grep": ("pattern", "path", "glob", "context", "literal", "case_insensitive"),
    "code_read": ("path", "start_line", "end_line"), "code_symbols": ("path",),
    "code_definition": ("symbol",), "code_references": ("symbol",), "code_routes": ("filter",),
    "code_locate": ("method", "path", "param", "error_text"), "code_brief": ("section",),
    "code_coverage": ("entrypoint", "vuln_class", "status", "note"),
}


def run_sync(tool_name: str, args: dict) -> str:
    fn = _SYNC[tool_name]
    allowed = _ARGS[tool_name]
    kwargs = {k: v for k, v in (args or {}).items() if k in allowed and v is not None}
    return fn(**kwargs)


async def dispatch(tool_name: str, args: dict) -> dict:
    """The executor's entry point for every code tool."""
    try:
        if tool_name == "code_analyst":
            from code_intel import analyst

            output = await analyst.run_tool(args or {})
        else:
            output = await asyncio.to_thread(run_sync, tool_name, args or {})
        return {"success": True, "output": output, "error": None}
    except CodeToolError as e:
        return {"success": False, "output": None, "error": str(e)}
    except TypeError as e:
        return {"success": False, "output": None, "error": f"{tool_name}: bad arguments ({e})"}
    except Exception as e:
        # A loop model's error must end the run (never retried, never swallowed).
        if getattr(e, "no_retry", False):
            raise
        # The tool nodes catch only CancelledError, so anything else would end the whole run,
        # as fs_* avoids in _dispatch_fs_tool. The class only: a message can quote the code.
        logger.exception("[white-box] %s raised", tool_name)
        return {"success": False, "output": None, "error": f"{tool_name} failed ({type(e).__name__})."}
