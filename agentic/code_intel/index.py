"""The deterministic index of a snapshot, built once, with no model call.

- files: path, language, size, lines
- frameworks: from manifests and imports
- routes: METHOD PATH -> handler file:line, middleware/decorators, params read in the handler
- symbols: tree-sitter definitions, for code_definition / code_symbols
- leads: regex hits for dangerous sinks and hardcoded secrets (values redacted).
  Leads are where to look, never findings.
- deps: the resolved dependencies as purls, for execute_osv_scanner

The route table is the backbone of white-box mode: it is how "a URL seen live" maps to
"a function in the code" (code_routes, code_locate), and how the coverage ledger is keyed.
Extractors are regex-based and best effort per framework; an app whose routes they miss
still has grep, symbols and the analyst.
"""
from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

EXT_LANG = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java", ".kt": "kotlin", ".go": "go", ".rb": "ruby",
    ".php": "php", ".cs": "c_sharp", ".rs": "rust", ".c": "c", ".h": "c", ".cpp": "cpp", ".scala": "scala",
    ".html": "html", ".htm": "html", ".jinja": "template", ".jinja2": "template", ".j2": "template",
    ".ejs": "template", ".hbs": "template", ".erb": "template", ".twig": "template", ".vue": "javascript",
    ".sql": "sql", ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml", ".ini": "config",
    ".cfg": "config", ".conf": "config", ".env": "config", ".xml": "xml", ".sh": "shell", ".md": "markdown",
    ".txt": "text", ".dockerfile": "docker",
}
CODE_LANGS = {"python", "javascript", "typescript", "java", "kotlin", "go", "ruby", "php", "c_sharp", "rust",
              "c", "cpp", "scala"}
TS_LANG = {"python": "python", "javascript": "javascript", "typescript": "typescript", "java": "java",
           "go": "go", "ruby": "ruby", "php": "php", "c_sharp": "c_sharp", "rust": "rust", "c": "c", "cpp": "cpp"}
MAX_TEXT_BYTES = 512 * 1024
MAX_SYMBOL_FILES = 4000
MAX_LEADS = 600
MAX_ROUTES = 2000

AUTH_HINT_RE = re.compile(
    r"(login|logged|auth|jwt|token|session|admin|permission|perm|role|require|protect|guard|verify|"
    r"secured|authorize|access|owner|staff|superuser|is_authenticated|current_user|oauth2|bearer|api_?key|"
    r"signed_?in|ensure_user|user_required)", re.I)


def lang_of(path: str) -> str:
    name = os.path.basename(path).lower()
    if name == "dockerfile":
        return "docker"
    if name.startswith(".env"):
        return "config"
    return EXT_LANG.get(os.path.splitext(name)[1], "other")


def _read_text(p: Path) -> Optional[str]:
    try:
        raw = p.read_bytes()[:MAX_TEXT_BYTES]
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def norm_path(path: str) -> str:
    """One spelling for a route path: `{id}`, `<int:id>`, `[id]`, `:id` all become `:id`."""
    p = path.strip()
    p = re.sub(r"<(?:[a-z_]+:)?([A-Za-z_][A-Za-z0-9_]*)>", r":\1", p)
    p = re.sub(r"\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]*)?\}", r":\1", p)
    p = re.sub(r"\[\.\.\.([A-Za-z_][A-Za-z0-9_]*)\]", r":\1*", p)
    p = re.sub(r"\[([A-Za-z_][A-Za-z0-9_]*)\]", r":\1", p)
    if not p.startswith("/"):
        p = "/" + p
    p = re.sub(r"/{2,}", "/", p)
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p


def join_paths(prefix: str, path: str) -> str:
    if not prefix:
        return norm_path(path)
    return norm_path(prefix.rstrip("/") + "/" + path.lstrip("/"))


# --------------------------------------------------------------------------- params

_PARAM_PATTERNS = [
    re.compile(r"request\.(?:args|form|values|cookies|headers|files)\.get\(\s*['\"]([\w.-]+)['\"]"),
    re.compile(r"request\.(?:args|form|values|cookies|headers|files)\[\s*['\"]([\w.-]+)['\"]"),
    re.compile(r"request\.(?:json|get_json\(\))(?:\s*or\s*\{\})?\.get\(\s*['\"]([\w.-]+)['\"]"),
    re.compile(r"request\.(?:json|get_json\(\))\[\s*['\"]([\w.-]+)['\"]"),
    re.compile(r"request\.(?:GET|POST|COOKIES|META)\.get\(\s*['\"]([\w.-]+)['\"]"),
    re.compile(r"request\.(?:GET|POST)\[\s*['\"]([\w.-]+)['\"]"),
    re.compile(r"req\.(?:query|body|params|cookies|headers)\.([A-Za-z_$][\w$]*)"),
    re.compile(r"req\.(?:query|body|params|cookies|headers)\[\s*['\"]([\w.-]+)['\"]"),
    re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\[\s*['\"]([\w.-]+)['\"]"),
    re.compile(r"c\.(?:Query|PostForm|Param|DefaultQuery)\(\s*\"([\w.-]+)\""),
    re.compile(r"r\.(?:URL\.Query\(\)\.Get|FormValue)\(\s*\"([\w.-]+)\""),
    re.compile(r"params\[\s*:([\w]+)\s*\]"),
    re.compile(r"@RequestParam\((?:value\s*=\s*)?\"([\w.-]+)\""),
]
_FASTAPI_ARG_RE = re.compile(r"(\w+)\s*:\s*(?:str|int|float|bool|Optional\[[^\]]+\])\s*(?:=\s*(?:Query|Form|Body|Header|Cookie)\()?")


def params_in(text: str) -> list[str]:
    found: list[str] = []
    for rx in _PARAM_PATTERNS:
        for m in rx.finditer(text):
            name = m.group(1)
            if name not in found:
                found.append(name)
    return found[:30]


# --------------------------------------------------------------------------- routes

_PY_DECO_ROUTE = re.compile(
    r"^\s*@\s*([A-Za-z_][\w.]*)\.(route|get|post|put|delete|patch|options|head|api_route|websocket)"
    r"\(\s*(?:path\s*=\s*)?[rbuf]?(['\"])(.*?)\3(.*)$")
_PY_METHODS = re.compile(r"methods\s*=\s*[\[\(]([^\]\)]*)[\]\)]")
_PY_DEF = re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
_PY_BP = re.compile(r"(\w+)\s*=\s*(?:Blueprint|APIRouter)\((.*)\)")
_PY_PREFIX = re.compile(r"(?:url_prefix|prefix)\s*=\s*['\"]([^'\"]*)['\"]")
_PY_INCLUDE = re.compile(r"\.(?:register_blueprint|include_router)\(\s*([\w.]+)(.*)\)")
_PY_ADD_RULE = re.compile(r"\b(\w+)\.add_url_rule\(\s*[rbuf]?(['\"])(.*?)\2(.*)$")
_PY_VIEW_FUNC = re.compile(r"view_func\s*=\s*([\w.]+)")
_DJ_PATH = re.compile(r"\b(path|re_path|url)\(\s*r?(['\"])(.*?)\2\s*,\s*([\w.]+)")

_JS_ROUTE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\.(get|post|put|delete|patch|all|options|head)\(\s*(['\"`])(/[^'\"`]*)\3\s*(,.*)?$")
_JS_ROUTE_OPEN = re.compile(r"\b([A-Za-z_$][\w$]*)\.(get|post|put|delete|patch|all|options|head)\(\s*$")
_JS_ROUTE_CHAIN = re.compile(r"\b([A-Za-z_$][\w$]*)\.route\(\s*(['\"`])(/[^'\"`]*)\2\s*\)")
_JS_CHAINED_VERB = re.compile(r"\.(get|post|put|delete|patch|all|options|head)\(")
_JS_USE = re.compile(r"\b([A-Za-z_$][\w$]*)\.use\(\s*(['\"`])(/[^'\"`]*)\2\s*,\s*(.*)\)")
_JS_ROUTER_DECL = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:express\.)?Router\(")
_JS_REQUIRE = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)")
_JS_IMPORT = re.compile(r"import\s+([A-Za-z_$][\w$]*)\s+from\s+['\"]([^'\"]+)['\"]")
_JS_IDENT = re.compile(r"[A-Za-z_$][\w$.]*")
_NEXT_EXPORT = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b")

_GO_ROUTE = re.compile(
    r"\b(\w+)\.(GET|POST|PUT|DELETE|PATCH|Get|Post|Put|Delete|Patch|HandleFunc|Handle|Any)\(\s*\"(/[^\"]*)\"\s*,\s*([\w.]+)")
_GO_METHODS = re.compile(r"\.Methods\(\s*\"([A-Z]+)\"")
_JAVA_MAP = re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*\"([^\"]*)\"")
_JAVA_MAP_BARE = re.compile(r"@(Get|Post|Put|Delete|Patch)Mapping\b(?:\s*\(\s*\)|\s*\((?![^)]*(?:value|path)\s*=)[^)\"]*\)|(?!\s*\())")
_JAVA_METHOD = re.compile(r"(?:public|private|protected)\s+[\w<>\[\], ?]+\s+(\w+)\s*\(")
_PHP_LARAVEL = re.compile(r"Route::(get|post|put|delete|patch|any|match)\(\s*['\"](/?[^'\"]*)['\"]\s*,\s*(.*)\)")
_RB_RESOURCES = re.compile(r"^\s*(resources?)\s+:(\w+)(.*)$")
_RB_ROUTE = re.compile(r"^\s*(get|post|put|patch|delete)\s+['\"](/[^'\"]*)['\"](?:\s*,\s*to:\s*['\"]([^'\"]+)['\"])?(\s+do)?")


def _route(method, path, handler, file, line, framework, middleware=(), params=()):
    mw = [m for m in middleware if m][:8]
    guard = [m for m in mw if AUTH_HINT_RE.search(m)]
    return {
        "method": method.upper(),
        "path": norm_path(path) if path.startswith("/") or not path.startswith("^") else path,
        "handler": handler or "(anonymous)",
        "file": file,
        "line": line,
        "framework": framework,
        "middleware": mw,
        "auth": ("guard: " + ", ".join(guard)) if guard else "none seen",
        "params": list(params)[:20],
    }


def _python_block(lines: list[str], start: int, indent: int) -> str:
    out = []
    for j in range(start + 1, min(len(lines), start + 400)):
        ln = lines[j]
        if ln.strip() and (len(ln) - len(ln.lstrip())) <= indent and not ln.lstrip().startswith(("#", ")", "]")):
            break
        out.append(ln)
    return "\n".join(out)


def extract_python(rel: str, text: str, prefixes: dict) -> list[dict]:
    lines = text.splitlines()
    local_prefix: dict[str, str] = {}
    for m in _PY_BP.finditer(text):
        pm = _PY_PREFIX.search(m.group(2))
        local_prefix[m.group(1)] = pm.group(1) if pm else ""
    routes = []
    i = 0
    while i < len(lines):
        m = _PY_DECO_ROUTE.match(lines[i])
        if not m:
            i += 1
            continue
        obj, verb, _, path, rest = m.groups()
        line_no = i + 1
        if verb in ("route", "api_route"):
            mm = _PY_METHODS.search(rest) or (_PY_METHODS.search(lines[i + 1]) if i + 1 < len(lines) else None)
            methods = re.findall(r"['\"](\w+)['\"]", mm.group(1)) if mm else ["GET"]
        elif verb == "websocket":
            methods = ["WS"]
        else:
            methods = [verb.upper()]
        decorators: list[str] = []
        j = i + 1
        handler, indent, def_idx = "", 0, i
        while j < len(lines) and j < i + 30:
            s = lines[j].strip()
            dm = _PY_DEF.match(lines[j])
            if dm:
                handler, indent, def_idx = dm.group(2), len(dm.group(1)), j
                break
            if s.startswith("@"):
                if _PY_DECO_ROUTE.match(lines[j]):
                    pass
                else:
                    decorators.append(s[1:].split("(")[0])
            j += 1
        body = lines[def_idx] + "\n" + _python_block(lines, def_idx, indent) if handler else ""
        sig = lines[def_idx] if handler else ""
        deps = re.findall(r"Depends\(\s*([\w.]+)", body[:2000])
        decorators += deps
        params = params_in(body) + [a for a in _FASTAPI_ARG_RE.findall(sig) if a not in ("self", "request", "db")]
        prefix = local_prefix.get(obj, "") or prefixes.get(obj, "")
        framework = "fastapi" if verb in ("api_route", "websocket") or "Depends(" in body or "APIRouter" in text else "flask"
        for meth in methods:
            routes.append(_route(meth, join_paths(prefix, path), handler, rel, line_no, framework, decorators, params))
        i = j if j > i else i + 1
    for idx, ln in enumerate(lines):
        m = _PY_ADD_RULE.search(ln)
        if not m:
            continue
        obj, _, path, rest = m.groups()
        mm = _PY_METHODS.search(rest)
        methods = re.findall(r"['\"](\w+)['\"]", mm.group(1)) if mm else ["GET"]
        vf = _PY_VIEW_FUNC.search(rest)
        handler = vf.group(1) if vf else ""
        prefix = local_prefix.get(obj, "") or prefixes.get(obj, "")
        for meth in methods:
            routes.append(_route(meth, join_paths(prefix, path), handler, rel, idx + 1, "flask"))
    for m in _DJ_PATH.finditer(text):
        if "urlpatterns" not in text:
            break
        line_no = text.count("\n", 0, m.start()) + 1
        raw = m.group(3)
        path = raw if m.group(1) == "path" else raw.strip("^$")
        routes.append(_route("ANY", "/" + path, m.group(4), rel, line_no, "django"))
    return routes


def extract_js(rel: str, text: str, mounts: dict) -> list[dict]:
    routes = []
    lines = text.splitlines()
    for idx, ln in enumerate(lines):
        m = _JS_ROUTE.search(ln)
        if not m and _JS_ROUTE_OPEN.search(ln):
            # app.get(\n  '/path',\n  handler): the path on a following line.
            m = _JS_ROUTE.search(ln.rstrip() + " " + " ".join(x.strip() for x in lines[idx + 1: idx + 4]))
        if not m:
            ch = _JS_ROUTE_CHAIN.search(ln)
            if ch and ch.group(1) not in ("axios", "http", "https", "fetch", "request", "superagent", "got", "client", "api", "$", "cy"):
                # app.route('/x').get(h).post(h2): the verbs chained on this and the following lines.
                tail = ln[ch.end():]
                j = idx + 1
                while j < len(lines) and j < idx + 12 and lines[j].lstrip().startswith("."):
                    tail += " " + lines[j]
                    j += 1
                prefix = mounts.get(ch.group(1), "")
                for verb in dict.fromkeys(_JS_CHAINED_VERB.findall(tail)):
                    routes.append(_route(verb, join_paths(prefix, ch.group(3)), "(anonymous)", rel, idx + 1, "express",
                                         (), params_in("\n".join(lines[idx: idx + 40]))))
            continue
        obj, verb, _, path, rest = m.groups()
        if obj in ("axios", "http", "https", "fetch", "request", "superagent", "got", "client", "api", "$", "cy"):
            continue
        ctx = (rest or "") + " " + " ".join(lines[idx + 1: idx + 3])
        idents = [t for t in _JS_IDENT.findall(ctx.split("=>")[0]) if t not in (
            "async", "function", "req", "res", "next", "request", "response", "ctx", "await", "return", "const")]
        handler = idents[-1] if idents else "(anonymous)"
        middleware = idents[:-1] if len(idents) > 1 else []
        body = "\n".join(lines[idx: idx + 60])
        prefix = mounts.get(obj, "")
        routes.append(_route(verb, join_paths(prefix, path), handler, rel, idx + 1, "express",
                             middleware, params_in(body)))
    # Next.js route handlers and API pages.
    parts = rel.split("/")
    base = os.path.basename(rel)
    if re.fullmatch(r"route\.(ts|js|tsx|jsx|mjs)", base) and "app" in parts:
        segs = parts[parts.index("app") + 1:-1]
        segs = [s for s in segs if not (s.startswith("(") and s.endswith(")")) and not s.startswith("@")]
        url = "/" + "/".join(segs)
        for m in _NEXT_EXPORT.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            routes.append(_route(m.group(1), url, m.group(1), rel, line_no, "nextjs", (), params_in(text)))
    elif "pages" in parts and "api" in parts and re.search(r"\.(ts|js|tsx|jsx)$", base):
        k = parts.index("pages")
        segs = parts[k + 1:]
        segs[-1] = re.sub(r"\.(ts|js|tsx|jsx)$", "", segs[-1])
        if segs[-1] == "index":
            segs = segs[:-1]
        routes.append(_route("ANY", "/" + "/".join(segs), "default", rel, 1, "nextjs", (), params_in(text)))
    return routes


def extract_other(rel: str, text: str, lang: str) -> list[dict]:
    routes = []
    lines = text.splitlines()
    if lang == "go":
        for idx, ln in enumerate(lines):
            m = _GO_ROUTE.search(ln)
            if not m:
                continue
            obj, verb, path, handler = m.groups()
            meth = verb.upper() if verb.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH") else "ANY"
            mm = _GO_METHODS.search(ln)
            if mm:
                meth = mm.group(1)
            routes.append(_route(meth, path, handler, rel, idx + 1, "go", (), params_in("\n".join(lines[idx: idx + 40]))))
    elif lang in ("java", "kotlin"):
        class_prefix = ""
        for idx, ln in enumerate(lines):
            m = _JAVA_MAP.search(ln)
            if m:
                kind, path = m.groups()
            else:
                bare = _JAVA_MAP_BARE.search(ln)
                if not bare:
                    continue
                kind, path = bare.group(1), ""   # the class prefix alone
            nxt = "\n".join(lines[idx + 1: idx + 6])
            if re.search(r"\bclass\s+\w+", nxt) and kind == "Request":
                class_prefix = path
                continue
            mm = _JAVA_METHOD.search(nxt)
            meth = "ANY" if kind == "Request" else kind.upper()
            routes.append(_route(meth, join_paths(class_prefix, path), mm.group(1) if mm else "", rel, idx + 1,
                                 "spring", (), params_in("\n".join(lines[idx: idx + 40]))))
    elif lang == "php":
        for idx, ln in enumerate(lines):
            m = _PHP_LARAVEL.search(ln)
            if m:
                routes.append(_route(m.group(1) if m.group(1) not in ("any", "match") else "ANY",
                                     "/" + m.group(2).lstrip("/"), m.group(3)[:80], rel, idx + 1, "laravel"))
    elif lang == "ruby":
        for idx, ln in enumerate(lines):
            rm = _RB_RESOURCES.match(ln) if rel.endswith("routes.rb") else None
            if rm:
                routes += _rails_resources(rm.group(1), rm.group(2), rm.group(3), rel, idx + 1)
                continue
            m = _RB_ROUTE.match(ln)
            if m:
                routes.append(_route(m.group(1), m.group(2), m.group(3) or "(block)", rel, idx + 1,
                                     "sinatra" if m.group(4) else "rails", (), params_in("\n".join(lines[idx: idx + 30]))))
    return routes


_RAILS_ACTIONS = (  # action, method, suffix (plural resources)
    ("index", "GET", ""), ("new", "GET", "/new"), ("create", "POST", ""), ("show", "GET", "/:id"),
    ("edit", "GET", "/:id/edit"), ("update", "PATCH", "/:id"), ("update", "PUT", "/:id"), ("destroy", "DELETE", "/:id"),
)


def _rails_resources(kind: str, name: str, rest: str, rel: str, line: int) -> list[dict]:
    """`resources :users` (and `resource :profile`) -> the conventional routes, honouring only:/except:.
    Nesting under a `do` block is not followed (best effort)."""
    only = re.search(r"only:\s*\[([^\]]*)\]|only:\s*:(\w+)", rest)
    excp = re.search(r"except:\s*\[([^\]]*)\]|except:\s*:(\w+)", rest)
    names = lambda m: set(re.findall(r"\w+", (m.group(1) or m.group(2) or ""))) if m else None  # noqa: E731
    keep, drop = names(only), names(excp) or set()
    out = []
    for action, method, suffix in _RAILS_ACTIONS:
        if kind == "resource":  # singular: no index, no :id
            if action == "index":
                continue
            suffix = suffix.replace("/:id", "")
        if (keep is not None and action not in keep) or action in drop:
            continue
        out.append(_route(method, f"/{name}{suffix}", f"{name}#{action}", rel, line, "rails"))
    return out


def plain_php_routes(files: list[dict], texts: dict) -> list[dict]:
    """A PHP app with no router: every .php file under the web root is its own route."""
    out = []
    for f in files:
        if not f["path"].endswith(".php"):
            continue
        text = texts.get(f["path"]) or ""
        rel = f["path"]
        for root in ("public/", "www/", "html/", "htdocs/", "web/", "src/"):
            if rel.startswith(root):
                rel = rel[len(root):]
                break
        out.append(_route("ANY", "/" + rel, "(file)", f["path"], 1, "php", (), params_in(text)))
    return out


# --------------------------------------------------------------------------- leads

def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.I)


SINK_RULES: list[tuple[str, str, re.Pattern]] = [
    ("cmd", "os.system/popen", _rx(r"\bos\.(system|popen|exec[lv]p?e?)\s*\(")),
    ("cmd", "subprocess shell=True", _rx(r"subprocess\.(run|call|Popen|check_output|check_call)\(.*shell\s*=\s*True")),
    ("cmd", "child_process", _rx(r"\b(child_process|execSync|exec|spawnSync)\s*\(\s*(`|['\"][^'\"]*['\"]\s*\+|\w)")),
    ("cmd", "php exec", _rx(r"\b(system|shell_exec|passthru|proc_open|popen)\s*\(\s*\$")),
    ("cmd", "go exec.Command", _rx(r"exec\.Command(Context)?\(")),
    ("code", "eval/exec", _rx(r"(?<![\w.])(eval|exec)\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))")),
    ("code", "new Function", _rx(r"new\s+Function\s*\(")),
    ("sqli", "f-string SQL", _rx(r"\.(execute|executemany|raw|query)\(\s*f['\"]")),
    ("sqli", "SQL string concat", _rx(r"(execute|query|raw|executeQuery|exec)\(\s*['\"`][^'\"`]*(select|insert|update|delete|where|order by)[^'\"`]*['\"`]\s*(\+|%|\.format)")),
    ("sqli", "template SQL", _rx(r"(query|execute|raw)\(\s*`[^`]*(select|insert|update|delete|where|order by)[^`]*\$\{")),
    ("sqli", "SQL %/format", _rx(r"['\"][^'\"]*(select|insert|update|delete)\s[^'\"]*%s?[^'\"]*['\"]\s*(%|\.format\()")),
    ("sqli", "php query var", _rx(r"(mysqli_query|->query|pg_query|->exec)\s*\(.*\$\w+")),
    ("sqli", "go Sprintf SQL", _rx(r"\.(Query|Exec|QueryRow)\(\s*fmt\.Sprintf")),
    ("ssrf", "python http client", _rx(r"\b(requests\.(get|post|put|delete|request|head)|httpx\.(get|post|request)|urlopen|urllib\.request\.urlopen|urllib3\.\w+\.request)\s*\(")),
    ("ssrf", "js http client", _rx(r"\b(fetch|axios\.(get|post|request)|axios|got|needle|superagent\.get|http\.get|https\.get|request)\s*\(\s*(?!['\"`]https?://)")),
    ("ssrf", "php url fetch", _rx(r"\b(curl_setopt.*CURLOPT_URL|file_get_contents\s*\(\s*\$)")),
    ("ssrf", "go http.Get", _rx(r"\bhttp\.(Get|Post|NewRequest)\(")),
    ("ssrf", "raw socket", _rx(r"\b(socket\.create_connection|getaddrinfo|net\.Dial)\s*\(")),
    ("file", "open with variable", _rx(r"(?<![\w.])open\(\s*(?!['\"])[\w.\[\]'\"+ ]*(path|file|name|request|req|arg)")),
    ("file", "send_file", _rx(r"\b(send_file|send_from_directory|FileResponse|sendFile|res\.download)\s*\(")),
    ("file", "fs read with input", _rx(r"fs\.(readFile|readFileSync|createReadStream)\(\s*(?!['\"`])")),
    ("file", "php include", _rx(r"\b(include|require)(_once)?\s*\(?\s*\$")),
    ("file", "path join with input", _rx(r"(os\.path\.join|path\.join|filepath\.Join)\(.*(request|req\.|params|query|args)")),
    ("deser", "pickle/marshal", _rx(r"\b(pickle|cPickle|marshal|dill|jsonpickle)\.loads?\s*\(")),
    ("deser", "yaml.load", _rx(r"\byaml\.(load|unsafe_load)\s*\((?!.*Safe)")),
    ("deser", "unserialize", _rx(r"\b(unserialize|node-serialize|ObjectInputStream|Marshal\.load|YAML\.load)\b")),
    ("ssti", "render_template_string", _rx(r"\b(render_template_string|Template\(\s*(request|f['\"]))")),
    ("ssti", "jinja from string", _rx(r"\b(Environment\(.*\)\.from_string|from_string\s*\()")),
    ("xss", "unescaped html", _rx(r"(innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(|\|\s*safe\b|mark_safe\(|Markup\(|<%-|\{\{\{)")),
    ("xss", "response with input", _rx(r"(res\.send|res\.write|make_response|HttpResponse)\(.*(req\.|request\.)")),
    ("xxe", "xml entity parsing", _rx(r"(resolve_entities\s*=\s*True|XMLParser\(.*load_dtd|noent\s*:\s*true|DocumentBuilderFactory|xml\.dom\.minidom\.parseString|etree\.fromstring)")),
    ("redirect", "redirect with input", _rx(r"(redirect|res\.redirect|HttpResponseRedirect)\(\s*(request\.|req\.|params|args)")),
    ("authn", "jwt without verification", _rx(r"(verify_signature['\"]?\s*:\s*False|verify\s*=\s*False.*jwt|algorithms\s*=\s*\[[^\]]*none|jwt\.decode\([^)]*options)")),
    ("authn", "weak hash for passwords", _rx(r"\b(md5|sha1)\s*\(.*(pass|pwd)")),
    ("config", "debug enabled", _rx(r"(app\.run\(.*debug\s*=\s*True|^\s*DEBUG\s*=\s*True|app\.debug\s*=\s*True)")),
    ("config", "tls verification off", _rx(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)")),
]

SECRET_RULES: list[tuple[str, re.Pattern]] = [
    ("aws access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    # Provider tokens with a fixed prefix: a lead whatever the variable is called (whole match redacted).
    ("provider token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}"
                                  r"|xox[abpr]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35})")),
    ("credential in URL", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/'\"]+:[^@\s'\"]+@")),
    ("hardcoded secret", re.compile(
        r"(?i)\b([\w.-]*(?:secret|passw(?:or)?d|pwd|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|token|jwt[_-]?key|signing[_-]?key|private[_-]?key)[\w.-]*)['\"]?\s*[:=]\s*[rbu]?['\"]([^'\"\s]{4,})['\"]")),
    ("flask secret_key", re.compile(r"(?i)\bsecret_key\s*=\s*['\"]([^'\"]{3,})['\"]")),
    # config['SECRET_KEY'] = '...', settings["JWT_SECRET"] = "...": the key is a subscript.
    ("hardcoded secret", re.compile(
        r"(?i)\[\s*['\"]([\w.-]*(?:secret|passw(?:or)?d|pwd|api[_-]?key|apikey|access[_-]?key|token|"
        r"signing[_-]?key|private[_-]?key)[\w.-]*)['\"]\s*\]\s*=\s*[rbu]?['\"]([^'\"]{4,})['\"]")),
]
#: Token shapes redacted in every snippet, whatever rule made the line a lead.
_TOKEN_SHAPES = [
    re.compile(r"(?i)\b(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{8,})"),
    re.compile(r"\b(eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*)"),
    re.compile(r"\b((?:gh[pousr]|github_pat|glpat|xox[abpr]|sk|sk_live|rk_live)[-_][A-Za-z0-9_-]{10,})"),
]
_PLACEHOLDER = re.compile(r"(?i)^(x+|\*+|changeme|change-me|your[_-]?\w*|example\w*|<[^>]+>|\$\{[^}]+\}|%\(\w+\)s|\{\{.*\}\}|todo|none|null|test|dummy)$")


#: Rules whose last group is the secret value; any other rule's whole match is the secret.
_VALUE_GROUP_RULES = frozenset({"hardcoded secret", "flask secret_key"})


def redact(line: str) -> str:
    out = line
    for label, rx in SECRET_RULES:
        def _r(m, label=label):
            whole = m.group(0)
            val = m.group(m.lastindex) if (label in _VALUE_GROUP_RULES and m.lastindex) else whole
            if not val or len(val) < 3:
                return whole
            return whole.replace(val, f"<redacted {len(val)} chars>")
        out = rx.sub(_r, out)
    for rx in _TOKEN_SHAPES:
        out = rx.sub(lambda m: m.group(0).replace(m.group(1), f"<redacted {len(m.group(1))} chars>"), out)
    return out


def secret_values(text: str) -> list[str]:
    """The literal secret values the rules find in `text` (for scrubbing model-written text)."""
    found = []
    for line in text.splitlines():
        if len(line) > 2000:
            continue
        for label, rx in SECRET_RULES:
            for m in rx.finditer(line):
                val = m.group(m.lastindex) if (label in _VALUE_GROUP_RULES and m.lastindex) else m.group(0)
                if val and len(val) >= 6 and not _PLACEHOLDER.match(val):
                    found.append(val)
        for rx in _TOKEN_SHAPES:
            found += [m.group(1) for m in rx.finditer(line)]
    return found


def leads_in(rel: str, text: str, lang: str) -> list[dict]:
    found = []
    for idx, ln in enumerate(text.splitlines()):
        if len(ln) > 2000:
            continue
        s = ln.strip()
        if not s or s.startswith(("//", "#", "/*", "* ", "--")):
            continue
        if lang in CODE_LANGS or lang == "template":
            for cls, rule, rx in SINK_RULES:
                if rx.search(ln):
                    found.append({"kind": "sink", "class": cls, "rule": rule, "file": rel, "line": idx + 1,
                                  "snippet": redact(s)[:180]})
        for label, rx in SECRET_RULES:
            m = rx.search(ln)
            if not m:
                continue
            val = m.group(m.lastindex) if m.lastindex else m.group(0)
            if label in ("hardcoded secret", "flask secret_key") and (
                    _PLACEHOLDER.match(val or "") or re.match(r"^(os\.|process\.env|getenv|env\()", s.split("=", 1)[-1].strip())):
                continue
            name = m.group(1) if label == "hardcoded secret" else label
            found.append({"kind": "secret", "class": "secret", "rule": label, "name": name[:60], "file": rel,
                          "line": idx + 1, "snippet": redact(s)[:180]})
    return found


# --------------------------------------------------------------------------- deps

def _purl(eco: str, name: str, version: str = "") -> str:
    name = name.strip()
    v = re.sub(r"^[\^~>=<! ]+", "", (version or "").strip()).split(",")[0].strip()
    return f"pkg:{eco}/{name}" + (f"@{v}" if v and re.match(r"^[\w.+-]+$", v) else "")


def deps_of(src: Path, files: list[dict]) -> list[str]:
    purls: list[str] = []
    seen = set()

    def add(p):
        if p not in seen and len(purls) < 3000:
            seen.add(p)
            purls.append(p)

    for f in files:
        name = os.path.basename(f["path"])
        p = src / f["path"]
        try:
            if name == "package-lock.json":
                data = json.loads(p.read_text(encoding="utf-8"))
                for key, meta in (data.get("packages") or {}).items():
                    if key.startswith("node_modules/") and isinstance(meta, dict) and meta.get("version"):
                        add(_purl("npm", key.split("node_modules/")[-1], meta["version"]))
                for key, meta in (data.get("dependencies") or {}).items():
                    if isinstance(meta, dict) and meta.get("version"):
                        add(_purl("npm", key, meta["version"]))
            elif name == "package.json":
                data = json.loads(p.read_text(encoding="utf-8"))
                for sect in ("dependencies", "devDependencies"):
                    for k, v in (data.get(sect) or {}).items():
                        add(_purl("npm", k, str(v)))
            elif name.startswith("requirements") and name.endswith(".txt"):
                for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    ln = ln.split("#")[0].strip()
                    m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*(==|>=|~=)?\s*([\w.]+)?", ln)
                    if m and not ln.startswith("-"):
                        add(_purl("pypi", m.group(1).split("[")[0].lower(), m.group(3) or ""))
            elif name == "go.mod":
                for m in re.finditer(r"^\s*([\w./-]+\.[\w./-]+)\s+(v[\w.+-]+)", p.read_text(encoding="utf-8"), re.M):
                    add(_purl("golang", m.group(1), m.group(2)))
            elif name == "composer.lock":
                data = json.loads(p.read_text(encoding="utf-8"))
                for pkg in (data.get("packages") or []):
                    add(_purl("composer", pkg.get("name", ""), pkg.get("version", "")))
            elif name == "Gemfile.lock":
                for m in re.finditer(r"^    ([\w.-]+) \(([\w.]+)\)", p.read_text(encoding="utf-8"), re.M):
                    add(_purl("gem", m.group(1), m.group(2)))
            elif name == "poetry.lock":
                for m in re.finditer(r'name = "([^"]+)"\nversion = "([^"]+)"', p.read_text(encoding="utf-8")):
                    add(_purl("pypi", m.group(1).lower(), m.group(2)))
            elif name == "pom.xml":
                txt = p.read_text(encoding="utf-8", errors="replace")
                for m in re.finditer(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*(?:<version>([^<]+)</version>)?", txt):
                    add(_purl("maven", f"{m.group(1)}/{m.group(2)}", m.group(3) or ""))
        except Exception:
            continue
    return purls


FRAMEWORK_HINTS = {
    "flask": "Flask", "fastapi": "FastAPI", "django": "Django", "express": "Express", "koa": "Koa",
    "fastify": "Fastify", "next": "Next.js", "@nestjs/core": "NestJS", "spring-boot": "Spring Boot",
    "laravel/framework": "Laravel", "rails": "Rails", "sinatra": "Sinatra", "gin-gonic/gin": "Gin",
    "labstack/echo": "Echo", "go-chi/chi": "chi", "sqlalchemy": "SQLAlchemy", "psycopg2": "PostgreSQL (psycopg2)",
    "psycopg": "PostgreSQL (psycopg)", "pymongo": "MongoDB", "mongoose": "MongoDB (mongoose)", "sequelize": "Sequelize",
    "jsonwebtoken": "JWT (jsonwebtoken)", "pyjwt": "JWT (PyJWT)", "jinja2": "Jinja2", "ejs": "EJS", "pug": "Pug",
    "mysql": "MySQL", "mysql2": "MySQL", "sqlite3": "SQLite", "pg": "PostgreSQL (pg)", "redis": "Redis",
    "lxml": "lxml", "requests": "requests", "axios": "axios", "werkzeug": "Werkzeug", "gunicorn": "gunicorn",
}


def frameworks_of(deps: list[str], texts: dict, files: list[dict]) -> list[str]:
    found: list[str] = []
    names = {d.split("/", 1)[1].split("@")[0].lower() for d in deps if "/" in d}
    for key, label in FRAMEWORK_HINTS.items():
        if key in names and label not in found:
            found.append(label)
    blob = "\n".join(list(texts.values())[:400])
    for rx, label in ((r"from flask import|import flask", "Flask"), (r"from fastapi import", "FastAPI"),
                      (r"require\(['\"]express['\"]\)|from ['\"]express['\"]", "Express"),
                      (r"from django", "Django"), (r"import sqlite3", "SQLite"), (r"\bimport psycopg2", "PostgreSQL (psycopg2)"),
                      (r"<\?php", "PHP"), (r"package main", "Go"), (r"import jwt\b", "JWT (PyJWT)")):
        if label not in found and re.search(rx, blob):
            found.append(label)
    if any(os.path.basename(f["path"]).lower() == "dockerfile" for f in files):
        found.append("Docker")
    return found[:25]


# --------------------------------------------------------------------------- symbols

def symbols_of(src: Path, files: list[dict]) -> dict:
    """{name: [[file, line, kind], ...]} from tree-sitter, capped. Empty when tree-sitter is absent."""
    try:
        from cypherfix_codefix.tools.symbols_tool import _get_parser, _walk_definitions
    except Exception:
        return {}
    out: dict[str, list] = {}
    parsers: dict = {}
    count = 0
    for f in files:
        lang = TS_LANG.get(lang_of(f["path"]))
        if not lang:
            continue
        if count >= MAX_SYMBOL_FILES:
            break
        count += 1
        parser = parsers.get(lang)
        if parser is None:
            parser = parsers[lang] = _get_parser(lang) or False
        if not parser:
            continue
        try:
            tree = parser.parse((src / f["path"]).read_bytes()[:MAX_TEXT_BYTES])
            for d in _walk_definitions(tree.root_node, lang):
                lst = out.setdefault(d["name"], [])
                if len(lst) < 20:
                    lst.append([f["path"], d["start_line"], d["kind"], d["end_line"]])
        except Exception:
            continue
    return out


# --------------------------------------------------------------------------- OpenAPI

_OPENAPI_HEAD = re.compile(r"""(?m)^\s*["']?(openapi|swagger)["']?\s*:""")
_OPENAPI_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
MAX_SPEC_FILES = 20


def _spec_prefix(spec: dict) -> str:
    """The base path every route gets: Swagger 2's basePath, else the path of OpenAPI 3's first server."""
    base = spec.get("basePath")
    if isinstance(base, str) and base.startswith("/"):
        return base
    servers = spec.get("servers")
    url = servers[0].get("url") if isinstance(servers, list) and servers and isinstance(servers[0], dict) else ""
    if isinstance(url, str) and url:
        path = re.sub(r"^[a-z][a-z0-9+.-]*://[^/]*", "", url) if "://" in url else url
        if path.startswith("/") and "{" not in path:
            return path
    return ""


def _handler_location(op_id: str, spec_rel: str, files: set, symbols: dict) -> tuple:
    """`api_views.users.get_by_username` -> (api_views/users.py, the def's line). A handler the snapshot
    does not hold (a controller in another repo) points at the spec itself."""
    if "." in op_id:
        module, func = op_id.rsplit(".", 1)
        base = module.replace(".", "/")
        spec_dir = os.path.dirname(spec_rel)
        for cand in (f"{base}.py", f"{base}/__init__.py", f"{spec_dir}/{base}.py" if spec_dir else ""):
            if cand and cand in files:
                for loc in symbols.get(func, []):
                    if loc[0] == cand:
                        return cand, int(loc[1]), func
                return cand, 1, func
    return spec_rel, 0, op_id


def openapi_routes(src: Path, manifest_files: list[dict], symbols: dict) -> list[dict]:
    """Routes an OpenAPI or Swagger file declares (connexion and every spec-first framework route from it,
    not from decorators): method and path from the spec, the handler from operationId, the parameters it
    names, and its security requirement. Never raises; a file that is not a spec gives nothing."""
    import yaml

    names = {f["path"] for f in manifest_files}
    routes: list[dict] = []
    specs = 0
    for f in manifest_files:
        rel = f["path"]
        if lang_of(rel) not in ("yaml", "json") or f["size"] > MAX_TEXT_BYTES or specs >= MAX_SPEC_FILES:
            continue
        text = _read_text(src / rel)
        if not text or not _OPENAPI_HEAD.search(text[:4000]) or "paths" not in text:
            continue
        try:
            spec = json.loads(text) if rel.endswith(".json") else yaml.safe_load(text)
        except Exception:
            continue
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            continue
        specs += 1
        prefix = _spec_prefix(spec)
        lines = text.splitlines()
        global_security = spec.get("security")
        for path, item in spec["paths"].items():
            if not isinstance(path, str) or not isinstance(item, dict):
                continue
            shared = [p for p in item.get("parameters") or [] if isinstance(p, dict)]
            spec_line = next((i + 1 for i, ln in enumerate(lines) if ln.strip().strip("\"'").startswith(path)), 0)
            for method in _OPENAPI_METHODS:
                op = item.get(method)
                if not isinstance(op, dict):
                    continue
                op_id = str(op.get("operationId") or "")
                file, line, handler = _handler_location(op_id, rel, names, symbols) if op_id else (rel, 0, "")
                params = [str(p.get("name")) for p in shared + [p for p in op.get("parameters") or [] if isinstance(p, dict)]
                          if p.get("name")]
                security = op.get("security", global_security)
                schemes = sorted({k for req in security or [] if isinstance(req, dict) for k in req})
                mw = [f"openapi security: {', '.join(schemes)}"] if schemes else []
                routes.append(_route(method, join_paths(prefix, path), handler or f"{method} {path}",
                                     file, line or spec_line, "openapi", middleware=mw, params=params))
    return routes


# --------------------------------------------------------------------------- build

def build_index(src: Path, manifest_files: list[dict]) -> dict:
    files = []
    texts: dict[str, str] = {}
    for f in manifest_files:
        lang = lang_of(f["path"])
        entry = {"path": f["path"], "lang": lang, "size": f["size"]}
        if lang not in ("other",) and f["size"] <= MAX_TEXT_BYTES:
            t = _read_text(src / f["path"])
            if t is not None:
                texts[f["path"]] = t
                entry["lines"] = t.count("\n") + 1
        files.append(entry)

    # Prefixes a router gets where it is mounted (best effort: by variable / module name).
    prefixes: dict[str, str] = {}
    mounts: dict[str, str] = {}
    for rel, t in texts.items():
        lang = lang_of(rel)
        if lang == "python":
            for m in _PY_INCLUDE.finditer(t):
                pm = _PY_PREFIX.search(m.group(2))
                if pm:
                    prefixes[m.group(1).split(".")[-1]] = pm.group(1)
        elif lang in ("javascript", "typescript"):
            for m in _JS_USE.finditer(t):
                target = _JS_IDENT.findall(m.group(4))
                if target:
                    mounts[target[-1].split(".")[-1]] = m.group(3)

    routes: list[dict] = []
    for rel, t in texts.items():
        lang = lang_of(rel)
        try:
            if lang == "python":
                routes += extract_python(rel, t, prefixes)
            elif lang in ("javascript", "typescript"):
                # A router file mounted elsewhere: its routes get the mount's prefix, found by the
                # module's own name (routes/users.js mounted as `users` or `usersRouter`).
                stem = os.path.splitext(os.path.basename(rel))[0]
                local = dict(mounts)
                for m in _JS_ROUTER_DECL.finditer(t):
                    for key in (stem, stem + "Router", stem + "Routes", m.group(1)):
                        if key in mounts:
                            local[m.group(1)] = mounts[key]
                            break
                routes += extract_js(rel, t, local)
            elif lang in ("go", "java", "kotlin", "php", "ruby"):
                routes += extract_other(rel, t, lang)
        except Exception as e:
            logger.debug("route extraction failed for %s: %s", rel, e)
    if not routes and any(f["path"].endswith(".php") for f in files):
        routes = plain_php_routes(files, texts)
    symbols = symbols_of(src, manifest_files)
    # A route the code declares wins over the same route a spec declares: the code is what runs.
    declared = {(r["method"], r["path"]) for r in routes}
    try:
        routes += [r for r in openapi_routes(src, manifest_files, symbols) if (r["method"], r["path"]) not in declared]
    except Exception as e:
        logger.debug("OpenAPI route extraction failed: %s", e)
    seen = set()
    uniq = []
    for r in routes:
        key = (r["method"], r["path"], r["file"], r["line"])
        if key in seen:
            continue
        seen.add(key)
        r["id"] = f"{r['method']} {r['path']}"
        uniq.append(r)
    uniq.sort(key=lambda r: (r["path"], r["method"]))

    leads: list[dict] = []
    for rel, t in texts.items():
        lang = lang_of(rel)
        if lang in ("markdown", "text", "json", "html") and not rel.endswith((".env", ".html")):
            continue
        leads += leads_in(rel, t, lang)
        if len(leads) >= MAX_LEADS * 2:
            break
    # Secrets first, then sinks by class, so the cap keeps a spread.
    leads.sort(key=lambda d: (d["kind"] != "secret", d["class"], d["file"], d["line"]))
    deps = deps_of(src, manifest_files)
    return {
        "version": 1,
        "files": files,
        "frameworks": frameworks_of(deps, texts, files),
        "routes": uniq[:MAX_ROUTES],
        "routesTruncated": len(uniq) > MAX_ROUTES,
        "symbols": symbols,
        "leads": leads[:MAX_LEADS],
        "deps": deps,
    }
