"""The requests a page's own scripts write out: fetch, axios, jQuery, XMLHttpRequest.

A page without a <form> often sends its fields from a script. The crawlers see at most the
address of such a call, never its method or its fields. This reads both, from the HTML that
was fetched for its forms and from the script files jsluice downloaded, as text: nothing is
evaluated and nothing is requested. A call whose address is not written out is left alone.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Optional
from urllib.parse import parse_qsl, urljoin, urlsplit

from .classification import classify_endpoint, classify_parameter, infer_parameter_type

MAX_SCRIPT = 512 * 1024
MAX_FILES = 200
MAX_CALLS = 50
MAX_FIELDS = 100
MAX_VALUE = 256
#: What a hostile page can cost: the calls looked at, and the longest list of arguments read.
_MAX_TRIED = 300
_MAX_ARGUMENTS = 8 * 1024
#: `const url = BASE + "/find"` with `BASE` from another line, and no further.
_MAX_DEPTH = 4

#: The word the graph shows as the source of such an endpoint.
SOURCE = "page_script"

_CALL = re.compile(
    r"(?<![\w$.])(?:(?:window|self)\s*\.\s*)?(?P<fetch>fetch)\s*\("
    r"|(?<![\w$.])axios\s*(?:\.\s*(?P<axios>get|post|put|patch|delete|request)\s*)?\("
    r"|(?<![\w$])(?:\$|jQuery)\s*\.\s*(?P<jquery>ajax|get|post|getJSON)\s*\("
    r"|\.\s*(?P<open>open)\s*\(")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
_OPEN = {"(": ")", "[": "]", "{": "}"}
_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_DECLARED = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=(?!=)\s*")
_KEY = re.compile(r"""(?:([A-Za-z_$][\w$]*)|"([^"\\]*)"|'([^'\\]*)')\s*(?::|$)""")
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
_WRAPPED = re.compile(r"(?:encodeURIComponent|encodeURI|String|Number|parseInt|parseFloat)\s*\(")
_ELEMENT = re.compile(
    r"""(?:document\s*\.\s*(?:getElementById\s*\(\s*(["'])(?P<id>[^"']+)\1|querySelector\s*\(\s*(["'])\#(?P<css>[\w-]+)\3)"""
    r"""|(?:\$|jQuery)\s*\(\s*(["'])\#(?P<jq>[\w-]+)\5)\s*\)""")
_READ = re.compile(r"\s*\.\s*(?:value|val\s*\(\s*\))")
_TAIL = re.compile(r"(?:\s*\.\s*(?:trim|toString|toLowerCase|toUpperCase)\s*\(\s*\))+$")


class _Page(HTMLParser):
    """The inline scripts, the addresses of the others, and what every element with an id holds."""

    def __init__(self):
        super().__init__()
        self.scripts: list = []
        self.files: list = []
        self.elements: dict = {}
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        seen = dict(attrs)
        if tag == "script":
            kind = (seen.get("type") or "").strip().lower()
            runs = not kind or "javascript" in kind or kind == "module"
            self._in_script = runs and "src" not in seen
            if runs and seen.get("src"):
                self.files.append(seen["src"])
        elif seen.get("id") and tag in ("input", "textarea", "select"):
            self.elements.setdefault(seen["id"], (
                (seen.get("type") or "text").lower() if tag == "input" else tag, seen.get("value") or ""))

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.scripts.append(data)


class _Known:
    """A value the script writes out, or reads from an element of its page."""

    def __init__(self, text: Optional[str], kind: str = "", input_type: str = ""):
        self.text = text            # None: only the script knows it
        self.kind = kind            # what JSON makes of it: "integer", "number", "boolean", "array", "object"
        self.input_type = input_type


_UNKNOWN = _Known(None)


def _skip(js: str, i: int) -> int:
    """The index behind the string or comment that begins at ``i``, or ``i``."""
    c = js[i]
    if c in "\"'`":
        j = i + 1
        while j < len(js) and js[j] != c:
            j += 2 if js[j] == "\\" else 1
        return j + 1
    if js.startswith("//", i):
        end = js.find("\n", i)
        return len(js) if end < 0 else end
    if js.startswith("/*", i):
        end = js.find("*/", i)
        return len(js) if end < 0 else end + 2
    return i


def _split(js: str, i: int, separator: str = ",") -> Optional[tuple]:
    """([part], index of the closing bracket) of what follows the bracket at ``i``."""
    stack, parts, start = [_OPEN[js[i]]], [], i + 1
    j, stop = start, min(len(js), i + _MAX_ARGUMENTS)
    while j < stop:
        after = _skip(js, j)
        if after != j:
            j = after
            continue
        c = js[j]
        if c in _OPEN:
            stack.append(_OPEN[c])
        elif c in ")]}":
            if stack.pop() != c:
                return None
            if not stack:
                parts.append(js[start:j].strip())
                return [p for p in parts if p], j
        elif c == separator and len(stack) == 1:
            parts.append(js[start:j].strip())
            start = j + 1
        j += 1
    return None


class _Script:
    def __init__(self, js: str, elements: dict):
        self.js = js
        self.elements = elements
        #: name -> where its value begins, None when two lines declare it
        self.declared: dict = {}
        for found in _DECLARED.finditer(js):
            self.declared[found[1]] = None if found[1] in self.declared else found.end()

    def _bound(self, name: str) -> str:
        """The expression a name was declared with, when it is declared once."""
        at = self.declared.get(name)
        if at is None:
            return ""
        depth, j, stop = 0, at, min(len(self.js), at + _MAX_ARGUMENTS)
        while j < stop:
            after = _skip(self.js, j)
            if after != j:
                j = after
                continue
            c = self.js[j]
            if c in _OPEN:
                depth += 1
            elif c in ")]}":
                depth -= 1
            if depth < 0 or (depth == 0 and (c == ";" or c == "\n" and self.js[at:j].strip())):
                break
            j += 1
        return self.js[at:j].strip()

    def value(self, text: str, depth: int = 0) -> _Known:
        """What an expression holds, as far as the page writes it out."""
        text = _TAIL.sub("", text.strip())
        if not text or depth > _MAX_DEPTH:
            return _UNKNOWN
        if text[0] in "\"'`" and _skip(text, 0) == len(text):
            return _UNKNOWN if text[0] == "`" and "${" in text else _Known(_literal(text))
        if _NUMBER.fullmatch(text):
            return _Known(text, "number" if "." in text else "integer")
        if text in ("true", "false"):
            return _Known(text, "boolean")
        if text[0] in "[{":
            return _Known(None, "array" if text[0] == "[" else "object")
        element = _ELEMENT.match(text)
        if element:
            if not _READ.fullmatch(text, element.end()):
                return _UNKNOWN
            return self._shown(element["id"] or element["css"] or element["jq"])
        wrapped = _WRAPPED.match(text)
        if wrapped:
            inner = _split(text, wrapped.end() - 1)
            if inner and inner[0] and inner[1] == len(text) - 1:
                known = self.value(inner[0][0], depth + 1)
                number = wrapped[0][0] in "Np"
                return _Known(known.text, "number" if number else known.kind, known.input_type)
            return _UNKNOWN
        name = _NAME.match(text)
        if name and name.end() == len(text):
            return self.value(self._bound(text), depth + 1)
        if name and _READ.fullmatch(text, name.end()):
            element = _ELEMENT.fullmatch(self._bound(name[0]))
            if element:
                return self._shown(element["id"] or element["css"] or element["jq"])
        return _UNKNOWN

    def _shown(self, element: str) -> _Known:
        kind, value = self.elements.get(element, ("", ""))
        # What a hidden or a password field holds is not for the graph.
        return _Known(None if kind in ("hidden", "password") else value or None, "", kind)

    def address(self, text: str) -> str:
        """The address of a call. Behind `?name=` a part may be unknown; before it, none may."""
        out, pieces = "", self._pieces(text, 0)
        for piece in pieces:
            if isinstance(piece, dict):
                out += "&".join(f"{name}=" for name in piece)
            elif piece is not None:
                out += piece
            elif not re.search(r"[?&][\w.\[\]-]+=[^&]*$", out):
                return ""
        return out

    def _pieces(self, text: str, depth: int) -> list:
        """The parts of `BASE + "/find?q=" + value`, None for one that is not written out."""
        if depth > _MAX_DEPTH:
            return [None]
        text = text.strip()
        parts = _split(f"({text})", 0, "+")
        if not parts or not parts[0]:
            return [None]
        out: list = []
        for part in parts[0]:
            if part[0] == "`" and _skip(part, 0) == len(part):
                for at, piece in enumerate(re.split(r"\$\{([^{}]*)\}", part[1:-1])):
                    out += self._pieces(piece, depth + 1) if at % 2 else [piece]
                continue
            query = re.match(r"new\s+URLSearchParams\s*\(", part)
            if query:
                inside = _split(part, query.end() - 1)
                out.append({name: "" for name, _ in self.fields(inside[0][0])} if inside and inside[0] else None)
                continue
            if _NAME.fullmatch(part) and self._bound(part):
                out += self._pieces(self._bound(part), depth + 1)
                continue
            out.append(self.value(part, depth).text)
        return out

    def fields(self, text: str) -> list:
        """[(name, expression)] of an object written out here or bound to a name."""
        text = text.strip()
        if _NAME.fullmatch(text):
            text = self._bound(text)
        if not text.startswith("{"):
            return []
        parts = _split(text, 0)
        out: list = []
        for part in (parts[0] if parts else [])[:MAX_FIELDS]:
            key = _KEY.match(part)
            if key:
                name = key[1] or key[2] or key[3]
                # `{ city }` is `{ city: city }`.
                out.append((name, part[key.end():].strip() or name))
        return [(name, expression) for name, expression in out if name]

    def options(self, text: str) -> dict:
        return {name.lower(): expression for name, expression in self.fields(text)}

    def body(self, text: str) -> tuple:
        """(format, [(name, expression)]) of what a call sends."""
        text = text.strip()
        if _NAME.fullmatch(text) and not self._bound(text).startswith("{"):
            text = self._bound(text)
        wrapped = re.match(r"(?:(JSON\s*\.\s*stringify)|new\s+URLSearchParams|(?:\$|jQuery)\s*\.\s*param)\s*\(", text)
        if wrapped:
            inside = _split(text, wrapped.end() - 1)
            return "json" if wrapped[1] else "form", self.fields(inside[0][0]) if inside and inside[0] else []
        return "", self.fields(text)


def _literal(text: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), text[1:-1], flags=re.S)


def _request(script: _Script, call: re.Match, arguments: list, end: int) -> Optional[tuple]:
    """(method, address, body format, [(name, expression)]) of one call."""
    def text(expression: str) -> str:
        return script.value(expression).text or ""

    if call["open"]:
        # `popup.open("/help", "Help")` has no method first.
        if len(arguments) < 2 or text(arguments[0]).upper() not in _METHODS:
            return None
        sent = re.compile(r"\.\s*(?:(open)|send)\s*\(").search(script.js, end)
        inside = _split(script.js, sent.end() - 1) if sent and not sent[1] else None
        kind, fields = script.body(inside[0][0]) if inside and inside[0] else ("", [])
        return text(arguments[0]).upper(), arguments[1], kind or "form", fields

    if call["jquery"]:
        verb = call["jquery"]
        if verb == "ajax":
            options = script.options(arguments[-1])
            address = options.get("url") or (arguments[0] if len(arguments) > 1 else "")
            method = text(options.get("type") or options.get("method") or "").upper() or "GET"
            data = options.get("data", "")
        else:
            address, method = arguments[0], "POST" if verb == "post" else "GET"
            data = arguments[1] if len(arguments) > 1 else ""
        kind, fields = script.body(data)
        return method, address, kind or "form", fields

    if call["fetch"]:
        options = script.options(arguments[1]) if len(arguments) > 1 else {}
        kind, fields = script.body(options.get("body", ""))
        # An object that is not turned into text would be sent as "[object Object]".
        return text(options.get("method", "")).upper() or "GET", arguments[0], kind, fields if kind else []

    verb = call["axios"]
    if verb in ("post", "put", "patch"):
        kind, fields = script.body(arguments[1]) if len(arguments) > 1 else ("", [])
        return verb.upper(), arguments[0], kind or "json", fields
    options = script.options(arguments[0] if verb in (None, "request") else arguments[1] if len(arguments) > 1 else "")
    method = text(options.get("method", "")).upper() or (verb.upper() if verb in ("get", "delete") else "GET")
    if method == "GET":
        return method, options.get("url") or arguments[0], "", script.fields(options.get("params", ""))
    kind, fields = script.body(options.get("data", ""))
    return method, options.get("url") or arguments[0], kind or "json", fields


def read_scripts(html: str, page_url: str) -> dict:
    """{page, calls, files, elements} of one page. ``calls``, of its inline scripts:
    [{url, method, body_format, params, found_at}], only those that carry a field, with
    ``params`` [{name, position, value, type, input_type}]. Never raises."""
    page = _Page()
    try:
        page.feed(html or "")
        calls = _calls(page.scripts, page.elements, page_url)
    except Exception:  # noqa: BLE001 - a page's script is whatever its author wrote
        calls = []
    return {"page": page_url, "calls": calls, "elements": page.elements,
            "files": [_file(urljoin(page_url, src)) for src in page.files]}


def _file(url: str) -> str:
    return url.partition("#")[0].partition("?")[0]


def _calls_of_files(pages: list, files: dict) -> list:
    """The calls of the script files, each read once, with the elements of the pages that load
    it. ``files``: {address: text}."""
    out: list = []
    for address, js in sorted(files.items())[:MAX_FILES]:
        loaded_by = [page for page in pages if _file(address) in page["files"]]
        elements: dict = {}
        for page in loaded_by:
            elements = {**page["elements"], **elements}
        try:
            # A browser resolves the address of a call against the page, not the file.
            out += _calls([js], elements, loaded_by[0]["page"] if loaded_by else urljoin(address, "/"))
        except Exception:  # noqa: BLE001
            continue
    return out


def _calls(scripts: list, elements: dict, page_url: str) -> list:
    out: list = []
    tried = 0
    for js in scripts:
        script = _Script(js[:MAX_SCRIPT], elements)
        for call in _CALL.finditer(script.js):
            tried += 1
            if len(out) >= MAX_CALLS or tried > _MAX_TRIED:
                return out
            arguments = _split(script.js, call.end() - 1)
            if not arguments or not arguments[0]:
                continue
            request = _request(script, call, *arguments)
            if request is None or request[0] not in _METHODS:
                continue
            method, address, kind, fields = request
            found = _endpoint(script, page_url, method, script.address(address), kind, fields)
            if found:
                out.append(found)
    return out


def _endpoint(script: _Script, page_url: str, method: str, address: str, kind: str, fields: list) -> Optional[dict]:
    if not address:
        return None
    parts = urlsplit(urljoin(page_url, address))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    params = [{"name": name, "position": "query", "value": value[:MAX_VALUE], "type": "", "input_type": ""}
              for name, value in parse_qsl(parts.query, keep_blank_values=True)]
    position = "query" if method == "GET" else "body"
    for name, expression in fields:
        known = script.value(expression)
        value = known.text if known.text is not None and len(known.text) <= MAX_VALUE else ""
        params.append({"name": name, "position": position, "value": value, "type": known.kind,
                       "input_type": known.input_type})
    if not params:
        return None
    return {"url": f"{parts.scheme}://{parts.netloc}{parts.path or '/'}", "method": method,
            "body_format": kind if position == "body" and fields else "", "params": params, "found_at": page_url}


def merge_script_calls(pages: list, by_base_url: dict, files: Optional[dict] = None) -> int:
    """Add the calls of these pages (``read_scripts``) and of the script files to the crawl's own
    hosts, and say how many endpoints they changed. The site's own script makes them, so a route
    an API document alone declares is observed too."""
    touched = set()
    for call in [call for page in pages for call in page["calls"]] + _calls_of_files(pages, files or {}):
        parts = urlsplit(call["url"])
        base = f"{parts.scheme}://{parts.netloc}"
        if base not in by_base_url:
            continue        # a host this run has not reached
        bucket = by_base_url[base]
        entry = bucket["endpoints"].get(parts.path)
        if entry is None:
            entry = bucket["endpoints"][parts.path] = {
                "path": parts.path, "methods": [], "parameters": {}, "sample_urls": [], "urls_found": 1, "sources": []}
            bucket["summary"]["total_endpoints"] = bucket["summary"].get("total_endpoints", 0) + 1
        if call["method"] not in entry.setdefault("methods", []):
            entry["methods"].append(call["method"])
            if call["body_format"]:
                # A form that posts to the same address has said it already.
                entry["body_format"] = call["body_format"]
        params = entry["parameters"]
        for position in ("query", "body", "path"):
            params.setdefault(position, [])
        new = sum(_add(params[param["position"]], param) for param in call["params"])
        if SOURCE not in entry.setdefault("sources", []):
            entry["sources"].append(SOURCE)
        if entry.get("declared_only"):
            entry["declared_only"] = False
        counts = {position: len(params[position]) for position in ("query", "body", "path")}
        entry["parameter_count"] = {**counts, "total": sum(counts.values())}
        entry["category"] = classify_endpoint(parts.path, entry["methods"], params)
        bucket["summary"]["total_parameters"] = bucket["summary"].get("total_parameters", 0) + new
        touched.add((base, parts.path))
    return len(touched)


def _add(params: list, new: dict) -> bool:
    """One field of a call. What a crawler saw in it stays."""
    samples = [new["value"]] if new["value"] else []
    have = next((p for p in params if p.get("name") == new["name"]), None)
    if have is not None:
        if samples and not have.get("sample_values"):
            have["sample_values"] = samples
        return False
    entry = {"name": new["name"], "type": new["type"] or infer_parameter_type(new["name"], samples),
             "sample_values": samples, "category": classify_parameter(new["name"])}
    if new["input_type"] == "password":
        entry["input_type"] = "password"
    if new["input_type"] == "hidden":
        entry["form_hidden"] = True
    params.append(entry)
    return True
