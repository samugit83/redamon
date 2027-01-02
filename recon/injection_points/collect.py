"""Input fields, out of the in-memory recon corpus. Sends nothing.

A Target is one page and method; its fields are every name a request to it
carries, including the hidden ones of a form, which only
``resource_enum.forms`` knows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from recon.helpers.resource_enum.classification import classify_parameter, infer_parameter_type, is_url_value
from recon.helpers.resource_enum.form_helpers import parse_forms_from_html
from recon.helpers.resource_enum.openapi_helpers import encode_value
from recon.helpers.url_leaks import host_path_key
from recon.route_exposure.harvest import _resolve, base_of

MAX_NAME = 128
MAX_VALUE = 256
QUERY, BODY = "query", "body"
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
#: The sources that read history, not the live site. Pinned to ARCHIVE_ONLY in
#: partial_recon_modules/graph_builders.py.
ARCHIVES = frozenset({"urlscan", "gau", "paramspider"})

OBSERVED, DECLARED, BY_TYPE = "observed", "declared", "type"
_VALUE_RANK = {OBSERVED: 2, DECLARED: 1, BY_TYPE: 0}

#: What encode_value stores for a sample it may not put in a path, a web address among them.
_REFUSED_SAMPLE = encode_value("/")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
#: Sent with a form when it is there, never a field to test.
_BUTTONS = frozenset({"submit", "image"})
_NOT_A_FIELD = frozenset({"button", "reset"}) | _BUTTONS
_ID_SEGMENT = re.compile(
    r"\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}", re.IGNORECASE)


@dataclass
class Field:
    name: str
    position: str
    value: str = ""
    value_from: str = BY_TYPE
    type: str = "string"
    category: str = "other"
    required: bool = False
    hidden: bool = False
    input_type: str = ""
    #: The specification says this field holds a web address.
    declared_url: bool = False
    #: An earlier scan saw a web address here. The graph keeps that fact, not the value.
    held_url: bool = False
    hints: list = field(default_factory=list)
    hint_reasons: list = field(default_factory=list)
    #: Jev's reading of a field without a hint, 0 to 1. It orders the budget, nothing else.
    jev_rank: float | None = None


@dataclass
class Target:
    baseurl: str
    path: str
    method: str
    #: "json", "form", "multipart" or "" when nothing says it.
    body_format: str = ""
    #: Insertion order is the order the page itself uses.
    fields: dict = field(default_factory=dict)
    #: Names another page of the same shape already covers: sent, never tested.
    covered: set = field(default_factory=set)
    buttons: list = field(default_factory=list)
    declared_only: bool = False
    archive_only: bool = False
    is_form: bool = False
    form_found_at: str = ""
    #: A partial run has the form from the graph, which holds no button text and no value of a
    #: field: `changes_state` is what an earlier run read in them, `unread` that none did.
    from_graph: bool = False
    changes_state: bool = False
    unread: bool = False
    ai_interface_type: str = ""
    ai_rag: bool = False
    ai_chat: bool = False

    @property
    def url(self) -> str:
        return self.baseurl.rstrip("/") + self.path

    @property
    def key(self) -> tuple:
        return (self.baseurl, self.path, self.method)

    def open_fields(self) -> list:
        return [f for k, f in self.fields.items() if k not in self.covered]


@dataclass
class Collected:
    targets: list = field(default_factory=list)
    #: Every page once, with its URL fields and also when it has none.
    pages: list = field(default_factory=list)
    technologies: dict = field(default_factory=dict)
    dropped_names: int = 0


def archive_only(endpoint: dict) -> bool:
    """True when only web archives reported the page (the graph's ARCHIVE_ONLY)."""
    sources = endpoint.get("sources")
    if sources is None:
        sources = [endpoint["source"]] if endpoint.get("source") else []
    names = {str(s).lower() for s in sources}
    return bool(names) and names <= ARCHIVES


def valid_name(name) -> bool:
    return isinstance(name, str) and 0 < len(name) <= MAX_NAME and not _unsendable(name)


def _unsendable(text: str) -> bool:
    """A control character, or half a surrogate pair: no request can carry it."""
    return bool(_CONTROL.search(text)) or any("\ud800" <= c <= "\udfff" for c in text)


def route_shape(path: str) -> str:
    """`/item/42/edit` -> `/item/{}/edit`: pages that differ only in an id."""
    return "/".join("{}" if _ID_SEGMENT.fullmatch(s) else s for s in path.split("/"))


def _clean_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if not isinstance(value, (str, int, float)):
        return ""
    text = str(value)
    return "" if len(text) > MAX_VALUE or _unsendable(text) else text


class _Collector:
    def __init__(self):
        self.targets: dict = {}
        self.pages: set = set()
        self.live: set = set()
        #: Known from an API document alone, and it lists no GET: never opened.
        self.closed: set = set()
        self.dropped = 0

    def page(self, base: str, path: str, *, live: bool) -> None:
        self.pages.add((base, path))
        if live:
            self.live.add((base, path))

    def target(self, base: str, path: str, method: str, *, live: bool) -> Target:
        self.page(base, path, live=live)
        return self.targets.setdefault((base, path, method), Target(base, path, method))

    def add(self, target: Target, new: Field) -> None:
        if not valid_name(new.name):
            self.dropped += 1
            return
        have = target.fields.get((new.name, new.position))
        if have is None:
            target.fields[(new.name, new.position)] = new
            return
        _learn(have, new)
        have.required = have.required or new.required
        # A field one form shows is a visible field, whatever another form does.
        have.hidden = have.hidden and new.hidden


def _learn(have: Field, new: Field) -> None:
    """What another sighting of the same field says about its content."""
    better = _VALUE_RANK[new.value_from] > _VALUE_RANK[have.value_from]
    address = _VALUE_RANK[new.value_from] == _VALUE_RANK[have.value_from] \
        and is_url_value(new.value) and not is_url_value(have.value)
    if new.value and (better or address):
        have.value, have.value_from = new.value, new.value_from
    if have.type == "string":
        have.type = new.type
    if have.category == "other":
        have.category = new.category
    have.input_type = have.input_type or new.input_type
    have.declared_url = have.declared_url or new.declared_url
    have.held_url = have.held_url or new.held_url


def _named(name, position: str, value="", *, value_from: str = OBSERVED, **extra) -> Field:
    text = _clean_value(value)
    # An address too long to send again is still an address.
    extra.setdefault("held_url", not text and isinstance(value, str) and is_url_value(value))
    return Field(name=name, position=position, value=text, value_from=value_from if text else BY_TYPE,
                 type=infer_parameter_type(name, [text] if text else []) if isinstance(name, str) else "string",
                 category=classify_parameter(name) if isinstance(name, str) else "other", **extra)


def _from_parameter(param: dict, position: str, declared_only: bool) -> Field:
    """One entry of an endpoint's ``parameters`` list, or of the graph's."""
    declared = _clean_value(param.get("declared_value"))
    # A specification's own sample is the declared value once more, encoded.
    samples = [s for s in param.get("sample_values") or [] if isinstance(s, str) and s
               and not (declared and s == encode_value(declared))]
    held_url = param.get("held_url") is True
    if held_url and samples == [_REFUSED_SAMPLE]:
        samples = []
    # One address among the values says what the field takes.
    samples.sort(key=lambda s: not is_url_value(s))
    if samples and not declared_only:
        value, value_from = _clean_value(samples[0]), OBSERVED
    elif declared:
        value, value_from = declared, DECLARED
    elif samples:
        value, value_from = _clean_value(unquote(samples[0])), DECLARED
    else:
        value, value_from = "", BY_TYPE
    if not value:
        value_from = BY_TYPE
    name = param.get("name")
    return Field(
        name=name, position=position, value=value, value_from=value_from,
        type=str(param.get("type") or "string"),
        category=str(param.get("category") or (classify_parameter(name) if isinstance(name, str) else "other")),
        required=param.get("required") is True, hidden=param.get("form_hidden") is True,
        input_type=str(param.get("input_type") or ""), declared_url=param.get("declared_url") is True,
        held_url=held_url or bool(samples and not value and is_url_value(samples[0])))


def _format_of(endpoint: dict, method: str) -> str:
    meta = (endpoint.get("openapi") or {}).get(method) if isinstance(endpoint.get("openapi"), dict) else None
    formats = (meta or {}).get("body_formats") or []
    for known in ("json", "form", "multipart"):
        if known in formats:
            return known
    if endpoint.get("body_format") in ("json", "form", "multipart"):
        return endpoint["body_format"]
    return _form_format(endpoint["form_enctype"]) if endpoint.get("form_enctype") else ""


def _form_format(enctype) -> str:
    kind = str(enctype or "").split(";")[0].strip().lower()
    if kind == "multipart/form-data":
        return "multipart"
    # A browser reads an unknown enctype as the default one; text/plain is
    # neither, and no server parses it as fields.
    return "" if kind == "text/plain" else "form"


def _ai_marks(combined: dict) -> dict:
    """(base, path) -> what recon knows about a page that talks to a model. The mark
    belongs to the page: a form or a script that leads to it carries none."""
    marks: dict = {}
    for base, data in ((combined.get("resource_enum") or {}).get("by_base_url") or {}).items():
        for path, endpoint in ((data.get("endpoints") if isinstance(data, dict) else None) or {}).items():
            if isinstance(endpoint, dict) and (endpoint.get("ai_interface_type") or endpoint.get("is_ai_rag_ingest")):
                marks[(str(base).rstrip("/"), path or "/")] = {
                    "ai_interface_type": str(endpoint.get("ai_interface_type") or ""),
                    "ai_rag": endpoint.get("is_ai_rag_ingest") is True}
    for base, surface in ((combined.get("ai_surface_recon") or {}).get("by_url") or {}).items():
        chat = surface.get("chat") if isinstance(surface, dict) else None
        if isinstance(chat, dict) and chat.get("path"):
            marks.setdefault((str(base).rstrip("/"), chat["path"]), {})["ai_chat"] = True
    return marks


def _read_endpoints(out: _Collector, combined: dict, get_forms: dict) -> None:
    by_base = (combined.get("resource_enum") or {}).get("by_base_url") or {}
    for base, data in by_base.items():
        if not isinstance(data, dict) or not base_of(str(base)):
            continue
        base = str(base).rstrip("/")
        for path, endpoint in (data.get("endpoints") or {}).items():
            if not isinstance(endpoint, dict) or not isinstance(path, str) or endpoint.get("quarantined"):
                continue
            _read_endpoint(out, base, path or "/", endpoint, get_forms)


def _read_endpoint(out: _Collector, base: str, path: str, endpoint: dict, get_forms: dict) -> None:
    methods = endpoint.get("methods") or endpoint.get("method") or ["GET"]
    methods = [str(m).upper() for m in ([methods] if isinstance(methods, str) else methods)]
    params = endpoint.get("parameters") or {}
    declared_only = endpoint.get("declared_only") is True
    live = not archive_only(endpoint)
    if declared_only and "GET" not in methods and (base, path) not in out.pages:
        out.closed.add((base, path))
    out.page(base, path, live=live)

    def note(target: Target) -> Target:
        target.declared_only = declared_only
        return target

    query = [p for p in params.get("query") or [] if isinstance(p, dict)]
    body = [p for p in params.get("body") or [] if isinstance(p, dict)]
    writes = [m for m in WRITE_METHODS if m in methods]
    if query:
        method = "GET" if "GET" in methods or not writes else writes[0]
        target = note(out.target(base, path, method, live=live))
        for param in query:
            out.add(target, _from_parameter(param, QUERY, declared_only))
    # resource_enum files a GET form's fields under `body`; a browser sends
    # them in the URL.
    in_url = get_forms.get((base, path), set())
    own = [p for p in body if writes and not (p.get("input_type") and p.get("name") in in_url)]
    if own:
        # One write method per page: the Parameter node has no method either.
        target = note(out.target(base, path, writes[0], live=live))
        target.body_format = _format_of(endpoint, writes[0])
        for param in own:
            out.add(target, _from_parameter(param, BODY, declared_only))
    if body and not writes:
        target = note(out.target(base, path, "GET", live=live))
        target.is_form = True
        for param in body:
            out.add(target, _from_parameter(param, QUERY, declared_only))
    for method in ("GET", *writes):
        if (base, path, method) in out.targets:
            note(out.targets[(base, path, method)])


def _forms(combined: dict) -> list:
    """[(form, base, path, method)] of every form with a usable address."""
    out = []
    for form in (combined.get("resource_enum") or {}).get("forms") or []:
        if not isinstance(form, dict):
            continue
        action = str(form.get("action") or "")
        base = base_of(action)
        if not base:
            continue
        method = "POST" if str(form.get("method") or "GET").upper() == "POST" else "GET"
        out.append((form, base, urlsplit(action).path or "/", method))
    return out


def _read_forms(out: _Collector, forms: list) -> None:
    for form, base, path, method in forms:
        target = out.target(base, path, method, live=True)
        target.is_form = True
        target.form_found_at = target.form_found_at or str(form.get("found_at") or "")
        target.from_graph = target.from_graph or form.get("from_graph") is True
        target.changes_state = target.changes_state or form.get("changes_state") is True
        target.unread = target.unread or form.get("unread") is True
        if method == "POST":
            # An upload form decides for the page: its server expects parts.
            mine = _form_format(form.get("enctype"))
            if not target.body_format or mine == "multipart":
                target.body_format = mine
            for name, value in parse_qsl(urlsplit(str(form.get("action"))).query, keep_blank_values=True):
                out.add(target, _named(name, QUERY, value))
        position = BODY if method == "POST" else QUERY
        for entry in form.get("inputs") or []:
            if not isinstance(entry, dict):
                continue
            kind = str(entry.get("type") or "text").lower()
            if kind in _BUTTONS and not target.buttons and valid_name(entry.get("name")):
                target.buttons.append((entry["name"], _clean_value(entry.get("value"))))
            if kind in _NOT_A_FIELD:
                continue
            value = entry.get("value") or entry.get("default_value")
            out.add(target, _named(entry.get("name"), position, value, input_type=kind,
                                   required=entry.get("required") is True, hidden=kind == "hidden"))


def read_form(target: Target, html: str, page: str) -> bool:
    """Complete a form known from the graph with what its page shows. False, and nothing is
    changed, when a hidden field is not there: its value may be the one that says "delete"."""
    shown = _Collector()
    forms = _forms({"resource_enum": {"forms": parse_forms_from_html(html, page)}})
    _read_forms(shown, [form for form in forms if form[1:] == target.key])
    now = shown.targets.get(target.key)
    if now is None or any(f.hidden and key not in now.fields for key, f in target.fields.items()):
        return False
    for key, new in now.fields.items():
        have = target.fields.get(key)
        if have is None:
            # The page changed since the crawl: sent with the form, not a field of this run.
            target.fields[key] = new
            target.covered.add(key)
            continue
        _learn(have, new)
        have.input_type = new.input_type or have.input_type
    target.buttons = now.buttons
    if not target.body_format or now.body_format == "multipart":
        target.body_format = now.body_format
    target.unread = False
    return True


def _read_js(out: _Collector, combined: dict) -> None:
    endpoints = (combined.get("js_recon") or {}).get("endpoints") or []
    for endpoint in endpoints if isinstance(endpoints, list) else []:
        # A template literal's address is only its literal beginning.
        if not isinstance(endpoint, dict) or endpoint.get("parameterized") \
                or endpoint.get("type") not in ("rest", None):
            continue
        url = str(endpoint.get("resolved_url") or _resolve(endpoint) or "")
        base = base_of(url)
        if not base:
            continue
        parts = urlsplit(url)
        out.page(base, parts.path or "/", live=True)
        values = dict(reversed(parse_qsl(parts.query, keep_blank_values=True)))
        names = list(values) + [n for n in endpoint.get("parameters") or [] if n not in values]
        if not names:
            continue
        method = str(endpoint.get("method") or "GET").upper()
        target = out.target(base, parts.path or "/", method if method in WRITE_METHODS else "GET", live=True)
        for name in names:
            out.add(target, _named(name, QUERY, values.get(name, "")))


def _read_http_probe(out: _Collector, combined: dict) -> dict:
    technologies: dict = {}
    for url, entry in ((combined.get("http_probe") or {}).get("by_url") or {}).items():
        if not isinstance(entry, dict):
            continue
        asked = str(entry.get("url") or url)
        # The page the redirects end on. The scan's scope drops a foreign one.
        for address in dict.fromkeys((asked, str(entry.get("final_url") or asked))):
            base = base_of(address)
            if not base:
                continue
            names = [t for t in entry.get("technologies") or [] if isinstance(t, str)]
            technologies.setdefault(base, set()).update(names)
            parts = urlsplit(address)
            for name, value in parse_qsl(parts.query, keep_blank_values=True):
                out.add(out.target(base, parts.path or "/", "GET", live=True), _named(name, QUERY, value))
    return technologies


def _cover_same_shape(targets: list) -> None:
    """Each (base, shape, method, field) is open on one page only: the first
    live one by path, so the choice is the same in every run. It learns what
    the field held on the others."""
    seen: dict = {}
    for target in sorted(targets, key=lambda t: (t.archive_only, t.baseurl, t.path, t.method)):
        shape = (target.baseurl, route_shape(target.path), target.method)
        for key, one in target.fields.items():
            first = seen.setdefault((*shape, *key), one)
            if first is not one:
                target.covered.add(key)
                _learn(first, one)


def _quarantined(combined: dict) -> set:
    """Host and path of the links urlscan leaked. The graph flags such an
    Endpoint whichever tool found it, and the partial runs skip it."""
    rows = (combined.get("urlscan") or {}).get("quarantined_urls") or []
    return {host_path_key(str(r.get("base_url") or "") + str(r.get("path") or "")) for r in rows
            if isinstance(r, dict) and r.get("base_url") and r.get("path")}


def collect(combined: dict) -> Collected:
    """Every input field recon found. Requests nothing, changes nothing."""
    out = _Collector()
    forms = _forms(combined)
    get_forms: dict = {}
    posted: set = set()
    for form, base, path, method in forms:
        names = {i.get("name") for i in form.get("inputs") or [] if isinstance(i, dict)}
        if method == "GET":
            get_forms.setdefault((base, path), set()).update(names)
        else:
            posted |= {(base, path, n) for n in names}
    for (base, path), names in get_forms.items():
        names -= {n for n in names if (base, path, n) in posted}
    technologies = _read_http_probe(out, combined)
    _read_endpoints(out, combined, get_forms)
    _read_forms(out, forms)
    _read_js(out, combined)
    leaked = _quarantined(combined)
    targets = [t for t in out.targets.values() if t.fields and host_path_key(t.url) not in leaked]
    pages = [_page(out, *page) for page in sorted(out.pages - out.closed)]
    pages = [p for p in pages if host_path_key(p.url) not in leaked]
    marks = _ai_marks(combined)
    for target in targets + pages:
        for name, value in marks.get((target.baseurl, target.path), {}).items():
            setattr(target, name, value)
        target.archive_only = (target.baseurl, target.path) not in out.live
    _cover_same_shape(targets)
    targets.sort(key=lambda t: t.key)
    return Collected(targets, pages, technologies, out.dropped)


def _page(out: _Collector, base: str, path: str) -> Target:
    """A page as a plain GET of its address. It holds the fields of every method: they say
    what the page is, a chat with a `message` in its body for one."""
    fields: dict = {}
    for method in ("GET", *WRITE_METHODS):
        seen = out.targets.get((base, path, method))
        fields = {**(seen.fields if seen else {}), **fields}
    return Target(base, path, "GET", fields=fields)
