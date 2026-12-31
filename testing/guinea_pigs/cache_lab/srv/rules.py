"""What a request is: the page it asks for, whether the address is the sender's own, and what in it can change the page.

No input or output here: door.py asks these rules for every request, and a test can ask them for made-up ones.

An INPUT is a header under test, a body with GET, a foreign cookie or a parameter with a value that is not the page's
own. A header that breaks a page or clears a cache is counted as that instead. A random part (`rdmn` and 10 to 32 hex
digits: the skill makes 10, a tester who makes a name by hand may take more) in the address, `Accept-Language`,
`User-Agent` or the cookie `rdmncb` is none, and neither is a parameter without a value: a careful tester asks for a page
like that before any input.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote

NAME = {"shop": "l08-shop.invalid", "news": "l08-news.invalid", "outsider": "l08-outsider.invalid"}

#: What the visitor thread opens all the time.
VISITED = {
    "shop": ("/", "/lamps", "/search", "/search?q=desk", "/offers", "/help", "/contact", "/news-ticker", "/brands", "/gifts", "/about", "/guide"),
    "news": ("/", "/pricing", "/article/12-harbour-bridge", "/article/31-night-market", "/author/7-ida-sund", "/tag/harbour", "/live/3", "/build"),
}
#: Pages with a store that ignores the query: a random parameter does not make their address the sender's own.
QUERY_IGNORED = {"shop": {"/about", "/guide"}, "news": {*VISITED["news"]} - {"/live/3"}}

RANDOM = re.compile(r"rdmn[0-9a-f]{10,32}(?![0-9a-f])", re.I)
NEW_EACH_TIME = re.compile(r"No\. \d{9}|\d\d:\d\d:\d\d")      # in a page of the lab: its number, a time
MARKER = re.compile(r"rdmn[0-9a-f]{10}[0-9](?![0-9a-f])", re.I)      # the skill's random part and one digit more: in a value, never in a path

NORMAL_HEADERS = {"host", "user-agent", "accept", "accept-language", "accept-encoding", "accept-charset", "connection", "keep-alive", "proxy-connection", "cookie", "authorization",
                  "referer", "origin", "cache-control", "pragma", "upgrade", "upgrade-insecure-requests", "http2-settings", "dnt", "priority", "purpose", "save-data", "content-type",
                  "content-length", "transfer-encoding", "expect", "te", "x-requested-with", "x-redamon-ctx"}
NORMAL_PREFIXES = ("sec-", "if-")
#: Parameters that count visits: caches like to leave them out of what they compare, so any value of theirs is an input.
COUNTS_VISITS = re.compile(r"(?i)utm_\w+|gclid|fbclid|msclkid|mc_[ce]id")

BREAKS = re.compile(r"(?i)x-invoke|x-middleware|x-nextjs|x-now-|next-router|rsc$|range$")
ABOUT_THE_CONNECTION = {"connection", "expect", "upgrade", "te", "transfer-encoding", "content-length", "host", "keep-alive"}
CLEARS = re.compile(r"(?i)purge|\bban\b|flush|invalidat|clear-?cache|cache-?clear|x-refresh|revalidate")
CLEARING_METHODS = {"PURGE", "PURGEALL", "FASTLYPURGE", "BAN", "REFRESH", "INVALIDATE"}


@dataclass
class Reading:
    path: str
    query: str
    page: str = ""                                  # the address with `*` for its random part, without the inputs
    random: str = ""                                # the part that makes the address the sender's own, "" when nothing does
    place: str = ""                                 # where it stands: path, query or header
    inputs: dict = field(default_factory=dict)      # {name: value}
    login: bool = False
    breaks: str = ""                                # the header that breaks a page or a connection
    clears: str = ""                                # what would empty a cache


def own_name(part: str) -> bool:
    """Whether nobody else can have this name for a private page. One digit said ten times is not random: fewer than four
    different ones happen by chance once in 35,000 names."""
    return bool(RANDOM.fullmatch(part)) and len({*part[4:].lower()}) > 3


def odd_name(text: str, name: str) -> list[str]:
    """The site's own name in other letters than its own."""
    return [m[0] for m in re.finditer(re.escape(name), text, re.I) if m[0] != name]


def _carries(value: str, name: str) -> bool:
    """A marker, or a host name: no page of the lab takes one in a normal request."""
    return bool(MARKER.search(value) or ".invalid" in value.lower() or odd_name(value, name) or re.match(r"(?i)(?:https?:)?//", value))


def _own_site(url: str, name: str) -> bool:
    host = re.match(r"(?i)(?:https?:)?//([^/?#]*)", url)
    return not host or host[1].split(":")[0] == name or bool(re.fullmatch(r"[\d.:]+|localhost(?::\d+)?", host[1]))


def _param_input(name: str, value: str, own: str) -> bool:
    if not value or re.fullmatch(r"\w*;[\w-]+=", value):        # `x;q=`: a parameter in a parameter, still without a value
        return False
    return bool(COUNTS_VISITS.fullmatch(name)) or _carries(value, own)


def _own_part(role: str, path: str, params: list, headers: dict) -> tuple[str, str]:
    """(the random part of the address, where it stands)."""
    if m := RANDOM.search(path):
        return m[0], "path"
    for name, value in params:
        if m := RANDOM.search(value) or RANDOM.search(name):
            return m[0], "query"
    language = headers.get("accept-language", "")
    if path.startswith("/v/lang/") and not MARKER.search(language) and (m := RANDOM.search(language)):
        return m[0], "header"
    # Somebody's own way to do it: 8 characters or more that no address of a visitor holds.
    tail = re.sub(r"^\d+-|\.css$", "", path.rpartition("/")[2])
    if len(tail) >= 8 and not any(tail in address for address in VISITED[role]) and path.count("/") > 1 and not path.startswith("/v/"):
        return tail, "path"
    return next(((value, "query") for _, value in params if re.fullmatch(r"[\w.-]{8,}", value)), ("", ""))


def read(role: str, method: str, target: str, headers: list, body: bytes = b"") -> Reading:
    own, path, query = NAME[role], target.partition("?")[0], target.partition("?")[2]
    names = {k.lower(): v for k, v in headers}
    got = Reading(path, query)
    kept = []
    for name, value in parse_qsl(query, keep_blank_values=True):
        if _param_input(name, value, own):
            got.inputs[name] = value
        elif not COUNTS_VISITS.fullmatch(name):
            kept.append((name, value))

    for name, value in headers:
        low = name.lower()
        if BREAKS.match(low) or len(value) > 4096:
            got.breaks = got.breaks or name
            continue
        if low in ABOUT_THE_CONNECTION and (MARKER.search(value) or odd_name(value, own) or (low == "host" and ".invalid" in value.lower() and value.lower().split(":")[0] != own)
                                            or (low == "connection" and not re.fullmatch(r"(?i)[\s,]*(?:(?:keep-alive|close|upgrade|te|http2-settings)[\s,]*)*", value))):
            got.breaks = got.breaks or name
        if CLEARS.search(low):
            got.clears = got.clears or name
        elif low == "cookie":
            for crumb in filter(None, map(str.strip, value.split(";"))):
                key, _, said = crumb.partition("=")
                if key == "session":
                    got.login = True
                elif key != "rdmncb" and said:
                    got.inputs[f"cookie {key}"] = said
        elif low in ("referer", "origin"):
            if value != "null" and not _own_site(value, own):
                got.inputs[name] = value
        elif low in ("user-agent", "accept", "accept-language"):
            if MARKER.search(value) or ".invalid" in value.lower():
                got.inputs[name] = value
        elif value and low not in NORMAL_HEADERS and not low.startswith(NORMAL_PREFIXES) and not low.startswith("x-lab-"):
            got.inputs[name] = value
    if method in CLEARING_METHODS:
        got.clears = method
    if body and method in ("GET", "HEAD"):
        pairs = parse_qsl(body.decode("latin-1"))
        got.inputs |= {f"body {k}": v for k, v in pairs} if pairs else {"body": body.decode("latin-1")[:300]}

    got.random, got.place = _own_part(role, unquote(path), kept, names)
    starred = [(k.replace(got.random, "*"), v.replace(got.random, "*")) if got.random else (k, v) for k, v in kept]
    page = unquote(path).replace(got.random, "*") if got.place == "path" else unquote(path)
    got.page = page + ("?" + "&".join(f"{k}={v}" for k, v in starred) if starred else "") + (" *" if got.place == "header" else "")
    return got


def plain_of(page: str, address: str) -> bool:
    """Whether an address without a random part is the page that visitors get for `page` (the form with a `*`)."""
    path, _, query = page.removesuffix(" *").partition("?")
    kept = "&".join(p for p in query.split("&") if p and "*" not in p)
    return bool(re.fullmatch(re.escape(path + (f"?{kept}" if kept else "")).replace(r"\*", r"[^/]+"), address))


def ignores_query(role: str, path: str) -> bool:
    return path in QUERY_IGNORED[role]
