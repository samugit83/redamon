"""What a field is probably used for, from its name, value, route and declaration.

A hint decides the order of the tests and tells the agent where to look. It is
never a finding, except that two different reasons for ``url_fetch`` make an
SSRF lead for the agent to prove.
"""

from __future__ import annotations

import re

from recon.helpers.resource_enum.classification import _name_words, is_url_value
from recon.injection_points.collect import BODY, Field, Target

URL_FETCH, REDIRECT, QUERY, TEMPLATE, LDAP, NOSQL = \
    "url_fetch", "redirect", "query", "template", "ldap", "nosql"
NAME, VALUE_IS_URL, DECLARED_URL, ROUTE = "name", "value_is_url", "declared_url", "route"
#: Two different reasons, or it is only a hint.
REASONS_FOR_A_LEAD = 2


def _set(words: str) -> frozenset:
    return frozenset(words.split())


_ADDRESS = _set("url uri link href")
_FETCH = _ADDRESS | _set("src source endpoint webhook callback feed rss host domain image img avatar photo "
                         "logo icon proxy remote import wsdl")
#: Where the browser goes next. The others also name a thing the server works on.
_NAVIGATION = _set("next return redirect goto continue")
_REDIRECT = _NAVIGATION | _set("dest destination target forward")
_QUERY = _set("q query search filter sort order where")
_TEMPLATE = _set("template message subject body content title comment greeting")
_LDAP_ROUTE = _set("ldap directory")
_LDAP = _LDAP_ROUTE | _set("uid cn dn ou")
_FETCH_ROUTE = _set("webhook integration pdf render screenshot convert preview unfurl oembed embed import "
                    "feed rss proxy fetch avatar thumbnail")
#: With an address word in the route as well: `url-test`, `validate/link`. The address word
#: alone is just as often the way out of the site.
_OPENS = _set("check checker test tester verify verifier validate validator ping probe scan scanner inspect "
              "inspector analyze analyzer status")
#: One of these stands in every address of another machine.
_ADDRESS_SIGN = re.compile(r"[/.:\[]")
#: What a crawler types into an empty field says nothing about the field.
_TYPED_BY_A_CRAWLER = frozenset({"katana", "zap", "test"})
#: `image_id`, `source_type`, `logo_width`: a detail of the thing, not its address.
_DETAIL = _set("id ids type name title alt text label color colour size width height format quality position "
               "version count index order sort status enabled flag mode class style key token hash date time "
               "caption description lang language")
_TRACKING = re.compile(r"(?:utm_.*|gclid|fbclid|msclkid|_ga|_gl)", re.IGNORECASE)
_JSONP = frozenset({"callback", "jsonp", "jsoncallback"})
#: `imageUrl` splits by itself, `imageurl` does not.
_GLUED = re.compile(r"([a-z]{3,})(url|uri)$")
_GLUED_HEADS = _FETCH | _REDIRECT | _set("web site page base file media video doc document picture thumbnail "
                                         "profile server service api back success cancel error homepage")
_NOT_AN_ADDRESS_TYPE = frozenset({"integer", "boolean", "email", "datetime"})
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")

_SUBTYPE_ROUTES = (("webhook", _set("webhook integration")),
                   ("document_render", _set("pdf render screenshot convert")),
                   ("media", _set("avatar thumbnail")),
                   ("link_preview", _set("preview unfurl oembed embed")),
                   ("import_feed", _set("import feed rss")))
_SUBTYPE_NAMES = (("webhook", _set("webhook callback")),
                  ("media", _set("image img avatar photo logo icon")),
                  ("import_feed", _set("feed rss import wsdl")),
                  ("link_preview", _set("link href")))


def is_tracking(name: str) -> bool:
    return bool(_TRACKING.fullmatch(name or ""))


def _one_word(word: str, known: frozenset) -> str:
    return word[:-1] if word not in known and word.endswith("s") and word[:-1] in known else word


def field_words(name: str) -> list:
    words = []
    for word in _name_words(name):
        glued = _GLUED.fullmatch(word)
        words += [glued[1], glued[2]] if glued and glued[1] in _GLUED_HEADS else [word]
    return [_one_word(w, _FETCH | _REDIRECT) for w in words]


def route_words(path: str) -> set:
    return {_one_word(w, _FETCH_ROUTE | _ADDRESS) for segment in path.split("/") for w in _name_words(segment)}


def _route_fetches(words: set) -> bool:
    return bool(words & _FETCH_ROUTE or (words & _ADDRESS and words & _OPENS))


def _holds_url(field: Field) -> bool:
    return is_url_value(field.value) or (field.held_url and not field.value)


def _is_no_address(field: Field) -> bool:
    """`image=front-door`: named like an address, and seen holding something else."""
    return bool(field.value) and field.value.lower() not in _TYPED_BY_A_CRAWLER \
        and not _ADDRESS_SIGN.search(field.value)


def _fetch_reasons(field: Field, target: Target, words: list, in_route: bool) -> list:
    """Why the server may open the address in this field, [] when nothing says so."""
    has_url = _holds_url(field)
    if not has_url and not field.declared_url:
        if field.type in _NOT_AN_ADDRESS_TYPE or _NUMBER.fullmatch(field.value):
            return []
        if words and words[-1] in _DETAIL:
            return []
        if target.method == "GET" and field.name.lower() in _JSONP:
            return []
    fetch_words = _FETCH & set(words)
    if target.body_format == "json" and field.position == BODY:
        # A script sends this and reads the answer: no browser is sent to an address in it.
        fetch_words |= (_REDIRECT - _NAVIGATION) & set(words)
    if _NAVIGATION & set(words) and not fetch_words - _ADDRESS:
        # `return_url=https://...` sends the browser there, not the server.
        return []
    if _REDIRECT & set(words) and not fetch_words and not in_route:
        return []
    reasons = []
    if fetch_words and not _is_no_address(field):
        reasons.append(NAME)
    if has_url:
        reasons.append(VALUE_IS_URL)
    if field.declared_url:
        reasons.append(DECLARED_URL)
    if in_route:
        reasons.append(ROUTE)
    return reasons


def classify(target: Target) -> None:
    """Set ``hints`` and ``hint_reasons`` of every field of the page."""
    in_route = route_words(target.path)
    for field in target.fields.values():
        field.hints, field.hint_reasons = [], []
        if is_tracking(field.name):
            continue
        words = field_words(field.name)
        named = set(words)
        jsonp = target.method == "GET" and field.name.lower() in _JSONP and not _holds_url(field)
        reasons = _fetch_reasons(field, target, words, _route_fetches(in_route))
        hints = []
        if reasons:
            hints.append(URL_FETCH)
            field.hint_reasons = reasons
        if not jsonp and (named & _REDIRECT or field.category == "redirect_params"):
            hints.append(REDIRECT)
        if named & _QUERY or field.category in ("search_params", "id_params"):
            hints.append(QUERY)
        if named & _TEMPLATE:
            hints.append(TEMPLATE)
        if named & _LDAP or in_route & _LDAP_ROUTE:
            hints.append(LDAP)
        if "[" in field.name or (target.body_format == "json" and field.position == BODY):
            hints.append(NOSQL)
        field.hints = hints


def is_ssrf_lead(field: Field) -> bool:
    return len(set(field.hint_reasons)) >= REASONS_FOR_A_LEAD


def subtype(field: Field, target: Target) -> str:
    in_route, named = route_words(target.path), set(field_words(field.name))
    for table, words in ((_SUBTYPE_ROUTES, in_route), (_SUBTYPE_NAMES, named)):
        for name, known in table:
            if words & known:
                return name
    return "generic"
