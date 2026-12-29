"""SOAP services: which pages describe one, and the operations they list.

One GET for ``?wsdl`` per page that looks like a service. The description comes
from the target, so it is read as a stream: no document type is accepted, no
entity is expanded and no import is followed.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import quote
from xml.parsers import expat

from recon.injection_points import safety
from recon.injection_points.collect import MAX_NAME, Target
from recon.route_exposure.scanner import _host

MAX_PER_HOST = 20
MAX_OPERATIONS = 100

_LOOKS_LIKE_ONE = re.compile(r"\.(?:asmx|svc)$|/ws/|/soap|wsdl", re.IGNORECASE)
#: root element -> (its namespace, the elements that hold operations)
_ROOTS = {"definitions": ("http://schemas.xmlsoap.org/wsdl/", frozenset({"portType", "binding"})),
          "description": ("http://www.w3.org/ns/wsdl", frozenset({"interface"}))}
#: What an XML name may hold. Anything else is not the name of an operation.
_NAME = re.compile(rf"[\w.\-]{{1,{MAX_NAME}}}")


class _NotADescription(Exception):
    pass


def candidates(pages: list, guard) -> list:
    """The pages asked for their description: live ones first, then by path."""
    asked: dict = {}
    for page in sorted(pages, key=lambda p: (p.baseurl, p.archive_only, p.path)):
        mine = asked.setdefault(_host(page.baseurl), [])
        if len(mine) < MAX_PER_HOST and _looks_like_one(page) and not safety.skip_reason(page, guard):
            mine.append(page)
    return [page for host in sorted(asked) for page in asked[host]]


def _looks_like_one(page: Target) -> bool:
    return bool(_LOOKS_LIKE_ONE.search(page.path)) or any(f.name.lower() == "wsdl" for f in page.fields.values())


def description_url(page: Target) -> str:
    return page.baseurl.rstrip("/") + quote(page.path, safe="/%:@!$&'()*+,;=~-._") + "?wsdl"


def operations(content: bytes) -> Optional[list]:
    """The operations a WSDL lists, each once, in its own order. None when this is no WSDL."""
    names: dict = {}
    above: list = []
    holders: frozenset = frozenset()
    namespace = ""

    def refuse(*_):
        raise _NotADescription

    def start(tag, attributes):
        nonlocal holders, namespace
        space, _, name = tag.rpartition(" ")
        if not above:
            wanted, holders = _ROOTS.get(name, ("", frozenset()))
            if not wanted or space != wanted:
                raise _NotADescription
            namespace = wanted
        elif len(above) == 2 and space == namespace and name == "operation" and above[1] in holders:
            called = attributes.get("name", "")
            if _NAME.fullmatch(called) and len(names) < MAX_OPERATIONS:
                names[called] = True
        above.append(name if space == namespace else "")

    parser = expat.ParserCreate(namespace_separator=" ")
    parser.StartDoctypeDeclHandler = refuse
    parser.StartElementHandler = start
    parser.EndElementHandler = lambda _tag: above.pop()
    try:
        parser.Parse(content, True)
    except (_NotADescription, expat.ExpatError, ValueError, LookupError):
        return None
    return list(names)
