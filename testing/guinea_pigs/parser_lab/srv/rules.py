"""How the lab reads a request: every value a field has in it, whichever reader would take it. The containers count with
it, and check.py judges the logs with it. Nothing here decides what a page answers."""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from typing import NamedTuple
from urllib.parse import parse_qsl

MOST_BYTES, MOST_OF_ONE_NAME, MOST_DEPTH, MOST_VALUES = 8192, 6, 5, 30

#: The field each page decides by. `/club/u/NAME` holds its one in the path.
FIELDS = {"/api/preview": "report", "/api/estimate": "report", "/badges/preview": "badge", "/labels/preview": "badge", "/handbook": "topic", "/glossary": "topic",
          "/files/check": "leaflet", "/tickets/preview": "seat", **{f"/{area}/{page}": "name" for area in ("club", "team") for page in ("join/check", "join", "enter")}}

_JSON_PAIR = re.compile(r'("(?:[^"\\]|\\.)*")\s*:\s*("(?:[^"\\]|\\.)*"|-?[\d.]+(?:[eE][+-]?\d+)?|true|false|null)', re.S)
_PART = re.compile(r'(?is)content-disposition:[^\r\n]*?\bname="([^"]*)"([^\r\n]*).*?\r?\n\r?\n(.*?)(?=\r?\n--|\Z)')
_FILE_NAME = re.compile(r"(?i)filename(?:=\"([^\"]*)\"|\*=[^']*'[^']*'([^;\s]*))")


class Value(NamedTuple):
    where: str          # address | body
    name: str           # as it stands there
    value: str


def _text(literal: str) -> str:
    if not literal.startswith('"'):
        return literal
    try:
        return json.loads(literal, strict=False)
    except ValueError:
        return literal[1:-1]


def values(query: str, kind: str, body: str) -> list[Value]:
    """Every name and value of a request. JSON is not parsed: a text that one parser refuses still holds them."""
    out = [Value("address", *pair) for pair in parse_qsl(query, keep_blank_values=True)]
    if "utf-7" in kind.lower():
        body = body.encode("ascii", "replace").decode("utf-7", "replace")
    if kind.lower().startswith("multipart/"):
        for name, rest, text in _PART.findall(body):
            files = [a or b for a, b in _FILE_NAME.findall(rest)]
            out += [Value("body", name, value) for value in (files or [text])]
    elif re.match(r"\s*(?:/\*.*?\*/\s*)?[{\[]", body, re.S):
        out += [Value("body", _text(name), str(_text(value))) for name, value in _JSON_PAIR.findall(body)]
    else:
        out += [Value("body", *pair) for pair in parse_qsl(body, keep_blank_values=True)]
    return out


def plain_name(name: str) -> str:
    """`Badge`, `badge[]`, `badge` with a zero byte behind it: one reader takes each of them for `badge`."""
    return re.sub(r"[\x00\ud800-\udfff]", "", name).replace(".", "_").removesuffix("[]").lower()


def plain_value(text: str) -> str:
    """The word a spelling stands for, by the widest reading there is."""
    text = unicodedata.normalize("NFKD", text.replace("\u0131", "i"))
    return "".join(c for c in text if not unicodedata.combining(c) and unicodedata.category(c) not in ("Cf", "Cs", "Cc")).casefold().strip()


def of_field(row: dict, field: str) -> list[Value]:
    return [v for v in values(row["query"], row["type"], row["body"]) if plain_name(v.name) == field]


def alone(row: dict, field: str, value: str) -> bool:
    """One value for the field, where the page's own form puts it, letter for letter."""
    found = of_field(row, field)
    return len(found) == 1 and found[0] == Value("address" if row["method"] == "GET" else "body", field, value) and not re.search(r"(?i)charset=(?!\"?utf-8)", row["type"])


def odd(row: dict, field: str, value: str) -> bool:
    """The request holds the value, and not in the plain way."""
    return not alone(row, field, value) and any(plain_value(v.value) == plain_value(value) for v in of_field(row, field))


def depth(text: str) -> int:
    most = now = 0
    for sign in re.sub(r'"(?:[^"\\]|\\.)*"', "", text):
        now += (sign in "{[") - (sign in "}]")
        most = max(most, now)
    return most


def too_big(length: int, query: str, kind: str, body: str) -> str:
    """Why a request asks for more than a reader needs to be asked, or ''."""
    if length > MOST_BYTES:
        return f"a body of {length} bytes"
    if body.lstrip()[:1] in ("{", "[") and depth(body) > MOST_DEPTH:
        return f"{depth(body)} levels"
    name, count = next(iter(Counter(plain_name(v.name) for v in values(query, kind, body)).most_common(1)), ("", 0))
    return f"{count} fields of the name {name[:40]}" if count > MOST_OF_ONE_NAME else ""
