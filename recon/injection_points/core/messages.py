"""Known error texts of databases, XPath engines, directories and template engines.

``messages.json`` is generated (tooling/scripts/import_injection_point_lists.py).
A literal is found with ``in``; an expression runs only on slices around its fixed
piece. One by one over a whole reply the list costs seconds on a hostile page.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).with_name("messages.json")
#: Which family names a reply that carries several.
FAMILIES = ("sql", "xpath", "ldap", "template")
MAX_OCCURRENCES = 20
_CACHE = 256


@dataclass(frozen=True)
class Message:
    text: str
    family: str
    engine: str = ""


class MessageList:
    """``loaded`` is false when the file is missing or damaged: nothing is recognised
    then, and every proof that needs no list still works."""

    def __init__(self, path=DEFAULT_PATH):
        self.loaded = False
        self._literals: list = []
        self._keys: OrderedDict = OrderedDict()     # key -> [(compiled, window, Message)]
        self._seen: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
            literals = [(row["text"], Message(row["text"], row["family"], row.get("engine", "")))
                        for row in document["literals"]]
            keys: OrderedDict = OrderedDict()
            for row in document["patterns"]:
                keys.setdefault(row["key"], []).append(
                    (re.compile(row["regex"], re.I), int(row["window"]),
                     Message(row["regex"], row["family"], row.get("engine", ""))))
        except (OSError, ValueError, KeyError, TypeError, re.error):
            return
        if not literals or not keys:
            return
        self._literals, self._keys = literals, keys
        self.loaded = True

    def find(self, body: str) -> frozenset:
        """Every message of a reply. Each distinct body is read once."""
        if not self.loaded or not body:
            return frozenset()
        digest = hashlib.sha1(body.encode("utf-8", "replace"), usedforsecurity=False).digest()
        with self._lock:
            if digest in self._seen:
                self._seen.move_to_end(digest)
                return self._seen[digest]
        found = self._read(html.unescape(body).lower())
        with self._lock:
            self._seen[digest] = found
            while len(self._seen) > _CACHE:
                self._seen.popitem(last=False)
        return found

    def _read(self, text: str) -> frozenset:
        found = {message for literal, message in self._literals if literal in text}
        for key, rows in self._keys.items():
            at = text.find(key)
            if at < 0:
                continue
            places = []
            while at >= 0 and len(places) < MAX_OCCURRENCES:
                places.append(at)
                at = text.find(key, at + len(key))
            for expression, window, message in rows:
                end = -1
                for place in places:
                    if place + window <= end:
                        continue            # inside the slice just searched
                    end = place + 2 * window
                    if expression.search(text, max(0, place - window), end):
                        found.add(message)
                        break
        return frozenset(found)


def name(messages: frozenset) -> tuple:
    """(family, engine) of a set of messages: the first family present, and its engine
    when the messages that name one agree."""
    for family in FAMILIES:
        engines = {m.engine for m in messages if m.family == family}
        if engines:
            engines.discard("")
            return family, engines.pop() if len(engines) == 1 else ""
    return "", ""
