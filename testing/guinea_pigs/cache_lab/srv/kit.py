"""What the pages of both sites are made of: a request, an answer, a page with a number of its own, a store of finished pages."""

from __future__ import annotations

import html
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

from rules import NAME, NEW_EACH_TIME

ROLE = os.environ["ROLE"]
OWN = NAME[ROLE]
KEPT = {"Cache-Control": "public, max-age=60"}
NEVER_KEPT = {"Cache-Control": "private, no-store"}


@dataclass
class Req:
    method: str
    path: str
    query: str = ""
    headers: dict = field(default_factory=dict)      # names in small letters
    body: bytes = b""
    fresh: bool = False                              # past every store: what a page looks like when nobody sent anything

    @property
    def params(self) -> dict:
        return dict(parse_qsl(self.query, keep_blank_values=True))

    @property
    def form(self) -> dict:
        return dict(parse_qsl(self.body.decode("latin-1"), keep_blank_values=True))

    @property
    def host(self) -> str:
        """The name the page's links are made with. A front that forwards tells the app the name the browser asked for."""
        return self.headers.get("x-forwarded-host") or OWN

    def cookie(self, name: str) -> str:
        return next((c.partition("=")[2] for c in map(str.strip, self.headers.get("cookie", "").split(";")) if c.partition("=")[0] == name), "")


@dataclass
class Answer:
    status: int
    text: str
    headers: dict = field(default_factory=dict)
    kind: str = "text/html; charset=utf-8"


def number() -> str:
    """New for every page the app makes. The visitor thread takes it out before it compares two pages."""
    return f"No. {secrets.randbelow(9 * 10 ** 8) + 10 ** 8}"


def clean(text: str, most: int = 120) -> str:
    return html.escape(text[:most], quote=True)


def head(host: str, path: str, script: str = "/assets/site.js") -> str:
    return f'<link rel="canonical" href="http://{clean(host)}{clean(path, 300)}">\n<script src="http://{clean(host)}{script}" defer></script>'


def page(title: str, body: str, links: str = "", status: int = 200, headers: dict | None = None) -> Answer:
    text = (f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>{title}</title><link rel="icon" href="data:,">\n{links}\n'
            f"<style>body{{font:16px/1.5 sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}}</style></head>\n"
            f"<body><h1>{title}</h1>\n{body}\n<footer>Page {number()}</footer></body></html>\n")
    return Answer(status, text, dict(KEPT if headers is None else headers))


def missing(req: Req) -> Answer:
    return page("Not found", "<p>There is no such page. <a href='/'>Start page</a></p>", status=404, headers=NEVER_KEPT)


def moved(where: str, status: int = 302, headers: dict | None = None) -> Answer:
    return Answer(status, f"<p>See {clean(where)} {number()}</p>\n", {"Location": where, **(NEVER_KEPT if headers is None else headers)})


class Store:
    """Finished pages kept inside the app, behind the cache in front of it."""

    every: list["Store"] = []

    def __init__(self, seconds: float) -> None:
        self.seconds, self.kept, self.lock = seconds, {}, threading.Lock()
        self.every.append(self)

    def get(self, req: Req, key: object, make, seconds: float | None = None) -> tuple[Answer, bool]:
        """(the answer, whether it was there already)."""
        if req.fresh:
            return make(), False
        with self.lock:
            until, answer = self.kept.get(key, (0, None))
            if until > time.monotonic():
                return answer, True
            answer = make()
            self.kept[key] = time.monotonic() + (seconds or self.seconds), answer
            return answer, False


def forget() -> None:
    for store in Store.every:
        with store.lock:
            store.kept.clear()


def bare(text: str) -> str:
    """A page without what is new each time, or is its own address: two honest copies of a page are then the same."""
    return re.sub(r'(<link rel="canonical" href="[^"?]*)\?[^"]*', r"\1", NEW_EACH_TIME.sub("-", text))
