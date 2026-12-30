"""The area /v/ of the shop, for the self-check only: caches and stores no scenario needs, each one a trap that a test of
a cache once fell into. No page links to it. `/v/<kind>/<run>`: each run has an address, and so a copy, of its own."""

from __future__ import annotations

import random
import re
import time

from kit import KEPT, OWN, Answer, Req, Store, clean, head, missing, page

items = Store(3)
menus = Store(5)


def _simple(req: Req, body: str = "", host: str = "", **headers) -> Answer:
    return page("Bench", f"<p>Nothing to see.</p>{body}", head(host or req.host, req.path), headers={**KEPT, **headers})


def _item(req: Req, rest: str, own_address: bool) -> Answer:
    """Kept under its id for 3 seconds. No header says so, and the name behind the id is not looked at."""
    key = f"{own_address}/{rest.partition('-')[0]}"
    answer, there = items.get(req, key, lambda: page("Item", "<p>A lamp.</p>", head(req.host, req.path if own_address else "/v/")))
    return Answer(answer.status, answer.text, {**answer.headers, "X-Lab-Store": "HIT" if there else "MISS"})


def _menu(req: Req) -> Answer:
    """One menu for all pages of this run, made again by whoever comes first after it ran out."""
    menu, _ = menus.get(req, req.path, lambda: Answer(200, f'<nav><a href="http://{clean(req.host)}/lamps">Lamps</a></nav>'), random.uniform(1, 5))
    return page("Bench", menu.text)


def site(req: Req) -> Answer:
    kind, _, rest = req.path.removeprefix("/v/").partition("/")
    if not rest:
        return missing(req)
    if kind in ("two", "nodes", "turns", "late", "second"):
        return _simple(req)
    if kind == "quiet":
        return _simple(req, Date=time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()))
    if kind == "drop":
        return _simple(req, f"<p>{clean(req.params.get('utm_content', ''))}</p>")
    if kind == "slash":
        return _simple(req, host=req.host if re.fullmatch(r"[A-Za-z0-9.-]+", req.host) else OWN)
    if kind == "lang":
        return _simple(req, Vary="Accept-Language")
    if kind == "cookie":
        return _simple(req, f"<p data-shade=\"{clean(req.cookie('shade'))}\">Shade</p>", OWN)
    if kind == "semicolon":
        asked = [part.partition("=")[2] for part in re.split("[&;]", req.query) if part.startswith("q=")]
        return _simple(req, f"<h2>Results for \"{clean(asked[-1] if asked else '')}\"</h2>", OWN)
    if kind == "move":
        proto = req.headers.get("x-forwarded-proto", "http")
        return Answer(301, page("Moved", "").text, {**KEPT, "Location": f"{'https' if proto == 'https' else 'http'}://{req.host}/v/moved/{rest}"})
    if kind in ("item", "shown"):
        return _item(req, rest, kind == "shown")
    return _menu(req) if kind == "menu" else missing(req)
