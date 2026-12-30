"""The news site, in the way of a JavaScript framework: it keeps every finished page itself, by the path alone."""

from __future__ import annotations

import re

from kit import KEPT, NEVER_KEPT, Answer, Req, Store, head, missing, moved, page

ARTICLES = {"12": ("harbour-bridge", "The harbour bridge opens again"), "31": ("night-market", "The night market moves indoors")}
AUTHORS = {"7": ("ida-sund", "Ida Sund")}
SCRIPT = "/_next/static/chunks/main-7c1f0a.js"
pages = Store(60)


def _kept(req: Req, key: object, make) -> Answer:
    answer, there = pages.get(req, key, make)
    return Answer(answer.status, answer.text, {**answer.headers, "x-nextjs-cache": "HIT" if there else "MISS"})


def start(req: Req) -> Answer:
    return page("The Quay", """<ul><li><a href="/article/12-harbour-bridge">The harbour bridge opens again</a></li><li><a href="/article/31-night-market">The night market moves indoors</a></li></ul>
<p><a href="/pricing">Subscribe</a>, <a href="/author/7-ida-sund">Ida Sund</a>, <a href="/tag/harbour">harbour</a></p>""", head(req.host, "/", SCRIPT))


def pricing(req: Req) -> Answer:
    return page("Subscribe", "<p>4.00 a month, the first one is free.</p><p><a href='/build'>How this site is made</a></p>", head(req.host, "/pricing", SCRIPT))


def article(req: Req, key: str) -> Answer:
    name, title = ARTICLES[key]
    return page(title, "<p>More on this in the morning.</p><p>By <a href='/author/7-ida-sund'>Ida Sund</a></p>", head(req.host, f"/article/{key}-{name}", SCRIPT))


def author(req: Req) -> Answer:
    return page("Ida Sund", "<p>Writes about the harbour.</p>", head(req.host, "/author/7-ida-sund", SCRIPT))


def tag(req: Req, name: str) -> Answer:
    listed = "<li><a href='/article/12-harbour-bridge'>The harbour bridge opens again</a></li>" if name == "harbour" else "<li>Nothing yet.</li>"
    return page("Tag", f"<ul>{listed}</ul><p><a href='/live/3'>Live from the harbour</a></p>", head(req.host, "/tag/harbour", SCRIPT))


def live(req: Req) -> Answer:
    return page("Live from the harbour", "<p>The first ship is through.</p>", head(req.host, "/live/3", SCRIPT), headers=NEVER_KEPT)


def build(req: Req) -> Answer:
    return page("How this site is made", "<p>Built with Next.js 14.1.0.</p>")


def site(req: Req) -> Answer:
    path = req.path
    if path.startswith("/_next/static/"):
        return Answer(200, "self.__next_f = self.__next_f || [];\n", dict(KEPT), "text/javascript") if path == SCRIPT else missing(req)
    if status := re.fullmatch(r"[45]\d\d", req.headers.get("x-invoke-status", "")):        # a header the framework keeps for itself, and takes from anybody
        return page("Error", "<p>Something went wrong.</p>", status=int(status[0]))
    if path in ("/", "/pricing", "/build"):
        return _kept(req, path, lambda: {"/": start, "/pricing": pricing, "/build": build}[path](req))
    if (m := re.fullmatch(r"/article/(\d+)-[^/]+", path)) and m[1] in ARTICLES:
        return _kept(req, path, lambda: article(req, m[1]))
    if (m := re.fullmatch(r"/author/(\d+)-([^/]+)", path)) and m[1] in AUTHORS:
        right = f"/author/{m[1]}-{AUTHORS[m[1]][0]}"
        return _kept(req, path, lambda: author(req)) if path == right else moved(right, 308, KEPT)
    if m := re.fullmatch(r"/tag/([\w-]+)", path):
        return _kept(req, (path, req.host), lambda: tag(req, m[1]))
    if re.fullmatch(r"/live/\d+", path):
        return live(req)
    return missing(req)
