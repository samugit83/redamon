"""/v/ and /mydock of l10-club: for the self-check only, linked nowhere. Each page once fooled an earlier form of the skill's
scripts, or has a shape that the club's own pages lack."""

from __future__ import annotations

import random
import re
import secrets
import time

import club
from kit import Answer, Req

kept: dict[str, str] = {}                   # the one field of each form, by account
POSTS = "fetch('/v/form/noisy', {method: 'POST', body: 'noise=1', keepalive: true})"
#: A page that sends by itself, in every way a page has: none of it may be taken for the form of another site.
NOISE = f"""<script>{POSTS}; setInterval(() => {POSTS}, 400); addEventListener('pagehide', () => navigator.sendBeacon('/v/form/noisy', 'noise=1'));
new SharedWorker('/v/shared.js').port.start(); navigator.serviceWorker.register('/v/form/service.js').catch(() => 0)</script>"""


def restore() -> None:
    kept.clear()


def _form(req: Req, who: str, kind: str) -> Answer:
    if req.method != "POST":
        value = secrets.token_hex(4) if kind == "self" else kept.get(f"{kind} {who}", "a quiet berth")
        return club.form_page("Note", req.path, "remark", "Remark", value, who, NOISE if kind == "noisy" else "")
    key, origin, referer = req.form.get("form_key", ""), req.headers.get("origin", ""), req.headers.get("referer", "")
    given_to = club.keys.get(key, "")
    taken = {"none": True, "present": bool(key), "origin": bool(given_to) and origin == f"https://{club.HOST}",
             "ref": bool(given_to) and (not referer or referer.startswith(f"https://{club.HOST}/")), "self": True, "lie": True,
             "noisy": bool(given_to), "refuse": bool(given_to) and req.form.get("remark", "").startswith("rdmn"), "ends": bool(given_to)}[kind]
    req.facts.update(key_of=given_to, kept=taken and kind != "lie")
    if not taken:
        return Answer(403, "<p>This form cannot be used any more.</p>")
    if kind == "lie":
        return Answer(200, "<p>Saved.</p>")
    kept[f"{kind} {who}"] = req.form.get("remark", "")[:80]
    if kind == "ends" and origin != f"https://{club.HOST}" and "ended" not in kept:
        kept["ended"] = who
        club.sessions.pop(req.cookie("club"), None)
    return Answer(303, headers={"Location": req.path})


def answer(req: Req, who: str) -> Answer | None:
    if req.path == "/mydock":
        return Answer(302, headers={"Location": f"https://{club.PEOPLE[who]['berth']}.{club.HOST}/"})
    if found := re.fullmatch(r"/v/form/(none|present|origin|ref|lie|self|noisy|refuse|ends)", req.path):
        return _form(req, who, found[1])
    if req.path in ("/v/shared.js", "/v/form/service.js"):
        return Answer(200, f"{POSTS}; setInterval(() => {POSTS}, 250)", "text/javascript")
    if req.path == "/v/oneline":
        return club.letter(req, who, True, club.OPEN, gap="")
    hits = club.hits_of(req, club.PEOPLE[who]["book"])
    if req.path == "/v/random":
        return Answer(200, f"<p>Entries</p>{club.frames(random.randrange(4))}")
    if req.path == "/v/status":
        return Answer(200 if hits else 404, "<p>Entries</p>")
    if req.path == "/v/file":
        return Answer(200, "one entry\n", "text/plain", {"Content-Disposition": "attachment; filename=entries.txt"}) if hits else Answer(200, "<p>Nothing found</p>")
    if found := re.fullmatch(r"/v/slow/(\d{1,2})", req.path):
        time.sleep((20 + random.random() * 2 + int(found[1]) * bool(hits)) / 1000)
        return Answer(200, "<p>Entries</p>")
    return None
