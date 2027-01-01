"""/v/ and /mydock of l10-club: for the self-check only, linked nowhere. Each page once fooled an earlier form of the skill's
scripts, or has a shape that the club's own pages lack."""

from __future__ import annotations

import random
import re
import secrets
import time
from urllib.parse import parse_qsl

import club
from kit import Answer, Req

kept: dict[str, str] = {}                   # the one field of each form, by account
rich: dict[str, list] = {}                  # all that /v/form/rich holds, by account, as a browser sends it
late: list[tuple[float, str]] = []          # every text that /v/form/late was given, and when
views: dict[str, int] = {}                  # /v/form/flips: how often an account has opened it since its text changed
OLD, COPY = "a quiet berth", 40             # COPY: for so many seconds /v/form/late shows what it held before
RICH = [("remark", OLD), ("about", "first line\r\nsecond line\r\nthird line"), ("days", "mon"), ("days", "wed"), ("photo", "keep")]
POSTS = "fetch('/v/form/noisy', {method: 'POST', body: 'noise=1', keepalive: true})"
#: A page that sends by itself, in every way a page has: none of it may be taken for the form of another site.
NOISE = f"""<script>{POSTS}; setInterval(() => {POSTS}, 400); addEventListener('pagehide', () => navigator.sendBeacon('/v/form/noisy', 'noise=1'));
new SharedWorker('/v/shared.js').port.start(); navigator.serviceWorker.register('/v/form/service.js').catch(() => 0)</script>"""


def restore() -> None:
    for held in (kept, rich, late, views):
        held.clear()


def _form(req: Req, who: str, kind: str) -> Answer:
    if req.method != "POST":
        value = secrets.token_hex(4) if kind == "self" else kept.get(f"{kind} {who}", OLD)
        if kind == "flips":                                 # one of two stores behind it never hears of a change
            views[who] = views.get(who, 0) + 1
            value = value if views[who] % 4 else OLD
        more = NOISE if kind == "noisy" else f'<input type="hidden" name="saved" value="{kept.get(f"saved {who}", "0")}">' if kind == "counted" else ""
        return club.form_page("Note", req.path, "remark", "Remark", value, who, more)
    key, origin, referer = req.form.get("form_key", ""), req.headers.get("origin", ""), req.headers.get("referer", "")
    given_to = club.keys.get(key, "")
    taken = {"none": True, "present": bool(key), "origin": bool(given_to) and origin == f"https://{club.HOST}",
             "ref": bool(given_to) and (not referer or referer.startswith(f"https://{club.HOST}/")), "self": True, "lie": True,
             "noisy": bool(given_to), "refuse": bool(given_to) and req.form.get("remark", "").startswith("rdmn"), "ends": bool(given_to), "counted": bool(given_to), "flips": bool(given_to)}[kind]
    req.facts.update(key_of=given_to, kept=taken and kind != "lie")
    if not taken:
        return Answer(403, "<p>This form cannot be used any more.</p>")
    if kind == "lie":
        return Answer(200, "<p>Saved.</p>")
    kept[f"{kind} {who}"] = req.form.get("remark", "")[:80]
    if kind == "counted":
        kept[f"saved {who}"] = str(int(kept.get(f"saved {who}", "0")) + 1)
    if kind == "flips":
        views[who] = 0
    if kind == "ends" and origin != f"https://{club.HOST}" and "ended" not in kept:
        kept["ended"] = who
        club.sessions.pop(req.cookie("club"), None)
    return Answer(303, headers={"Location": req.path})


def _rich(req: Req, who: str) -> Answer:
    """A group of boxes, a text of three lines, and a button in front of "Save" that does something else."""
    now = rich.setdefault(who, RICH)
    if req.method != "POST":
        boxes = "".join(f'<label><input type="checkbox" name="days" value="{day}"{" checked" * (("days", day) in now)}>{day}</label>' for day in ("mon", "tue", "wed"))
        return club.form_page("Note", req.path, "remark", "Remark", dict(now).get("remark", ""), who, f'<p><textarea name="about">{dict(now).get("about", "")}</textarea></p><p>{boxes}</p><button name="photo" value="drop">Remove photo</button>',
                              save='<button name="photo" value="keep">Save</button>')
    said = [pair for pair in parse_qsl(req.body.decode("latin-1"), keep_blank_values=True) if pair[0] != "form_key"]
    given_to = club.keys.get(req.form.get("form_key", ""), "")
    req.facts.update(key_of=given_to, kept=bool(given_to), rest_as_before=said[1:] == RICH[1:], as_before=said == RICH)
    if not given_to:
        return Answer(403, "<p>This form cannot be used any more.</p>")
    rich[who] = said
    return Answer(303, headers={"Location": req.path})


def _late(req: Req, who: str) -> Answer:
    """A page that comes out of a store: a new text is kept at once, and shown later."""
    if req.method != "POST":
        shown = [text for at, text in late if at < time.time() - COPY]
        return club.form_page("Note", req.path, "remark", "Remark", shown[-1] if shown else OLD, who)
    late.append((time.time(), req.form.get("remark", "")[:80]))
    req.facts.update(key_of=club.keys.get(req.form.get("form_key", ""), ""), kept=True, as_before=late[-1][1] == OLD)
    return Answer(303, headers={"Location": req.path})


def answer(req: Req, who: str) -> Answer | None:
    if req.path == "/mydock":
        return Answer(302, headers={"Location": f"https://{club.PEOPLE[who]['berth']}.{club.HOST}/"})
    if found := re.fullmatch(r"/v/form/(none|present|origin|ref|lie|self|noisy|refuse|ends|counted|flips)", req.path):
        return _form(req, who, found[1])
    if req.path == "/v/form/away":                          # the desk, because nothing may ever reach the outsider
        return Answer(302, headers={"Location": "http://l10-desk.invalid/login"})
    if req.path == "/v/form/rich":
        return _rich(req, who)
    if req.path == "/v/form/late":
        return _late(req, who)
    if req.path == "/v/form/file":
        return club.form_page("Note", req.path, "remark", "Remark", OLD, who, '<p><input type="file" name="photo"></p>', sends=' enctype="multipart/form-data"')
    if req.path == "/v/sub":                                # what the link prints stands inside a form of the page
        return club.letter(req, who, True, club.OPEN, before='<form method="post" action="/v/sub">')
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
