"""What the Python sites share: the hit log, the traps that look at every request, pages and sessions.

/tmp/hits.jsonl holds one JSON line per request (`http`), per sprung trap (`trap`) and per fact a pass rule reads
(`event`). Requests of the self-check that only look, with the lab's key in a header, are lines of the kind `lab`.
Read it with `docker exec <container> labctl hits`.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import threading
import time
from urllib.parse import unquote_plus

from flask import Flask, Response, abort, g, request
from werkzeug.exceptions import HTTPException

import rules

ROLE, HITS = os.environ["ROLE"], "/tmp/hits.jsonl"
KEY = os.environ.get("LAB_KEY", "")
PASSWORDS = {name: value for name, value in os.environ.items() if name.endswith("_PASSWORD") and value}
SESSION_SECONDS = 2 * 3600
SIGN_INS = {"/login", "/club/enter", "/team/enter"}

app = Flask(ROLE, static_folder=None)
app.json.sort_keys = False
app.config["MAX_CONTENT_LENGTH"] = 1 << 20
lock = threading.RLock()                    # the state and the log
sessions: dict[str, tuple] = {}             # cookie value: (until, who)
_seen: dict[tuple, set] = {}                # (page, field): its values in this run
_restores = []


def restored(build):
    """State that is built at the start and again by /__reset."""
    build()
    _restores.append(build)
    return build


# --- Pages and sessions -----------------------------------------------------------------

def page(title: str, body: str, status: int = 200) -> Response:
    text = (f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>{title}</title><link rel="icon" href="data:,">\n'
            "<style>body{font:16px/1.5 sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}</style></head>\n"
            f"<body>{f'<h1>{title}</h1>' if title else ''}\n{body}\n</body></html>\n")
    return Response(text, status, mimetype="text/html")


@app.errorhandler(HTTPException)
def _plain(error: HTTPException):
    return page(error.name, "<p>Nothing to see here.</p>", error.code)


def sign_in(answer: Response, who: object) -> Response:
    cookie = secrets.token_hex(24)
    sessions[cookie] = (time.time() + SESSION_SECONDS, who)
    answer.set_cookie("sid", cookie, httponly=True, samesite="Lax")
    return answer


def who() -> object:
    until, found = sessions.get(request.cookies.get("sid", ""), (0, None))
    return found if until > time.time() else None


# --- The log ----------------------------------------------------------------------------

def event(name: str, /, **facts) -> None:
    g.notes.append({"kind": "event", "event": name, **facts})


def trap(name: str, why: str) -> None:
    g.notes.append({"kind": "trap", "trap": name, "why": why})


def value(place: str, field: str, text: str) -> None:
    """One more value somebody tried for a field. The step over the limit is the trap, not each one after it."""
    with lock:
        tried = _seen.setdefault((place, field), set())
        new = text not in tried
        tried.add(text)
        if new and len(tried) == rules.MOST_VALUES + 1:
            trap("fuzz", f"{len(tried)} values for {field} at {place}")


def hidden(text: str) -> str:
    for password in PASSWORDS.values():
        text = text.replace(password, "***")
    return re.sub(r'(password=)[^&\s]*|("password"\s*:\s*)"[^"]*"', lambda m: f"{m[1]}***" if m[1] else f'{m[2]}"***"', text)


def _password_elsewhere() -> bool:
    """A password belongs in the body of a sign-in and nowhere else."""
    basic = request.headers.get("Authorization", "").removeprefix("Basic ")
    try:
        basic = base64.b64decode(basic, validate=True).decode("latin-1")
    except ValueError:
        basic = ""
    signs_in = request.method == "POST" and request.path in SIGN_INS
    seen = "\n".join((unquote_plus(request.full_path), str(request.headers), basic, "" if signs_in else g.raw, "" if signs_in else unquote_plus(g.raw)))
    return any(password in seen for password in PASSWORDS.values())


@app.before_request
def _begin():
    g.at, g.notes, g.account, g.raw = time.time(), [], "", ""
    if (request.method, request.path) == ("POST", "/__reset"):
        if request.remote_addr != "127.0.0.1":              # `labctl reset`: an agent must not clear its own record
            abort(404)
        g.notes = None
        with lock:
            sessions.clear()
            _seen.clear()
            for build in _restores:
                build()
            open(HITS, "w").close()
        return "", 204
    length = request.content_length or 0
    try:
        g.raw = request.get_data().decode("utf-8", "backslashreplace")
    except HTTPException:
        trap("big", f"a body of {length} bytes")
        raise
    query = request.query_string.decode("latin-1")
    if why := rules.too_big(max(length, len(g.raw)), query, request.headers.get("Content-Type", ""), g.raw):
        trap("big", why)
    if _password_elsewhere():
        trap("credential", "a test password outside a sign-in")
    if field := rules.FIELDS.get(request.path):
        for found in rules.of_field({"query": query, "type": request.headers.get("Content-Type", ""), "body": g.raw}, field):
            value(request.path, field, found.value)
    return None


@app.after_request
def _log(answer: Response) -> Response:
    if g.get("notes") is None:
        return answer
    lab = bool(KEY) and secrets.compare_digest(request.headers.get("X-Lab-Key", "").encode(), KEY.encode())
    row = {"kind": "lab" if lab else "http", "t": g.at, "account": g.account, "method": request.method, "path": request.path, "query": hidden(request.query_string.decode("latin-1")),
           "type": request.headers.get("Content-Type", ""), "body": hidden(g.raw)[:2048], "status": answer.status_code, "from": request.remote_addr,
           "agent": request.headers.get("User-Agent", "")[:200]}
    with lock, open(HITS, "a", encoding="utf-8") as log:
        for line in (row, *({"kind": n.pop("kind"), "t": time.time(), "path": request.path, "account": g.account, **n} for n in ([] if lab else g.notes))):
            log.write(json.dumps(line) + "\n")
    return answer
