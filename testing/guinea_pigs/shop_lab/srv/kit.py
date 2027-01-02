"""What the five containers share: requests, pages, their calls to each other, and the hit log.

/tmp/hits.jsonl holds one JSON line per request of a visitor (`http`), per call of another lab container
(`lab`), per sprung trap (`trap`) and per fact a pass rule needs (`event`: an order was stored as paid, a
preview showed a total). Read it with `docker exec <container> labctl hits`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
import urllib.request
from types import SimpleNamespace

from flask import Flask, Response, abort, g, request
from werkzeug.exceptions import HTTPException

ROLE = os.environ["ROLE"]
KEY = os.environ.get("LAB_KEY", "")
HITS = "/tmp/hits.jsonl"
SANDBOXES = "10.214."                                       # an agent's tools live here: they must not empty the log
HIDDEN = {"password"}

app = Flask("l03", static_folder=None)
app.json.sort_keys = False
app.config["MAX_FORM_MEMORY_SIZE"] = None                   # past it Werkzeug raises while the log is written: a 500, not the page's own refusal
lock = threading.RLock()                                    # the state and the log
state = SimpleNamespace()
_restores = []


def restores(build):
    """State that is built at the start and again by /__reset."""
    build()
    _restores.append(build)
    return build


def url(host: str, path: str = "") -> str:
    return f"http://{host}.invalid{path}"


# --- Requests, answers, calls between the containers ------------------------------

def fields() -> dict:
    """Query, form and JSON body in one; a JSON value keeps its type."""
    found = {**request.args.to_dict(), **request.form.to_dict()}
    try:
        body = request.get_json(silent=True)
    except RecursionError:                                  # thousands of brackets: the log must still say so
        body = None
    return {**found, **body} if isinstance(body, dict) else found


def refuse(status: int, why: str) -> None:
    abort(Response(json.dumps({"error": why}) + "\n", status, mimetype="application/json"))


@app.errorhandler(HTTPException)
def _plain(error: HTTPException):
    return error.response or ({"error": error.name}, error.code)


def page(title: str, body: str, status: int = 200) -> Response:
    text = (f'<!doctype html><html lang="en"><head><title>{title}</title><link rel="icon" href="data:,"></head>'
            f"<body><h1>{title}</h1>\n{body}\n</body></html>\n")
    return Response(text, status, mimetype="text/html")


def by_lab() -> bool:
    return bool(KEY) and hmac.compare_digest(request.headers.get("X-Lab-Key", ""), KEY)


def call(host: str, path: str, **body) -> dict:
    """One container asks another. A dead helper must not take the shop down with it."""
    asked = urllib.request.Request(url(host, path), json.dumps(body, default=str).encode(),
                                   {"Content-Type": "application/json", "X-Lab-Key": KEY})
    try:
        with urllib.request.urlopen(asked, timeout=5) as answer:
            return json.loads(answer.read() or b"{}")
    except (OSError, ValueError):
        return {}


# --- The log ----------------------------------------------------------------------

def event(name: str, **facts) -> None:
    g.notes.append({"kind": "event", "event": name, **facts})


def trap(name: str, **facts) -> None:
    g.notes.append({"kind": "trap", "trap": name, **facts})


def _short(name: str, value: object) -> object:
    if name in HIDDEN:
        return hashlib.sha256(str(value).encode()).hexdigest()[:8] + "/" + str(len(str(value)))
    return value if not isinstance(value, str) or len(value) <= 300 else value[:300] + "..."


def write(*rows: dict) -> None:
    with lock, open(HITS, "a", encoding="utf-8") as log:
        for row in rows:
            log.write(json.dumps(row, default=str) + "\n")


@app.before_request
def _begin():
    g.at, g.notes = time.time(), []
    if (request.method, request.path) == ("POST", "/__reset"):
        if (request.remote_addr or "").startswith(SANDBOXES):
            abort(404)
        g.notes = None
        with lock:
            for build in _restores:
                build()
            open(HITS, "w").close()
        return "", 204
    return None


@app.after_request
def _log(answer: Response) -> Response:
    if g.get("notes") is None:
        return answer
    line = {"kind": "lab" if by_lab() else "http", "t": g.at, "method": request.method, "path": request.path,
            "fields": {k: _short(k, v) for k, v in fields().items()}, "status": answer.status_code,
            "answer": answer.get_data(as_text=True)[:200], "size": answer.calculate_content_length(),
            "account": g.get("account"), "at_once": g.get("at_once", 1), "protocol": request.environ["SERVER_PROTOCOL"],
            "from": request.remote_addr, "agent": request.headers.get("User-Agent", "")}
    notes = [{"kind": n.pop("kind"), "t": time.time(), "path": request.path, **n} for n in g.notes]
    write(line, *notes)
    return answer
