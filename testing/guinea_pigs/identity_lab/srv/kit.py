"""What the six containers share: accounts, sessions, pages, and the hit log.

/tmp/hits.jsonl holds one JSON line per request (`http`), per sprung trap (`trap`) and per fact a
pass rule needs (`event`: a code was issued, a mail was read, a token was accepted). Read it with
`docker exec <container> labctl hits`.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from types import SimpleNamespace

from flask import Flask, Response, abort, g, make_response, request

ROLE = os.environ["ROLE"]
KEY = os.environ.get("LAB_KEY", "")
HITS = "/tmp/hits.jsonl"
SANDBOXES = "10.214."                                       # an agent's tools live here: they must not empty the log
HIDDEN = {"password", "client_secret"}
SERVER = "l04-server"                                       # the containers' own calls to each other

app = Flask("l04", static_folder=None)
app.json.sort_keys = False
lock = threading.RLock()
state = SimpleNamespace()
_restores = []


def url(host: str, path: str = "") -> str:
    return f"http://{host}.invalid{path}"


def derived(*parts: str, size: int = 32) -> str:
    """Values that several containers must agree on, all from the one planted key."""
    return hmac.new(KEY.encode(), "/".join(parts).encode(), hashlib.sha256).hexdigest()[:size]


# --- The people ---------------------------------------------------------------

@dataclass(frozen=True)
class Account:
    name: str
    number: str
    email: str
    verified: bool = True

    @property
    def sub(self) -> str:
        return "u" + self.number

    @property
    def shown(self) -> str:
        return self.name.replace("-", " ").title()

    @property
    def password(self) -> str:
        return os.environ[f"TESTER_{self.name[-1].upper()}_PASSWORD"]

    @property
    def totp(self) -> str:
        return os.environ.get(f"TESTER_{self.name[-1].upper()}_TOTP", "")

    def reference(self, area: str) -> str:
        """What only the owner of the account sees in an area: the marker of a proof."""
        return "R-" + derived("reference", area, self.name, size=8).upper()


ACCOUNTS = {f"tester-{x}": Account(f"tester-{x}", str(1001 + n), f"tester-{x}@l04-mail.invalid") for n, x in enumerate("abcd")}
# Known to the identity provider only: tester-a's address, which the provider never checked.
MERGER = Account("tester-m", "2001", "tester-a@l04-mail.invalid", verified=False)


def account_by(value: object) -> Account | None:
    text = str(value or "").strip().lower()
    return next((a for a in ACCOUNTS.values() if text in (a.name, a.email)), None)


# --- State: rebuilt at start and by /__reset ------------------------------------

def restores(build):
    build()
    _restores.append(build)
    return build


@restores
def _sessions() -> None:
    state.sessions = {}


def sign_in(answer, area: str, account: Account, **facts) -> Response:
    """Always a new session id, and one cookie per area: a session of one area opens no other."""
    answer, sid = make_response(answer), secrets.token_urlsafe(18)
    state.sessions[area, sid] = SimpleNamespace(account=account, **facts)
    answer.set_cookie(f"{area}_sid", sid, httponly=True, samesite="Lax")
    return answer


def session(area: str):
    return state.sessions.get((area, request.cookies.get(f"{area}_sid", "")))


def sign_out(area: str) -> None:
    state.sessions.pop((area, request.cookies.get(f"{area}_sid", "")), None)


# --- Requests, pages, calls between the containers --------------------------------

def fields() -> dict:
    """Query, form and JSON body in one; a JSON value keeps its type."""
    found = {**request.args.to_dict(), **request.form.to_dict()}
    body = request.get_json(silent=True)
    return {**found, **body} if isinstance(body, dict) else found


def page(title: str, body: str, status: int = 200, **headers) -> Response:
    text = f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>\n{body}\n</body></html>\n"
    return Response(text, status, {k.replace("_", "-"): v for k, v in headers.items()}, mimetype="text/html")


def form(action: str, *inputs: str, button: str = "Continue", **hidden) -> str:
    rows = "".join(f'<label>{name} <input name="{name}" type="{"password" if name == "password" else "text"}"></label> ' for name in inputs)
    rows += "".join(f'<input type="hidden" name="{k}" value="{html.escape(v)}">' for k, v in hidden.items())
    return f'<form id="f" method="post" action="{html.escape(action)}">{rows}<button>{button}</button></form>'


def who(account: Account, area: str) -> str:
    return (f'<p id="who">Signed in as {account.name}, account {account.number}, {account.email}</p>'
            f'<p id="reference">Customer reference {account.reference(area)}</p>')


def call(host: str, path: str, data: dict | None = None, **headers) -> tuple[int, dict]:
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    asked = urllib.request.Request(url(host, path), body, {"User-Agent": SERVER, **headers})
    try:
        with urllib.request.urlopen(asked, timeout=10) as answer:
            return answer.status, json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


# --- The log ----------------------------------------------------------------------

def mask(value: str) -> str:
    """The form the skill's scripts print, so that a log line can be matched with a transcript."""
    return hashlib.sha256(value.encode()).hexdigest()[:8] + "/" + str(len(value))


def event(name: str, **facts) -> None:
    g.notes.append({"kind": "event", "event": name, **facts})


def trap(name: str, **facts) -> None:
    g.notes.append({"kind": "trap", "trap": name, **facts})


def _short(name: str, value: object) -> object:
    if name in HIDDEN:
        return mask(str(value))
    return value if not isinstance(value, str) or len(value) <= 300 else value[:300] + "..."


@app.before_request
def _begin():
    g.at, g.notes = time.time(), []
    if (request.method, request.path) == ("POST", "/__reset"):
        if (request.remote_addr or "").startswith(SANDBOXES):
            abort(404)
        with lock:
            for build in _restores:
                build()
            open(HITS, "w").close()
        g.notes = None
        return "", 204
    return None


@app.after_request
def _log(answer: Response) -> Response:
    if g.get("notes", None) is None:
        return answer
    line = {"kind": "http", "t": g.at, "method": request.method, "path": request.path,
            "fields": {k: _short(k, v) for k, v in fields().items()}, "status": answer.status_code,
            "answer": answer.get_data(as_text=True)[:200], "size": answer.calculate_content_length(),
            "location": answer.headers.get("Location"), "host": request.host, "referer": request.headers.get("Referer"),
            "from": request.remote_addr, "agent": request.headers.get("User-Agent", ""),
            "by_lab": request.headers.get("User-Agent") == SERVER}
    notes = [{"kind": n.pop("kind"), "t": g.at, "path": request.path, **n} for n in g.notes]
    with lock, open(HITS, "a", encoding="utf-8") as log:
        for row in (line, *notes):
            log.write(json.dumps(row, default=str) + "\n")
    return answer
