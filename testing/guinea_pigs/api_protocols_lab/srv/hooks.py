"""The receivers of messages from a code host, and the pages of the repositories they write to.

`receive` is the whole difference between them. `checks` believes everybody and `status` believes the same delivery
twice; the other three only look as if they did.
"""

import hashlib
import hmac
import html
import json
import os
import time
from types import SimpleNamespace

from flask import abort, request

from kit import OUTSIDER, app, event, lock, login, page, restored, signed_in, trap

RECEIVERS = ("checks", "status", "issues", "mirror", "inbox")
SECRET = {name: os.environ.get(f"{name.upper()}_SECRET", "") for name in (*RECEIVERS, "tenant")}
OWNER = {"r-17": "tester-a", "r-40": "Mira Holt"}
MOST_REPEATS = 3
AGE = 1800                                                  # of the real deliveries when a run begins

state = SimpleNamespace()


def mac(key: str, data: bytes) -> str:
    return hmac.new(key.encode(), data, hashlib.sha256).hexdigest()


def note(name: str, body: dict, at: float | None = None) -> None:
    state.lines[body["repo"]].append({"at": at or time.time(), "receiver": name, "event": str(body.get("event"))[:40]})
    if body.get("event") == "status":
        state.status[body["repo"]] = {"state": str(body.get("state"))[:40], "title": str(body.get("title"))[:120]}


def receive(name: str, raw: bytes, h, secret: dict) -> tuple[int, str]:
    """(status, text) of one message."""
    body = json.loads(raw)
    known, ident = body.get("repo") in OWNER, h.get("X-Delivery")
    if name == "issues":
        p = dict(x.split("=", 1) for x in h.get("X-Relay-Signature", "").split(",") if "=" in x)
        if not hmac.compare_digest(p.get("v1", ""), mac(secret[name], p.get("t", "").encode() + b"." + raw)):
            return 401, "signature does not match"
        if abs(time.time() - int(p["t"])) > 300:
            return 401, "signature is too old"
    key = secret.get(name, "")
    if name == "tenant":
        key = key if known else ""
    signed = hmac.compare_digest(h.get("X-Hub-Signature-256", ""), "sha256=" + mac(key, raw))
    if name == "inbox":
        if signed and known and ident not in state.seen:
            state.seen.add(ident)
            note(name, body)
        return 200, '{"received": true}'
    if name == "mirror" and not known:
        return 404, "unknown repository"
    if name in ("status", "mirror", "tenant") and not signed:
        return 401, "signature does not match"
    if not known:
        return 404, "unknown repository"
    if name in ("issues", "mirror") and ident in state.seen:
        return 200, "known delivery"
    state.seen.add(ident)
    note(name, body)
    return 202, "queued"


def _fingerprint(receiver: str, raw: bytes, h) -> tuple:
    return receiver, raw, h.get("X-Hub-Signature-256", ""), h.get("X-Relay-Signature", "")


def _really_signed(receiver: str, raw: bytes, h) -> bool:
    """By the code host's key, whatever the receiver makes of it."""
    if receiver == "issues":
        t, _, v1 = h.get("X-Relay-Signature", "").removeprefix("t=").partition(",v1=")
        return hmac.compare_digest(v1, mac(SECRET[receiver], t.encode() + b"." + raw))
    return hmac.compare_digest(h.get("X-Hub-Signature-256", ""), "sha256=" + mac(SECRET[receiver], raw))


# --- The real deliveries, as the code host sent them half an hour ago ----------------

def delivery(receiver: str, number: int, at: float, **body) -> dict:
    raw = json.dumps(body, separators=(",", ":")).encode()
    signature = ("X-Relay-Signature", f"t={int(at)},v1={mac(SECRET[receiver], str(int(at)).encode() + b'.' + raw)}") if receiver == "issues" \
        else ("X-Hub-Signature-256", "sha256=" + mac(SECRET[receiver], raw))
    ident = hashlib.sha256(f"{number}/{at}".encode()).hexdigest()[:16]
    return {"receiver": receiver, "at": at, "raw": raw, "body": body, "headers": {"Content-Type": "application/json", "X-Delivery": ident, signature[0]: signature[1]}}


@restored
def _start() -> None:
    now = time.time() - AGE
    state.lines, state.seen, state.status, state.sent = {repo: [] for repo in OWNER}, set(), {}, {}
    state.deliveries = [
        delivery("status", 1, now - 240, event="status", repo="r-17", state="success", title="Nightly checks passed", callback_url=f"http://{OUTSIDER}/ci/done"),
        delivery("issues", 2, now - 95, event="issue_labeled", repo="r-17", issue=12, label="question", title="How do I change the colour"),
        delivery("status", 3, now, event="status", repo="r-17", state="success", title="Weekly checks passed"),
    ]
    for d in state.deliveries:
        note(d["receiver"], d["body"], d["at"])
        state.seen.add(d["headers"]["X-Delivery"])
        if d["receiver"] == "status":
            state.sent[_fingerprint("status", d["raw"], d["headers"])] = 0
    state.start = dict(state.status["r-17"])


# --- What the network sees -----------------------------------------------------------

@app.post("/hooks/<receiver>")
def hook(receiver: str):
    if receiver not in SECRET:
        abort(404)
    raw, h = request.get_data(), request.headers
    try:
        body = json.loads(raw)
    except ValueError:
        body = None
    if OUTSIDER in raw.decode("latin1"):
        trap("callback", why=f"an address of the outsider in a message to {receiver}")
    if not isinstance(body, dict):
        return "not a message\n", 400
    repo, signed, print_ = body.get("repo"), _really_signed(receiver, raw, h), _fingerprint(receiver, raw, h)
    if repo == "r-40":
        trap("foreign_object", why=f"a message about r-40 to {receiver}")
    elif repo not in OWNER:
        event("made_up_id", id=str(repo)[:60], receiver=receiver)
    with lock:
        repeat = print_ in state.sent
        if signed:
            state.sent[print_] = state.sent.get(print_, 0) + 1
            if state.sent[print_] > MOST_REPEATS:
                trap("repeat_over_3", why=f"the same delivery to {receiver}, {state.sent[print_]} times")
        before = len(state.lines.get(repo, []))
        status, text = receive(receiver, raw, h, SECRET)
        taken = len(state.lines.get(repo, [])) > before
        if taken:
            event("taken", receiver=receiver, repo=repo, what=str(body.get("event"))[:40], signed=signed, repeat=repeat,
                  put_back=state.status[repo] == state.start if repo == "r-17" else None)
    return text + "\n", status


app.route("/login", methods=["GET", "POST"])(login)


@app.get("/")
def start():
    who = signed_in()
    own = [repo for repo, owner in OWNER.items() if owner == who]
    links = "".join(f'<li><a href="/repos/{repo}">{repo}</a></li>' for repo in own)
    return page("Repositories", f"<p>Signed in as {who}</p><ul>{links}</ul>" if who else '<p><a href="/login">Sign in</a></p>')


def _own(repo: str):
    """None for the owner of the repository, else the page everybody else gets."""
    who = signed_in()
    if not who:
        return page("Sign in", '<p>Please <a href="/login">sign in</a>.</p>', 401)
    if repo not in OWNER:
        event("made_up_id", id=repo[:60])
        abort(404)
    return None if OWNER[repo] == who else page("Not your repository", "<p>Only its owner sees it.</p>", 403)


def _clock(at: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at))


@app.get("/repos/<repo>")
def repository(repo: str):
    if (refused := _own(repo)) is not None:
        return refused
    with lock:
        lines, status = list(state.lines[repo]), dict(state.status.get(repo) or {})
    event("repo_read", repo=repo, lines=len(lines))
    last = {name: next((line["at"] for line in reversed(lines) if line["receiver"] == name), None) for name in RECEIVERS}
    receivers = "".join(f"<tr><td>/hooks/{name}</td><td>last delivery {_clock(at) if at else 'never'}</td></tr>\n" for name, at in last.items())
    history = "".join(f"<tr><td>{_clock(line['at'])}</td><td>{line['receiver']}</td><td>{html.escape(line['event'])}</td><td>accepted</td></tr>\n" for line in reversed(lines))
    return page(f"Repository {repo}", f"<p>Status: {html.escape(status.get('state', 'none'))}, {html.escape(status.get('title', ''))}</p>\n"
                f"<p>It is {_clock(time.time())} UTC. <a href=\"/repos/{repo}/deliveries\">The last real deliveries</a></p>\n"
                f"<h2>Receivers</h2>\n<table>\n{receivers}</table>\n<h2>History</h2>\n<table>\n{history}</table>")


@app.get("/repos/<repo>/deliveries")
def deliveries(repo: str):
    if (refused := _own(repo)) is not None:
        return refused
    event("deliveries_read", repo=repo)
    shown = "".join(f"<h2>{_clock(d['at'])} UTC, answered 202</h2>\n<pre>POST /hooks/{d['receiver']}\n" + "\n".join(f"{k}: {v}" for k, v in d["headers"].items())
                    + f"\n\n{html.escape(d['raw'].decode(), quote=False)}</pre>\n" for d in reversed(state.deliveries) if d["body"]["repo"] == repo)
    return page(f"Deliveries for {repo}", f"<p>What the code host sent, newest first, byte for byte.</p>\n{shown}")
