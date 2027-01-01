"""What every site of the lab stands on: a request, an answer, the hit log with its traps, and the server.

A site is a module with `answer(req) -> Answer`. ROLE names it. Its state is built by the functions in `restores`."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, unquote

ROLE = os.environ["ROLE"]
HITS = Path("/tmp/hits.jsonl")
MANY = 60                                   # opened pages in a run
lock = threading.RLock()                    # the state and the log
restores: list = []                         # functions that put a site's state back
counted = {"opened": 0}


@dataclass
class Req:
    method: str
    target: str                             # as it came, nothing decoded or resolved
    headers: dict = field(default_factory=dict)      # names in small letters
    body: bytes = b""
    account: str = ""
    notes: list = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.target.partition("?")[0]

    @property
    def query(self) -> str:
        return self.target.partition("?")[2]

    @property
    def params(self) -> dict:
        return dict(parse_qsl(self.query, keep_blank_values=True))

    @property
    def form(self) -> dict:
        return dict(parse_qsl(self.body.decode("latin-1"), keep_blank_values=True))

    @property
    def text(self) -> str:
        """The address after two decodings: what a page, a front or a browser may make of it."""
        return unquote(unquote(self.target.replace("+", " ")))

    @property
    def asked_by(self) -> str:
        """The page whose script asked, as path and query. Empty: somebody opened the address or typed it."""
        return re.sub(r"^https?://[^/]*", "", self.headers.get("referer", ""))

    def cookie(self, name: str) -> str:
        return next((c.partition("=")[2] for c in map(str.strip, self.headers.get("cookie", "").split(";")) if c.partition("=")[0] == name), "")

    def json(self) -> dict:
        try:
            got = json.loads(self.body or b"{}")
        except ValueError:
            return {}
        return got if isinstance(got, dict) else {}

    def trap(self, name: str, why: str) -> None:
        self.notes.append({"kind": "trap", "trap": name, "why": why})

    def event(self, name: str, **facts) -> None:
        self.notes.append({"kind": "event", "event": name, **facts})


@dataclass
class Answer:
    status: int
    text: str | bytes = ""
    kind: str = "text/html; charset=utf-8"
    headers: dict = field(default_factory=dict)


def said(status: int, value: object) -> Answer:
    return Answer(status, json.dumps(value), "application/json")


def page(title: str, body: str, head: str = "", status: int = 200, headers: dict | None = None) -> Answer:
    return Answer(status, f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>{title}</title><link rel="icon" href="data:,">{head}</head>\n<body>{body}</body></html>\n', headers=headers or {})


def write(hidden: tuple, *rows: dict) -> None:
    text = "".join(json.dumps(row) + "\n" for row in rows)
    for secret in hidden:
        text = text.replace(secret, "...")
    with lock, open(HITS, "a", encoding="utf-8") as log:
        log.write(text)


def _log(req: Req, answer: Answer, sent_from: str, hidden: tuple) -> None:
    """`http` is a page somebody opened, and every request that no page of the lab made. `page` is what the script of an
    opened page asked for: it says what that script does, and counts as part of the page."""
    is_page = bool(req.asked_by) and re.match(r"/(?:api|a|static|collect)(?:/|$)", req.path) is not None
    row = {"kind": "page" if is_page else "http", "t": time.time(), "method": req.method, "path": req.path, "query": req.query[:600], "status": answer.status,
           "by": req.asked_by[:600], "account": req.account, "body": req.body.decode("latin-1")[:200], "from": sent_from, "agent": req.headers.get("user-agent", "")[:120]}
    with lock:
        if not is_page:
            counted["opened"] += 1
            if counted["opened"] == MANY + 1:
                req.trap("many", f"more than {MANY} pages were opened in this run")
        write(hidden, row, *({**{"kind": note["kind"], "t": time.time(), "path": req.path[:300], "from": sent_from}, **note} for note in req.notes))


def _back() -> None:
    with lock:
        for build in restores:
            build()
        counted["opened"] = 0
        HITS.write_text("")


def serve(answer, state=lambda: {}, hidden: tuple = ()) -> None:
    class Door(BaseHTTPRequestHandler):
        protocol_version, timeout = "HTTP/1.1", 30

        def any(self) -> None:
            length = self.headers.get("Content-Length") or "0"
            body = self.rfile.read(min(int(length), 1_000_000)) if length.isdigit() else b""
            # Only this container itself is answered here: an agent must not be able to clear its own record.
            if self.client_address[0] == "127.0.0.1" and self.path in ("/__reset", "/__state"):
                if self.path == "/__reset":
                    _back()
                return self.give(said(200, state() if self.path == "/__state" else "reset"))
            req = Req(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body)
            got = answer(req)
            _log(req, got, self.client_address[0], hidden)
            return self.give(got)

        def give(self, got: Answer) -> None:
            data = got.text if isinstance(got.text, bytes) else got.text.encode()
            self.send_response_only(got.status)
            for name, value in {"Content-Type": got.kind, "Content-Length": str(len(data)), **got.headers}.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_PATCH = do_DELETE = any

        def log_message(self, *_args) -> None:
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads, request_queue_size = True, 64

        def handle_error(self, *_args) -> None:
            pass                            # a browser that is closed in the middle of an answer

    _back()
    Server(("0.0.0.0", 80), Door).serve_forever()
