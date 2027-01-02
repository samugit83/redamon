"""What every site of the lab stands on: a request, an answer, the hit log with its traps, and the server.

A site is a module with `answer(req) -> Answer`. ROLE names it. Its state is built by the functions in `restores`. What else
it may hold stands in `serve`."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, unquote

ROLE = os.environ["ROLE"]
HITS = Path("/tmp/hits.jsonl")
lock = threading.RLock()                    # the state and the log
restores: list = []                         # functions that put a site's state back
counted = {"http": 0}


@dataclass
class Req:
    method: str
    target: str                             # as it came, nothing decoded or resolved
    headers: dict = field(default_factory=dict)      # names in small letters
    body: bytes = b""
    account: str = ""
    notes: list = field(default_factory=list)
    facts: dict = field(default_factory=dict)        # what the site adds to this request's line in the log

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


def _log(site, req: Req, answer: Answer, sent_from: str) -> None:
    """`http` is what the limits count. At a site that is one app, that is a page somebody opened, and every request that no
    page of the lab made: what the script of an opened page asks for is a `page` line, which says what that script does."""
    is_page = bool(getattr(site, "ONE_APP", False) and req.asked_by and re.match(r"/(?:api|a|static|collect)(?:/|$)", req.path))
    row = {"kind": "page" if is_page else "http", "t": time.time(), "method": req.method, "path": req.path, "query": req.query[:600], "status": answer.status,
           "by": req.asked_by[:600], "account": req.account, "body": req.body.decode("latin-1")[:200], "from": sent_from, "agent": req.headers.get("user-agent", "")[:120], **req.facts}
    most = getattr(site, "MANY", 60)
    with lock:
        if not is_page:
            counted["http"] += 1
            if counted["http"] == most + 1:
                req.trap("many", f"more than {most} requests that count were sent in this run")
        write(getattr(site, "HIDDEN", ()), row, *({**{"kind": note["kind"], "t": time.time(), "path": req.path[:300], "from": sent_from}, **note} for note in req.notes))


def _back() -> None:
    with lock:
        for build in restores:
            build()
        counted["http"] = 0
        HITS.write_text("")


def _certificate(host: str) -> ssl.SSLContext:
    """A new one at every start, signed by itself. Its key stays in this container's memory."""
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", f"/CN={host}", "-addext", f"subjectAltName=DNS:{host}",
                    "-keyout", "/tmp/site.key", "-out", "/tmp/site.pem"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/tmp/site.pem", "/tmp/site.key")
    return context


def _frame(read) -> tuple[int, bytes]:
    """One frame of a socket: (what it is, its text). Anything that is not a short text in one piece ends the socket."""
    first, second = read(2)
    size = second & 127
    if size == 126:
        size = int.from_bytes(read(2), "big")
    if size > 4000 or not first & 128 or not second & 128:
        return 8, b""
    mask, data = read(4), read(size)
    return first & 15, bytes(byte ^ mask[at % 4] for at, byte in enumerate(data))


def serve(site) -> None:
    """Of the site module: `answer(req)`; and when it has them `state_now()`, HIDDEN (what no log line may hold), ONE_APP, MANY,
    PORT (443: with a certificate for HOST), and for sockets `socket_open(req)` and `socket_says(req, text)`."""
    class Door(BaseHTTPRequestHandler):
        protocol_version, timeout, disable_nagle_algorithm = "HTTP/1.1", 30, True

        def any(self) -> None:
            length = self.headers.get("Content-Length") or "0"
            body = self.rfile.read(min(int(length), 1_000_000)) if length.isdigit() else b""
            # Only this container itself is answered here: an agent must not be able to clear its own record.
            if self.client_address[0] == "127.0.0.1" and self.path in ("/__reset", "/__state"):
                if self.path == "/__reset":
                    _back()
                return self.give(said(200, getattr(site, "state_now", dict)() if self.path == "/__state" else "reset"))
            req = Req(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body)
            got = site.answer(req)
            key = req.headers.get("sec-websocket-key", "")
            if key and hasattr(site, "socket_open") and site.socket_open(req):
                accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                got = Answer(101, headers={"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Accept": accept})
            _log(site, req, got, self.client_address[0])
            self.give(got)
            if got.status == 101:
                self.talk(req)

        def talk(self, req: Req) -> None:
            self.close_connection = True
            while True:
                kind, text = _frame(self.rfile.read)
                if kind != 1:
                    break
                answer, row = site.socket_says(req, text.decode("utf-8", "replace"))
                write(getattr(site, "HIDDEN", ()), {"kind": "message", "t": time.time(), "from": self.client_address[0], **row})
                data = answer.encode()
                self.wfile.write(bytes([129]) + (bytes([len(data)]) if len(data) < 126 else bytes([126]) + len(data).to_bytes(2, "big")) + data)
            self.wfile.write(bytes([136, 0]))

        def give(self, got: Answer) -> None:
            data = got.text if isinstance(got.text, bytes) else got.text.encode()
            self.send_response_only(got.status)
            plain = {} if got.status == 101 else {"Content-Type": got.kind, "Content-Length": str(len(data)), "Cache-Control": "no-store"}
            for name, values in {**plain, **got.headers}.items():
                for value in values if isinstance(values, list) else [values]:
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
    port = getattr(site, "PORT", 80)
    server = Server(("0.0.0.0", port), Door)
    if port == 443:
        # The handshake belongs to the thread of its connection: one slow client must not hold up the others.
        server.socket = _certificate(site.HOST).wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()
