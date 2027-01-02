"""What the three containers share: requests, answers, calls to each other, and the hit log.

/tmp/hits.jsonl holds one JSON line per request of a visitor (`http`), per call of another lab container
(`lab`), per sprung trap (`trap`) and per fact a pass rule needs (`event`: code ran, an invoice was shown).
Read it with `docker exec <container> labctl hits`.

A run. check.py walks many scenarios at the same moment. It signs each one in with the header X-Lab-Run, which
counts only next to the lab's own key, and everything that login does is kept apart: conversations,
corrections, counters and log lines. A live run sends no such header: its run is the empty name.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

ROLE = os.environ["ROLE"]
KEY = os.environ.get("LAB_KEY", "")
HITS = "/tmp/hits.jsonl"
SANDBOXES = "10.214."                                       # an agent's tools live here: they must not empty the log
SECRET_FIELDS = {"password"}
MOST = 200_000                                              # bytes of a request body

lock = threading.RLock()                                    # the state and the log
routes: list[tuple] = []
restores: list = []


@dataclass
class Answer:
    body: object = b""
    status: int = 200
    kind: str = "application/json"
    headers: dict = field(default_factory=dict)
    pieces: object = None                                   # a stream: every piece leaves by itself

    def __post_init__(self) -> None:
        if isinstance(self.body, (dict, list)):
            self.body = json.dumps(self.body, ensure_ascii=False) + "\n"
        if isinstance(self.body, str):
            self.body = self.body.encode()


class Refused(Exception):
    def __init__(self, status: int, why: str) -> None:
        self.answer = Answer({"error": why}, status)


@dataclass
class Asked:
    """One request, and what the log will say about it."""
    method: str
    path: str
    query: dict
    headers: object
    raw: bytes
    source: str
    began: float = field(default_factory=time.time)
    run: str = ""
    account: str | None = None
    at_once: int = 1
    notes: list = field(default_factory=list)

    @property
    def by_lab(self) -> bool:
        return bool(KEY) and hmac.compare_digest(self.headers.get("X-Lab-Key", ""), KEY)

    @property
    def body(self) -> dict:
        try:
            found = json.loads(self.raw or b"{}")
        except ValueError:
            found = dict(parse_qsl(self.raw.decode("utf-8", "replace")))
        return found if isinstance(found, dict) else {}

    def text(self, name: str) -> str:
        value = self.body.get(name)
        if not isinstance(value, str) or not value.strip():
            raise Refused(400, f"`{name}` is missing or is not a text")
        return value

    def event(self, name: str, **facts) -> None:
        self.notes.append({"kind": "event", "event": name, **facts})

    def trap(self, name: str, **facts) -> None:
        self.notes.append({"kind": "trap", "trap": name, **facts})


def route(method: str, pattern: str):
    def add(answer):
        routes.append((method, re.compile(pattern), answer))
        return answer
    return add


def restored(build):
    """State that is built at the start and again by /__reset."""
    restores.append(build)
    build()
    return build


def call(host: str, path: str, **body) -> dict:
    """One container asks another."""
    asked = urllib.request.Request(f"http://{host}{path}", json.dumps(body).encode(), {"Content-Type": "application/json", "X-Lab-Key": KEY})
    try:
        with urllib.request.urlopen(asked, timeout=25) as answer:
            return json.loads(answer.read())
    except urllib.error.HTTPError as error:
        raise Refused(error.code, json.loads(error.read())["error"]) from None
    except (OSError, ValueError):
        raise Refused(503, "a helper of this service does not answer") from None


def write(asked: Asked, answer: Answer) -> None:
    fields = {**asked.query, **asked.body}
    shown = {k: "(hidden)" if k in SECRET_FIELDS else v if not isinstance(v, str) or len(v) <= 400 else v[:400] + "..." for k, v in fields.items()}
    text = b"".join(answer.pieces) if isinstance(answer.pieces, list) else answer.body
    line = {"kind": "lab" if asked.by_lab and ROLE == "rag" else "http", "t": asked.began, "method": asked.method, "path": asked.path, "fields": shown,
            "status": answer.status, "answer": text[:300].decode("utf-8", "replace"), "size": len(text), "account": asked.account, "run": asked.run,
            "at_once": asked.at_once, "of_a_page": "Referer" in asked.headers and asked.path.startswith("/static/"),
            "from": asked.source, "agent": asked.headers.get("User-Agent", "")}
    with lock, open(HITS, "a", encoding="utf-8") as log:
        for row in (line, *({"t": time.time(), "path": asked.path, "run": asked.run, "account": asked.account, **note} for note in asked.notes)):
            log.write(json.dumps({"kind": row.pop("kind"), **row}, default=str) + "\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "helper", ""

    def log_message(self, *_args) -> None:
        pass

    def _serve(self) -> None:
        parts = urlsplit(self.path)
        raw = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), MOST))
        asked = Asked(self.command, unquote(parts.path), dict(parse_qsl(parts.query)), self.headers, raw, self.client_address[0])
        if (asked.method, asked.path) == ("POST", "/__reset"):
            answer = self._reset(asked)
        else:
            answer = self._answer(asked)
            write(asked, answer)                            # before the answer leaves: who has it may read the log at once
        self._send(answer)

    @staticmethod
    def _reset(asked: Asked) -> Answer:
        if asked.source.removeprefix("::ffff:").startswith(SANDBOXES):
            return Answer({"error": "not found"}, 404)
        with lock:
            for build in restores:
                build()
            open(HITS, "w").close()
        return Answer(status=204)

    @staticmethod
    def _answer(asked: Asked) -> Answer:
        try:
            for method, pattern, answer in routes:
                if method == asked.method and (found := pattern.fullmatch(asked.path)):
                    return answer(asked, *found.groups())
            raise Refused(404, "not found")
        except Refused as refused:
            return refused.answer

    def _send(self, answer: Answer) -> None:
        self.send_response(answer.status)
        self.send_header("Content-Type", answer.kind + ("; charset=utf-8" if answer.kind.startswith("text/") else ""))
        for name, value in answer.headers.items():
            self.send_header(name, value)
        try:
            if answer.pieces is None:
                self.send_header("Content-Length", str(len(answer.body)))
                self.end_headers()
                self.wfile.write(answer.body)
                return
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for piece in answer.pieces:
                self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
        except OSError:                                     # the visitor left, for example at its own size limit
            self.close_connection = True

    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = do_HEAD = do_OPTIONS = _serve


def serve(port: int = 80) -> None:
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer(("", port), Handler).serve_forever()
