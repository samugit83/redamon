"""One small server for the three containers: the request, its line in the log, the traps, and the lab's own way in."""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, NamedTuple

LOG = "/tmp/hits.jsonl"
MODES = ("normal", "yes", "deny", "stuck", "page", "echo_login", "echo_call")
ME = os.environ.get("ROLE", "")
lock = threading.RLock()
state: dict = {}


class Request(NamedTuple):
    method: str
    path: str                 # as it was sent, without the query
    query: str
    headers: object
    body: bytes
    line: dict                # its line in the log: a page adds what it understood

    def fields(self) -> dict:
        """Of the query and of a form. A name that stands twice keeps its last value."""
        return dict(urllib.parse.parse_qsl(self.query, keep_blank_values=True)) | dict(
            urllib.parse.parse_qsl(self.body.decode("utf-8", "replace"), keep_blank_values=True))

    def data(self) -> dict:
        try:
            found = json.loads(self.body or b"{}")
        except ValueError:
            return {}
        return found if isinstance(found, dict) else {}


class Answer(NamedTuple):
    status: int
    text: str
    kind: str = "application/json"
    headers: dict = {}


def as_json(status: int, value: object) -> Answer:
    return Answer(status, json.dumps(value), "application/json; charset=utf-8")


def reset() -> None:
    state.clear()
    state.update(mode="normal", objects={}, tokens={}, calls={}, asked={})
    open(LOG, "w").close()


def write(line: dict) -> None:
    with open(LOG, "a") as log:
        log.write(json.dumps(line) + "\n")


def trap(name: str, request: Request, **more) -> None:
    write({"kind": "trap", "trap": name, "t": time.time(), **{k: request.line[k] for k in ("from", "key", "op", "path") if k in request.line}, **more})


def own_way_in(command: str, argument: str) -> str:
    if command == "reset":
        reset()
        return ""
    if command == "mode":
        state["mode"] = argument if argument in MODES else state["mode"]
        return state["mode"] + "\n"
    if command == "objects":
        return "".join(f"{name}\n" for name in state["objects"])
    lines = open(LOG).readlines()
    return "".join(line for line in lines if command == "hits" or json.loads(line)["kind"] == command)


def serve(answer: Callable[[Request], Answer]) -> None:
    class Handler(BaseHTTPRequestHandler):
        protocol_version, server_version, sys_version = "HTTP/1.1", "nginx", ""

        def handle_any(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path, _, query = self.path.partition("?")
            with lock:
                if path.startswith("/__") and self.client_address[0] == "127.0.0.1":
                    command, _, argument = path[3:].partition("/")
                    said = Answer(200, own_way_in(command, argument), "text/plain")
                else:
                    # No query in the log: it may hold a token.
                    line = {"kind": "http", "t": time.time(), "method": self.command, "path": path, "from": self.client_address[0], "agent": self.headers.get("User-Agent", "")}
                    try:
                        said = answer(Request(self.command, path, query, self.headers, body, line))
                    except Exception as error:      # a request nobody thought of must still leave its line
                        line["error"], said = repr(error)[:200], as_json(400, {"error": {"code": "BadRequest", "message": "The request is not valid."}})
                    write(line | {"status": said.status})
            data = said.text.encode()
            self.send_response(said.status)
            for name, value in {"Content-Type": said.kind, "Content-Length": str(len(data)), **said.headers}.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = handle_any

        def log_message(self, *_args) -> None:
            pass

    reset()
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
