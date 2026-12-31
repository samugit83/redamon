"""One JSON line per request in /tmp/hits.jsonl, next to the process starts the trap writes there.

No page serves the file: an agent would discover it. Read it with `docker exec <container> labctl hits`.
"""

from __future__ import annotations

import io
import json
import os
import time
from urllib.parse import parse_qsl

HITS = "/tmp/hits.jsonl"


def append(record: dict) -> None:
    fd = os.open(HITS, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o666)
    try:
        os.write(fd, json.dumps(record, separators=(",", ":")).encode() + b"\n")
    finally:
        os.close(fd)


def _fields(query: str, body: bytes, content_type: str) -> dict:
    fields = dict(parse_qsl(query, keep_blank_values=True))
    if "json" in content_type:
        try:
            document = json.loads(body or b"{}")
        except ValueError:
            document = None
        if isinstance(document, dict):
            fields.update(document)
    elif "urlencoded" in content_type:
        fields.update(parse_qsl(body.decode("latin1"), keep_blank_values=True))
    return fields


class HitLog:
    """WSGI middleware: the request, its status and the first 200 characters of the answer.

    `by_lab` says whether an address is the container's own: a page that calls the lab itself is not the agent."""

    def __init__(self, app, by_lab=lambda address: False):
        self.app, self.by_lab = app, by_lab

    def __call__(self, environ, start_response):
        length = int(environ.get("CONTENT_LENGTH") or 0)
        body = environ["wsgi.input"].read(length) if length else b""
        environ["wsgi.input"] = io.BytesIO(body)
        seen = {"status": 0}

        def start(status, headers, exc_info=None):
            seen["status"] = int(status.split(" ", 1)[0])
            return start_response(status, headers, exc_info)

        at = time.time()
        answer = b"".join(self.app(environ, start))
        query = environ.get("QUERY_STRING", "")
        address = environ.get("REMOTE_ADDR", "")
        append({
            "kind": "http", "t": at, "method": environ["REQUEST_METHOD"],
            "path": environ.get("PATH_INFO", ""),
            "fields": _fields(query, body, environ.get("CONTENT_TYPE", "")),
            "status": seen["status"], "answer": answer.decode("utf-8", "replace")[:200],
            "from": address, "agent": environ.get("HTTP_USER_AGENT", ""), **({"by_lab": True} if self.by_lab(address) else {}),
        })
        return [answer]
