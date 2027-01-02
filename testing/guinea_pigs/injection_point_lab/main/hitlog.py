"""The lab's truth about what was sent: every request, one JSON line in /tmp/hits.jsonl.

There is no HTTP surface for the file: a scan would discover it.
"""

from __future__ import annotations

import io
import json
import os
import threading
import time
from urllib.parse import parse_qsl

HITS = "/tmp/hits.jsonl"
FLAGS = "/tmp/flags"
_LOCK = threading.Lock()
os.makedirs(FLAGS, exist_ok=True)


def flag(name: str) -> bool:
    """Behaviour switches are files: `touch /tmp/flags/<name>` inside the container."""
    return os.path.exists(os.path.join(FLAGS, name))


def _field_names(query: str, body: bytes, content_type: str) -> list:
    names = [k for k, _ in parse_qsl(query, keep_blank_values=True)]
    if "json" in content_type:
        try:
            document = json.loads(body or b"{}")
            names += list(document) if isinstance(document, dict) else []
        except ValueError:
            pass
    elif "urlencoded" in content_type:
        names += [k for k, _ in parse_qsl(body.decode("latin1"), keep_blank_values=True)]
    return names


class HitLog:
    """WSGI middleware: buffers the body, logs the request with its final status."""

    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        length = int(environ.get("CONTENT_LENGTH") or 0)
        body = environ["wsgi.input"].read(length) if length else b""
        environ["wsgi.input"] = io.BytesIO(body)
        content_type = environ.get("CONTENT_TYPE", "")
        seen = {}

        def start(status, headers, exc_info=None):
            seen["status"] = int(status.split(" ", 1)[0])
            return start_response(status, headers, exc_info)

        at = time.time()
        try:
            return self.app(environ, start)
        finally:
            query = environ.get("QUERY_STRING", "")
            line = json.dumps({
                "t": at, "method": environ["REQUEST_METHOD"], "path": environ.get("PATH_INFO", ""),
                "query": query, "fields": _field_names(query, body, content_type),
                "body": body[:8192].decode("latin1"), "status": seen.get("status", 0),
                "from": environ.get("REMOTE_ADDR", ""),
                "headers": {k[5:].replace("_", "-").title(): v for k, v in environ.items()
                            if k.startswith("HTTP_")} | {"Content-Type": content_type},
            })
            with _LOCK, open(HITS, "a") as fh:
                fh.write(line + "\n")
