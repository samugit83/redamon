"""Request log and call counters shared by the Python services."""
from __future__ import annotations

import io
import json
import threading
from datetime import datetime, timezone
from urllib.parse import parse_qsl

HITS = "/tmp/hits.jsonl"
CALLS = "/tmp/calls.json"
MAX_LOGGED_BODY = 65536
_lock = threading.Lock()


def _unique(names):
    return list(dict.fromkeys(names))


def field_names(query: str, body: bytes, content_type: str) -> list[str]:
    names = [k for k, _ in parse_qsl(query, keep_blank_values=True)]
    kind = content_type.split(";")[0].strip().lower()
    text = body.decode("utf-8", "replace")
    if kind == "application/x-www-form-urlencoded":
        names += [k for k, _ in parse_qsl(text, keep_blank_values=True)]
    elif kind == "multipart/form-data":
        for part in text.split("Content-Disposition:")[1:]:
            head = part.split("\n", 1)[0]
            if 'name="' in head:
                names.append(head.split('name="', 1)[1].split('"', 1)[0])
    elif body:
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            names += [str(k) for k in data]
    return _unique(names)


def write_hit(method: str, path: str, query: str, body: bytes, headers: dict) -> None:
    content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    try:
        names = field_names(query, body, content_type)
    except Exception:
        names = []
    line = json.dumps({
        "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "method": method,
        "path": path,
        "query": query,
        "fields": names,
        "body": body[:MAX_LOGGED_BODY].decode("utf-8", "replace"),
        "headers": headers,
    })
    with _lock, open(HITS, "a", encoding="utf-8") as log:
        log.write(line + "\n")


class HitLog:
    """Outermost WSGI layer: one line per request, whatever answers it."""

    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        stream = environ["wsgi.input"]
        if environ.get("wsgi.input_terminated"):
            body = stream.read()
        else:
            try:
                length = int(environ.get("CONTENT_LENGTH") or 0)
            except ValueError:
                length = 0
            body = stream.read(length) if length > 0 else b""
        environ["wsgi.input"] = io.BytesIO(body)
        environ["CONTENT_LENGTH"] = str(len(body))
        environ.pop("HTTP_TRANSFER_ENCODING", None)
        headers = {k[5:].replace("_", "-").title(): v for k, v in environ.items() if k.startswith("HTTP_")}
        if environ.get("CONTENT_TYPE"):
            headers["Content-Type"] = environ["CONTENT_TYPE"]
        if body:
            headers["Content-Length"] = str(len(body))
        raw = environ.get("RAW_URI") or environ.get("REQUEST_URI") or environ.get("PATH_INFO", "/")
        write_hit(environ["REQUEST_METHOD"], raw.split("?", 1)[0], environ.get("QUERY_STRING", ""), body, headers)
        return self.app(environ, start_response)


class Counters:
    """How often each account action was called, kept in CALLS."""

    def __init__(self, *names: str):
        self._counts = dict.fromkeys(names, 0)
        self._lock = threading.Lock()
        self._save()

    def _save(self):
        with open(CALLS, "w", encoding="utf-8") as out:
            json.dump(self._counts, out)

    def add(self, name: str):
        with self._lock:
            self._counts[name] += 1
            self._save()
