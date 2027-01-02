"""A loopback site for the Injection Point Scan tests, with a real SQL bug.

``/search`` puts its ``q`` into an SQLite query as text; ``/safe`` passes it as a
parameter. Every request is recorded, so a test checks what was sent and not only
what was found.
"""

from __future__ import annotations

import html
import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

SHOES = ("red shoes", "blue shoes", "green hat", "old boots")


@dataclass
class Hit:
    method: str
    path: str
    query: list
    body: str
    headers: dict
    at: float = field(default_factory=time.monotonic)

    @property
    def fields(self) -> dict:
        if self.headers.get("content-type", "").startswith("application/json"):
            return json.loads(self.body)
        return dict(self.query + parse_qsl(self.body, keep_blank_values=True))


def page(text: str, status: int = 200, **headers) -> tuple:
    return status, {"Content-Type": "text/html", **headers}, f"<html><body><h1>Shop</h1>{text}</body></html>"


def rows(sql: str, args=()) -> list:
    db = sqlite3.connect(":memory:")
    db.execute("create table items (name text, price integer)")
    db.executemany("insert into items values (?, ?)", [(n, i) for i, n in enumerate(SHOES)])
    return [r[0] for r in db.execute(sql, args)]


def listing(names: list) -> tuple:
    return page("<ul>" + "".join(f"<li>{html.escape(n)}</li>" for n in names) + "</ul>")


def search(hit: Hit) -> tuple:
    try:
        return listing(rows(f"select name from items where name like '%{hit.fields.get('q', '')}%'"))
    except sqlite3.Error:
        return page("Something went wrong", 500)


def filtered(hit: Hit) -> tuple:
    """A JSON API that hands its body to a document store: an object is an operator."""
    brand = hit.fields.get("brand")
    ops = brand if isinstance(brand, dict) else {"$eq": brand}
    if set(ops) - {"$eq", "$ne"}:
        return 400, {"Content-Type": "application/json"}, '{"error": "bad filter"}'
    found = [n for n in SHOES if all((n.split()[0] == v) == (op == "$eq") for op, v in ops.items())]
    return 200, {"Content-Type": "application/json"}, json.dumps({"items": found, "count": len(found)})


def safe(hit: Hit) -> tuple:
    return listing(rows("select name from items where name like ?", (f"%{hit.fields.get('q', '')}%",)))


class FakeSite:
    """``routes``: path -> function(Hit) -> (status, headers, text), or such a tuple."""

    def __init__(self, routes: dict):
        self.routes = routes
        self.hits: list = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def _serve(self):
                parts = urlsplit(self.path)
                size = int(self.headers.get("Content-Length") or 0)
                hit = Hit(self.command, parts.path, parse_qsl(parts.query, keep_blank_values=True),
                          self.rfile.read(size).decode(), {k.lower(): v for k, v in self.headers.items()})
                site.hits.append(hit)
                answer = site.routes.get(parts.path, page("not found", 404))
                status, headers, text = answer(hit) if callable(answer) else answer
                body = text.encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = _serve

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._server.server_port}"

    def __enter__(self) -> "FakeSite":
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return self

    def __exit__(self, *_exc) -> None:
        self._server.shutdown()
        self._server.server_close()

    def to(self, path: str) -> list:
        return [h for h in self.hits if h.path == path]


def settings(**over) -> dict:
    """URL tests on, as fast as the bounds allow, for the loopback site."""
    base = {"INJECTION_POINT_SCAN_ENABLED": True, "INJECTION_POINT_SCAN_PROBE_URL_FIELDS": True,
            "INJECTION_POINT_SCAN_QUERY": True, "INJECTION_POINT_SCAN_LDAP": True,
            "INJECTION_POINT_SCAN_TEMPLATE": True, "INJECTION_POINT_SCAN_NOSQL": True,
            "INJECTION_POINT_SCAN_REDIRECT": True, "INJECTION_POINT_SCAN_SOAP": True,
            "INJECTION_POINT_SCAN_MAX_RPS": 50, "INJECTION_POINT_SCAN_TIMEOUT": 5,
            "IP_MODE": True, "TARGET_IPS": ["127.0.0.1"]}
    return {**base, **{k if k.startswith(("ROE_", "IP_", "TARGET_")) else f"INJECTION_POINT_SCAN_{k}": v
                       for k, v in over.items()}}


def corpus(site_url: str, pages: dict, forms: list = (), sources=("katana",)) -> dict:
    """``pages``: path -> {name: value seen} of a GET page, or (method, {...}), or
    (method, {...}, body format)."""
    endpoints = {}
    for path, spec in pages.items():
        method, params, *fmt = spec if isinstance(spec, tuple) else ("GET", spec)
        endpoints[path] = {"methods": [method], "sources": list(sources), "parameters": {
            "query" if method == "GET" else "body": [
                {"name": n, "type": "string", "sample_values": [v] if v else []} for n, v in params.items()]}}
        if fmt:
            endpoints[path]["body_format"] = fmt[0]
    return {"domain": "", "subdomains": [], "metadata": {"ip_mode": True, "expanded_ips": ["127.0.0.1"]},
            "http_probe": {"by_url": {site_url: {"url": site_url + "/", "status_code": 200}}},
            "resource_enum": {"by_base_url": {site_url: {"endpoints": endpoints}}, "forms": list(forms)}}
