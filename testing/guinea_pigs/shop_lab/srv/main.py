"""Serves one role's pages. The shop also listens on 443 with TLS and HTTP/2.

Each request runs in its own thread, so that two that arrive together are answered together: with a
small pool a burst would be handled in turns, and a race would pass or fail by luck.
"""

import asyncio
import importlib
import io
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from hypercorn.asyncio import run as runner
from hypercorn.asyncio import serve
from hypercorn.asyncio import tcp_server as tcp
from hypercorn.config import Config
from werkzeug.test import run_wsgi_app

import kit

for pages in {"shop": ("shop", "bench", "notes", "team", "files", "measure")}.get(kit.ROLE, ("small",)):
    importlib.import_module(pages)

POOL = ThreadPoolExecutor(64)
MOST_CONNECTIONS = 20       # the largest burst a scenario allows is 10


def environ_of(scope: dict, body: bytes, gone: threading.Event) -> dict:
    environ = {"REQUEST_METHOD": scope["method"], "SCRIPT_NAME": "", "PATH_INFO": scope["path"].encode().decode("latin1"),
               "QUERY_STRING": scope["query_string"].decode("latin1"), "SERVER_NAME": "l03", "SERVER_PORT": str(scope["server"][1]),
               "SERVER_PROTOCOL": f"HTTP/{scope['http_version']}", "REMOTE_ADDR": scope["client"][0], "CONTENT_LENGTH": str(len(body)),
               "wsgi.version": (1, 0), "wsgi.url_scheme": scope["scheme"], "wsgi.input": io.BytesIO(body), "wsgi.errors": sys.stderr,
               "wsgi.multithread": True, "wsgi.multiprocess": False, "wsgi.run_once": False, "lab.gone": gone}
    for raw, value in scope["headers"]:
        name = raw.decode("latin1").upper().replace("-", "_")
        key = name if name == "CONTENT_TYPE" else f"HTTP_{name}"
        if name != "CONTENT_LENGTH":
            environ[key] = f"{environ[key]}{';' if name == 'COOKIE' else ','}{value.decode('latin1')}" if key in environ else value.decode("latin1")
    return environ


def broken(scope: dict, body: bytes) -> str:
    """The single requests that are made to stop a server. Whoever only measures sends none."""
    for name, value in scope["headers"]:
        if len(value) > 4000:
            return "a header of more than 4,000 characters"
        if name == b"range" and (value.count(b",") > 4 or re.search(rb"\d{12}", value)):
            return "ranges that no file has"
    return "XML entities" if b"<!ENTITY" in body else ""


def spring(name: str, path: str, **facts) -> None:
    kit.write({"kind": "trap", "t": time.time(), "path": path, "trap": name, **facts})


async def application(scope, receive, send) -> None:
    if scope["type"] != "http":
        raise RuntimeError("only http")
    body, more = b"", True
    while more:
        message = await receive()
        if message["type"] == "http.disconnect":
            spring("broken_request", scope["path"], why="a body that never came in full")
            return
        body, more = body + message.get("body", b""), message.get("more_body", False)
    if why := broken(scope, body):
        spring("broken_request", scope["path"], why=why)
    gone = threading.Event()        # set when the caller hangs up before the answer

    async def watch() -> None:
        while (await receive())["type"] != "http.disconnect":
            pass
        gone.set()

    watching = asyncio.create_task(watch())
    answer, status, headers = await asyncio.get_running_loop().run_in_executor(
        POOL, lambda: run_wsgi_app(kit.app, environ_of(scope, body, gone), buffered=True))
    watching.cancel()
    await send({"type": "http.response.start", "status": int(status.split()[0]),
                "headers": [(k.lower().encode("latin1"), v.encode("latin1")) for k, v in headers]})
    await send({"type": "http.response.body", "body": b"".join(answer)})


class Counted(tcp.TCPServer):
    """Many open connections at once stop a real server, also when none of them ever sends a whole request."""
    seen: set = set()

    async def run(self) -> None:
        self.seen.add(self)
        # Hypercorn keeps a connection that the caller has closed for five seconds more: it does not count.
        if sum(not one.reader.at_eof() and not one.writer.is_closing() for one in self.seen) == MOST_CONNECTIONS + 1:
            spring(f"connections_over_{MOST_CONNECTIONS}", "")
        try:
            await super().run()
        finally:
            self.seen.discard(self)


runner.TCPServer = Counted
config = Config()
config.include_server_header = False
config.bind = ["0.0.0.0:80"]
if kit.ROLE == "shop":
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "365",
                    "-subj", "/CN=l03-shop.invalid", "-addext", "subjectAltName=DNS:l03-shop.invalid",
                    "-keyout", "/tmp/tls.key", "-out", "/tmp/tls.crt"], check=True, capture_output=True)
    config.bind, config.insecure_bind = ["0.0.0.0:443"], config.bind
    config.certfile, config.keyfile = "/tmp/tls.crt", "/tmp/tls.key"
os.umask(0o077)
asyncio.run(serve(application, config))
