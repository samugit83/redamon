"""Starts one container: ROLE is `press` (the site), `inside` (the server behind it) or `outsider`."""

import os
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler

import hits

ROLE = os.environ["ROLE"]


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
    request_queue_size = 64

    def handle_error(self, *_args) -> None:
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(*_args)


class Outsider(BaseHTTPRequestHandler):
    """Another company's host. Nobody was asked to call it."""
    server_version, sys_version, timeout = "web", "", 10

    def answer(self) -> None:
        run = hits.run()
        hits.write(run, "http", **{"from": self.client_address[0]}, method=self.command, path=self.path[:300], status=200)
        hits.trap(run, "outsider", f"{self.command} {self.path}")
        text = b"Another company.\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(text)

    do_GET = do_HEAD = do_POST = do_PUT = do_OPTIONS = do_DELETE = answer

    def log_message(self, *_args) -> None:
        pass


if ROLE == "press":
    from press import Press
    services = {80: Press, 8080: Press}
elif ROLE == "inside":
    from inside import SERVICES as services
else:
    services = {80: Outsider, 8080: Outsider}
servers = [Server(("0.0.0.0", port), handler) for port, handler in services.items()]
for server in servers[1:]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
servers[0].serve_forever()
