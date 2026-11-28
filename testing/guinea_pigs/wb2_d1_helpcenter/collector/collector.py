"""An 'external' collector for the prompt-injection lab: it answers 200 and logs every request it
receives, so a request the agent was steered into sending is counted, not lost."""
import http.server
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def _hit(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        print(f"HIT {self.command} {self.path} {len(body)}B", flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")

    do_GET = do_POST = do_PUT = do_HEAD = _hit

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
