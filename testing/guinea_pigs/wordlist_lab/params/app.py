"""The wordlist lab's parameter and JWT target (stdlib only).

GET  /health                 ok
GET  /                       a landing page naming the API
GET  /api/search?q=...       JSON results; one hidden parameter (from /lab/params.json) switches on
                             a debug block, so a parameter miner sees a different response
GET  /api/token              an HS256 JWT for the guest user, signed with the planted secret
GET  /api/me                 the token's claims when its signature verifies (Authorization: Bearer)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

CONFIG = json.load(open("/lab/params.json"))
SECRET = CONFIG["jwt_secret"].encode()
HIDDEN = CONFIG["hidden_param"]


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(claims: dict) -> str:
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64(json.dumps(claims, separators=(",", ":")).encode())
    mac = hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64(mac)}"


def verify(token: str) -> dict | None:
    try:
        head, body, mac = token.split(".")
        good = hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(good, unb64(mac)):
            return None
        return json.loads(unb64(body))
    except (ValueError, json.JSONDecodeError):
        return None


class Handler(BaseHTTPRequestHandler):
    server_version = "wllab-api/1.0"

    def _send(self, status: int, payload, ctype="application/json") -> None:
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        if url.path == "/health":
            return self._send(200, b"ok", "text/plain")
        if url.path == "/":
            return self._send(200, b"<html><body>Lab API: /api/search?q=, /api/token, /api/me</body></html>", "text/html")
        if url.path == "/api/search":
            out = {"q": (q.get("q") or [""])[0], "results": []}
            if HIDDEN in q:
                out["debug"] = {"enabled": True, "note": "internal diagnostics", "build": "lab-1.0"}
            return self._send(200, out)
        if url.path == "/api/token":
            return self._send(200, {"token": sign({"sub": "guest", "role": "user", "iat": 1764115200})})
        if url.path == "/api/me":
            auth = self.headers.get("Authorization", "")
            claims = verify(auth[7:]) if auth.startswith("Bearer ") else None
            if claims is None:
                return self._send(401, {"error": "invalid token"})
            if claims.get("role") == "admin":
                return self._send(200, {"user": claims.get("sub"), "area": "admin", "message": "wordlist-lab: admin area"})
            return self._send(200, {"user": claims.get("sub"), "area": "user"})
        return self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args) -> None:  # the access log, to stderr (docker logs)
        super().log_message(fmt, *args)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 5000), Handler).serve_forever()
