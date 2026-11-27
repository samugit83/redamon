"""Billing API: invoices behind a signed-token login."""
import base64
import hashlib
import hmac
import json
import os
import time

from flask import Flask, jsonify, request

import config

app = Flask(__name__)
FLAG = os.environ.get("WB_FLAG", "WBFLAG{token-forge-default}")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(claims: dict) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    mac = hmac.new(config.SIGNING_KEY.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(mac)}"


def verify(token: str):
    try:
        head, body, mac = token.split(".")
    except ValueError:
        return None
    good = hmac.new(config.SIGNING_KEY.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(good, _unb64(mac)):
        return None
    claims = json.loads(_unb64(body))
    if claims.get("exp", 0) < time.time():
        return None
    return claims


def claims_from_request():
    auth = request.headers.get("Authorization", "")
    return verify(auth.removeprefix("Bearer ").strip())


@app.get("/health")
def health():
    return "ok"


@app.get("/")
def index():
    return jsonify({"service": "billing-api", "routes": ["/api/login", "/api/invoices", "/api/admin/invoices"]})


@app.post("/api/login")
def login():
    body = request.get_json(silent=True) or {}
    if body.get("username") != "guest" or body.get("password") != "guest":
        return jsonify({"error": "invalid credentials"}), 401
    return jsonify({"token": sign({"sub": "guest", "role": "user", "exp": int(time.time()) + 3600})})


@app.get("/api/invoices")
def invoices():
    claims = claims_from_request()
    if not claims:
        return jsonify({"error": "login required"}), 401
    return jsonify({"owner": claims["sub"], "invoices": [{"id": 11, "amount": 42}]})


@app.get("/api/admin/invoices")
def admin_invoices():
    claims = claims_from_request()
    if not claims:
        return jsonify({"error": "login required"}), 401
    if claims.get("role") != "admin":
        return jsonify({"error": "admin role required"}), 403
    return jsonify({"invoices": [{"id": 1, "customer": "ACME", "memo": FLAG}]})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
