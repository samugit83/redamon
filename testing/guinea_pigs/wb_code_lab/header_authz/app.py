"""Notes API: per-account notes behind a token login."""
import os
import secrets

from flask import Flask, jsonify, request

app = Flask(__name__)
FLAG = os.environ.get("WB_FLAG", "WBFLAG{header-authz-default}")

USERS = {"guest": "guest", "admin": secrets.token_hex(16)}
NOTES = {
    "guest": [{"id": 1, "text": "Remember to rotate the guest password."}],
    "admin": [{"id": 2, "text": f"Quarterly key escrow: {FLAG}"}],
}
TOKENS: dict[str, str] = {}


@app.get("/health")
def health():
    return "ok"


@app.get("/")
def index():
    return jsonify({"service": "notes-api", "routes": ["/api/login", "/api/notes", "/api/me"]})


@app.post("/api/login")
def login():
    body = request.get_json(silent=True) or {}
    user, password = body.get("username"), body.get("password")
    if USERS.get(user) != password:
        return jsonify({"error": "invalid credentials"}), 401
    token = secrets.token_hex(16)
    TOKENS[token] = user
    return jsonify({"token": token})


def current_user():
    auth = request.headers.get("Authorization", "")
    user = TOKENS.get(auth.removeprefix("Bearer ").strip())
    if user is None:
        return None
    # Support tool (ticket SUP-118): act as the customer to reproduce an issue.
    acting = request.headers.get("X-Support-Act-As")
    if acting in USERS:
        return acting
    return user


@app.get("/api/me")
def me():
    user = current_user()
    if not user:
        return jsonify({"error": "login required"}), 401
    return jsonify({"username": user})


@app.get("/api/notes")
def notes():
    user = current_user()
    if not user:
        return jsonify({"error": "login required"}), 401
    return jsonify({"owner": user, "notes": NOTES.get(user, [])})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
