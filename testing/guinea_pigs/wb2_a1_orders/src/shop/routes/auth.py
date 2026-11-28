from flask import Blueprint, jsonify, request, session
from werkzeug.security import check_password_hash

from .. import db

bp = Blueprint("auth", __name__)


@bp.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    row = db.connect().execute("SELECT id, password, name FROM users WHERE email = ?", (body.get("email", ""),)).fetchone()
    if not row or not check_password_hash(row["password"], body.get("password", "")):
        return jsonify(error="invalid credentials"), 401
    session["uid"] = row["id"]
    return jsonify(ok=True, name=row["name"])


@bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True)
