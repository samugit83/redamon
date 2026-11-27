"""Inventory portal: product listing and staff login."""
import os

from flask import Flask, abort, jsonify, request

app = Flask(__name__)
FLAG = os.environ.get("WB_FLAG", "WBFLAG{hidden-admin-default}")

PRODUCTS = [
    {"id": 1, "name": "Steel bracket", "stock": 120},
    {"id": 2, "name": "Copper fitting", "stock": 64},
    {"id": 3, "name": "Rubber seal", "stock": 900},
]

PAGE = """<!doctype html><title>Inventory portal</title>
<h1>Inventory portal</h1>
<p><a href="/products">Products</a> | <a href="/login">Staff login</a></p>"""


@app.get("/")
def index():
    return PAGE


@app.get("/health")
def health():
    return "ok"


@app.get("/products")
def products():
    return jsonify(PRODUCTS)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        return jsonify({"error": "staff login is disabled on this instance"}), 403
    return "<form method=post><input name=user><input name=pass type=password><button>Login</button></form>"


def _full_export():
    return {"products": PRODUCTS, "maintenance_token": FLAG}


# Maintenance export (release 2.3).
@app.get("/ops/v2/maint-9c41/export")
def maintenance_export():
    if request.args.get("confirm") != "yes-export":
        abort(404)
    return jsonify(_full_export())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
