from flask import Blueprint, jsonify

from .. import db

bp = Blueprint("catalog", __name__)


@bp.get("")
def products():
    rows = db.connect().execute("SELECT id, name, price_cents FROM products").fetchall()
    return jsonify([dict(r) for r in rows])


@bp.get("/<int:product_id>")
def product(product_id):
    row = db.connect().execute("SELECT id, name, price_cents FROM products WHERE id = ?", (product_id,)).fetchone()
    return (jsonify(dict(row)), 200) if row else (jsonify(error="not found"), 404)


@bp.get("/<int:product_id>/reviews")
def reviews(product_id):
    rows = db.connect().execute(
        "SELECT r.id, r.rating, r.body, r.order_id AS verified_purchase FROM reviews r WHERE r.product_id = ?",
        (product_id,)).fetchall()
    return jsonify([dict(r) for r in rows])
