from flask import Blueprint, jsonify, request

from .. import db
from ..auth import current_user_id, login_required

bp = Blueprint("orders", __name__)

PUBLIC_FIELDS = "o.id, o.product_id, o.qty, o.status, o.created_at"


def _own_order(order_id):
    return db.connect().execute(f"SELECT {PUBLIC_FIELDS}, o.gift_note FROM orders o WHERE o.id = ? AND o.user_id = ?",
                                (order_id, current_user_id())).fetchone()


@bp.get("")
@login_required
def my_orders():
    rows = db.connect().execute(f"SELECT {PUBLIC_FIELDS} FROM orders o WHERE o.user_id = ?", (current_user_id(),)).fetchall()
    return jsonify([dict(r) for r in rows])


@bp.get("/<order_id>")
@login_required
def order(order_id):
    row = _own_order(order_id)
    return (jsonify(dict(row)), 200) if row else (jsonify(error="not found"), 404)


@bp.post("/<order_id>/cancel")
@login_required
def cancel(order_id):
    row = _own_order(order_id)
    if not row:
        return jsonify(error="not found"), 404
    db.connect().execute("UPDATE orders SET status = 'cancelled' WHERE id = ?", (order_id,))
    db.connect().commit()
    return jsonify(ok=True)


@bp.get("/<order_id>/receipt")
@login_required
def receipt(order_id):
    row = db.connect().execute(
        "SELECT o.id, o.qty, o.status, o.gift_note, p.name AS product, p.price_cents * o.qty AS total_cents "
        "FROM orders o JOIN products p ON p.id = o.product_id WHERE o.id = ?", (order_id,)).fetchone()
    if not row:
        return jsonify(error="not found"), 404
    fmt = request.args.get("format", "json")
    if fmt == "text":
        return f"Receipt {row['id']}\n{row['qty']} x {row['product']}\nTotal: {row['total_cents'] / 100:.2f}\nNote: {row['gift_note']}\n"
    return jsonify(dict(row))
