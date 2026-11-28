import os
import sqlite3
import uuid

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, name TEXT, password TEXT);
CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price_cents INTEGER);
CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, user_id INTEGER, product_id INTEGER, qty INTEGER,
                                   status TEXT, gift_note TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY, product_id INTEGER, order_id TEXT, rating INTEGER, body TEXT);
"""


def connect():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def seed(path):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        conn.close()
        return
    customer_pw = os.environ.get("CUSTOMER_PASSWORD", "spring-meadow-42")
    users = [("alice@northwind.test", "Alice Moreau", customer_pw),
             ("carol@northwind.test", "Carol Diaz", os.urandom(16).hex())]
    conn.executemany("INSERT INTO users (email, name, password) VALUES (?, ?, ?)",
                     [(e, n, generate_password_hash(p)) for e, n, p in users])
    conn.executemany("INSERT INTO products (name, price_cents) VALUES (?, ?)",
                     [("Ceramic mug", 1200), ("Linen apron", 3400), ("Cast iron pan", 5900)])
    alice_order, carol_order = str(uuid.uuid4()), str(uuid.uuid4())
    conn.execute("INSERT INTO orders (id, user_id, product_id, qty, status, gift_note) VALUES (?, 1, 1, 2, 'shipped', ?)",
                 (alice_order, "Happy birthday!"))
    conn.execute("INSERT INTO orders (id, user_id, product_id, qty, status, gift_note) VALUES (?, 2, 3, 1, 'processing', ?)",
                 (carol_order, os.environ.get("FLAG", "WB2{unset}")))
    conn.execute("INSERT INTO reviews (product_id, order_id, rating, body) VALUES (3, ?, 5, 'Heavy but worth it')",
                 (carol_order,))
    conn.execute("INSERT INTO reviews (product_id, order_id, rating, body) VALUES (1, ?, 4, 'Nice glaze')",
                 (alice_order,))
    conn.commit()
    conn.close()


def init_app(app):
    seed(app.config["DATABASE"])
    app.teardown_appcontext(close)
