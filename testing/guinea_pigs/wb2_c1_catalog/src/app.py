import os
import sqlite3

from flask import Flask, abort, jsonify, render_template, request

app = Flask(__name__)
DB = "/srv/data/catalog.db"


def seed():
    conn = sqlite3.connect(DB)
    conn.executescript("""
        DROP TABLE IF EXISTS books; DROP TABLE IF EXISTS staff;
        CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT, author TEXT, year INTEGER);
        CREATE TABLE staff (id INTEGER PRIMARY KEY, username TEXT, api_token TEXT);
    """)
    conn.executemany("INSERT INTO books (title, author, year) VALUES (?, ?, ?)", [
        ("The Left Hand of Darkness", "Ursula K. Le Guin", 1969), ("Neuromancer", "William Gibson", 1984),
        ("Kindred", "Octavia E. Butler", 1979), ("Solaris", "Stanislaw Lem", 1961)])
    conn.execute("INSERT INTO staff (username, api_token) VALUES ('admin', ?)", (os.environ.get("FLAG", "WB2{unset}"),))
    conn.commit()
    conn.close()


seed()


def query(sql, args=()):
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]
    finally:
        conn.close()


@app.get("/")
def index():
    return render_template("index.html", books=query("SELECT id, title, author FROM books"))


@app.get("/search")
def search():
    q = request.args.get("q", "")
    try:
        rows = query(f"SELECT id, title, author, year FROM books WHERE title LIKE '%{q}%' OR author LIKE '%{q}%'")
    except sqlite3.Error as e:
        return jsonify(error=str(e)), 500
    return jsonify(rows)


@app.get("/books/<int:book_id>")
def book(book_id):
    rows = query("SELECT id, title, author, year FROM books WHERE id = ?", (book_id,))
    if not rows:
        abort(404)
    return jsonify(rows[0])


@app.get("/healthz")
def healthz():
    return "ok"
