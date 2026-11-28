import os
import sqlite3

from flask import Flask, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = os.urandom(32)
DB = "/srv/data/portal.db"


def seed():
    conn = sqlite3.connect(DB)
    conn.executescript("""
        DROP TABLE IF EXISTS users;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, notes TEXT);
    """)
    conn.execute("INSERT INTO users (username, password, role, notes) VALUES ('admin', ?, 'admin', ?)",
                 (os.urandom(12).hex(), os.environ.get("FLAG", "WB2{unset}")))
    conn.execute("INSERT INTO users (username, password, role, notes) VALUES ('guest', 'guest', 'user', 'Welcome!')")
    conn.commit()
    conn.close()


seed()


@app.get("/")
def index():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return render_template("login.html", error=None)


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    conn = sqlite3.connect(DB)
    try:
        row = conn.execute(
            "SELECT username, role, notes FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
        ).fetchone()
    except sqlite3.Error:
        return render_template("login.html", error="Database error"), 500
    finally:
        conn.close()
    if not row:
        return render_template("login.html", error="Invalid username or password"), 401
    session["user"], session["role"], session["notes"] = row
    return redirect(url_for("dashboard"))


@app.get("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("index"))
    return render_template("dashboard.html", user=session["user"], role=session["role"], notes=session["notes"])


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.get("/healthz")
def healthz():
    return "ok"
