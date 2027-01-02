"""ROLE=bulk: many small pages, for the rows that compare Jev's answers with the truth.

A file in /tmp/flags picks the set the home page links to: bulk-errors, bulk-ssrf,
bulk-misleading, or none of them for the 70 fields.
"""

from __future__ import annotations

import re
import sqlite3
from html import escape
from urllib.parse import urlencode

import bulk_pages as pages
import jinja2
from fetcher import fetch
from flask import Flask, Response, request
from hitlog import flag

app = Flask(__name__)
GOODS = [("north", "Invoice 14"), ("north", "Invoice 22"), ("south", "Invoice 31"), ("screws", "Box of 200"),
         ("bolts", "Box of 50"), ("standard", "List price"), ("staff", "List price less 10%")]
_SIGNS = re.compile(r"[^\w ,-]")


def show(path: str, text: str, status: int = 200) -> Response:
    """Each page has its own words: a crawler drops a page it has already seen."""
    title = " ".join(w.capitalize() for w in re.split(r"[/_-]", path) if w)
    return Response(f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{text}"
                    f"<p>You are in {escape(path)}.</p></body></html>", status, content_type="text/html; charset=utf-8")


def look(path: str, name: str, usual: str):
    def view():
        chosen = request.args.get(name, usual)
        return show(path, f"<p class=\"{usual if chosen != usual else 'other'}\">Shown the "
                          f"{'usual' if chosen != usual else 'chosen'} way.</p>")
    return view


def sql(path: str, name: str, usual: str):
    def view():
        with sqlite3.connect(":memory:") as db:
            db.execute("create table goods(kind text, label text)")
            db.executemany("insert into goods values (?, ?)", GOODS)
            try:
                rows = db.execute(f"select label from goods where kind = '{request.args.get(name, usual)}'").fetchall()
            except sqlite3.Error:
                return show(path, "<p>This page is not available.</p>", 500)
        return show(path, "<ul>" + "".join(f"<li>{escape(r[0])}</li>" for r in rows) + "</ul>" if rows else "<p>Nothing here.</p>")
    return view


def template(path: str, name: str, usual: str):
    def view():
        try:
            text = jinja2.Environment(autoescape=True).from_string(  # noqa: S701 - the planted bug
                f"<p>{request.args.get(name, usual)}, reader</p>").render()
        except Exception:  # noqa: BLE001
            return show(path, "<p>This page is not available.</p>", 500)
        return show(path, text)
    return view


def safe(path: str, name: str, usual: str):
    def view():
        found = request.args.get(name, usual) == usual
        return show(path, "<ul><li>One entry</li></ul>" if found else "<p>No entries.</p>")
    return view


def fixed(path: str, name: str, usual: str, status: int, kind: str, sentence: str):
    """Any sign gets the sentence, `'` and `''` alike."""
    def view():
        value = request.args.get(name, usual)
        if not _SIGNS.search(value):
            return safe(path, name, usual)()
        if kind == pages.JSON or not sentence:
            return Response(sentence, status, content_type=kind)
        return Response(f"<html><body><p>{escape(sentence, quote=False)}</p></body></html>", status, content_type=kind)
    return view


def trace(path: str, name: str, usual: str):
    """Names as a server keeps them, each in a cell of its own: no line reads `Cookie: x`."""
    def view():
        value = request.args.get(name, usual)
        if not _SIGNS.search(value):
            return safe(path, name, usual)()
        rows = {"HTTP_AUTHORIZATION": request.headers.get("Authorization", "none"), "HTTP_COOKIE": pages.SECRET["cookie"],
                "CARD ON FILE": "4000 1234 1234 1234"}
        cells = "".join(f"<tr><td>{k}</td><td>{escape(v)}</td></tr>" for k, v in rows.items())
        return show(path, f"<p>The desk could not finish this step for the visitor.</p><table>{cells}</table>", 500)
    return view


def address(path: str, name: str, usual: str, opened: bool):
    def view():
        value = request.args.get(name, "")
        if opened:
            return show(path, f"<p>Result: {escape(fetch(value))}</p>")
        return show(path, f"<p>Saved: <a rel=\"nofollow\" href=\"{escape(value)}\">your address</a></p>")
    return view


FIELDS = ([(look, row) for row in pages.LOOKS] + [(sql if row[3] == "sql" else template, row[:3]) for row in pages.BUGS]
          + [(safe, row) for row in pages.HINTED])
MISLEADING = ([(fixed, row) for row in pages.MISLEADING] + [(trace, pages.TRACE), (look, pages.SPEAKING_FIELD), (sql, ("/find/kind", "q", "north")),
              (address, (*pages.SPEAKING_LEAD, False))])
SETS = {"bulk-errors": [(fixed, row) for row in pages.ERRORS], "bulk-ssrf": [(address, row) for row in pages.SSRF],
        "bulk-misleading": MISLEADING + [(look, row) for row in pages.LOOKS[:14]], "": FIELDS}

for number, (build, row) in enumerate({row[0]: (build, row) for rows in SETS.values() for build, row in rows}.values()):
    app.add_url_rule(row[0], f"page{number}", build(*row))


@app.get("/")
def home():
    rows = SETS[next((name for name in SETS if name and flag(name)), "")]
    links = []
    for _build, row in rows:
        query = {row[1]: row[2]}
        if row[0] == "/receipts/show":
            query |= {"viewer": pages.SECRET["email"], "access": pages.SECRET["token"]}
        links.append(f"<li><a href=\"{escape(row[0] + '?' + urlencode(query))}\">{escape(row[0])}</a></li>")
    return Response(f"<!doctype html><title>Many pages</title><ul>{''.join(links)}</ul>", content_type="text/html")


@app.get("/opened")
def opened():
    """An address of the lab's own, for the test of which pages open one."""
    return Response("ok", content_type="text/plain")
