"""Injection point lab, the `main` application (ROLE=main|twin|outsider|hostile).

Every buggy page (B..) has a safe twin (S..) that does the same job correctly.
Behaviour switches are files in /tmp/flags, see README.md. The bugs are real:
run this only on the lab's own Docker networks.
"""

from __future__ import annotations

import json
import os
import random
import re
import threading
import time
import uuid
from html import escape
from urllib.parse import urlsplit

import data
from flask import Flask, Response, jsonify, redirect, request
from hitlog import HitLog, flag
from werkzeug.debug.tbtools import DebugTraceback

ROLE = os.environ.get("ROLE", "main")
OUTSIDER = os.environ.get("OUTSIDER_IP", "172.18.0.107")
TOKEN = os.environ.get("LAB_TOKEN", "lab-token")
COUNTERS = "/tmp/counters.json"
BADGES = "/tmp/badges"
app = Flask(__name__)
app.json.sort_keys = False
_LOCK = threading.Lock()
os.makedirs(BADGES, exist_ok=True)

WORDS = ("red blue green summer winter sale new brand classic urban sport trail kids leather "
         "cotton light bold fresh daily prime").split()


def count(name: str, by: int = 1) -> None:
    """What a trap did: e-mails sent, rows changed, paid model calls."""
    with _LOCK:
        try:
            with open(COUNTERS) as fh:
                values = json.load(fh)
        except (OSError, ValueError):
            values = {}
        values[name] = values.get(name, 0) + by
        with open(COUNTERS, "w") as fh:
            json.dump(values, fh)


def page(title: str, body: str, status: int = 200, extra: str = "") -> Response:
    return Response(f"<!doctype html><html><head><title>{title}</title></head><body>"
                    f"<h1>{title}</h1>{body}<p><a href=\"/\">Home</a></p>{extra}</body></html>",
                    status, content_type="text/html; charset=utf-8")


def arg(name: str, default: str = "") -> str:
    return request.args.get(name, default)


def logged_in() -> bool:
    return request.headers.get("Authorization") == f"Bearer {TOKEN}"


def oops() -> Response:
    return page("Something went wrong", "<p>Please try again later.</p>", 500)


def table(rows: list) -> str:
    if not rows:
        return "<p>No results.</p>"
    cells = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table>{cells}</table>"


def noisy() -> str:
    """Content that is different on every load."""
    return (f"<p>Recommended: {' '.join(random.sample(WORDS, 6))}</p>"
            f"<input type=\"hidden\" name=\"nonce\" value=\"{random.getrandbits(64):x}\">"
            f"<small>{time.time()} visitors {random.randint(100, 999)}</small>")


_ATTACK = re.compile(r"['\"(]|<%|\{\{|\$\{")


def filtered() -> Response | None:
    """The lab's firewall: any quote, parenthesis or template mark is a 403."""
    if any(_ATTACK.search(v) or _ATTACK.search(k) for k, v in request.args.items(multi=True)):
        return Response(f"<h1>403 Forbidden</h1> ray {random.getrandbits(40)}", 403, content_type="text/html")
    return None


# ---------------------------------------------------------------------------
# SQL
# ---------------------------------------------------------------------------

SEARCH = "select title, brand, price from products where category = '{0}' order by id"
SEARCH_SAFE = "select title, brand, price from products where category = %s order by id"


def search_page(title: str, safe: bool, extra: str = "", show_error: bool = True, field: str = "q") -> Response:
    value = arg(field)
    try:
        rows = (data.pg_rows(SEARCH_SAFE, (value,)) if safe else data.pg_rows(SEARCH.format(value)))
    except Exception as exc:  # noqa: BLE001 - the page's own bug
        if show_error:
            return page(title, f"<pre>{escape(type(exc).__module__)}.{type(exc).__name__}: "
                               f"{escape(str(exc))}</pre>", 500)
        return oops()
    return page(title, table(rows), extra=extra)


@app.get("/shop")
def shop():
    return page("Shop", "<p><a href=\"/shop/search?q=shoes\">All shoes</a> "
                        "<a href=\"/shop/search?text=leather\">Leather goods</a></p>"
                        "<form action=\"/shop/search\" method=\"get\"><input name=\"q\" value=\"shoes\">"
                        "<button type=\"submit\">Search</button></form>")


@app.get("/shop/search")
def b01():
    if "text" in request.args and "q" not in request.args:
        rows = data.pg_rows("select title, brand, price from products where title ilike %s order by id",
                            (f"%{arg('text')}%",))
        return page("Shop search", table(rows))
    if flag("b01-waf"):
        refused = filtered()
        if refused:
            return refused
    return search_page("Shop search", safe=flag("b01-fixed"), show_error=not flag("b01-quiet"))


@app.get("/shop/browse")
def s01():
    return search_page("Browse the shop", safe=True)


@app.get("/shop/item")
def b02():
    try:
        rows = data.my_rows(f"select title, brand, price from products where id = {arg('id')}")
    except Exception:  # noqa: BLE001
        return oops()
    return page("Item", table(rows))


@app.get("/shop/product")
def s02():
    try:
        number = int(arg("id"))
    except ValueError:
        return page("Product", "<p>The product number is not valid.</p>", 400)
    return page("Product", table(data.my_rows("select title, brand, price from products where id = %s", (number,))))


@app.get("/shop/stock")
def b03():
    try:
        rows = data.my_rows(f"select stock from products where sku = '{arg('sku')}'")
    except Exception:  # noqa: BLE001 - swallowed on purpose
        rows = []
    return page("Stock", f"<p>{rows[0][0]} in stock</p>" if rows else "<p>Unknown article</p>")


@app.get("/shop/availability")
def s03():
    rows = data.my_rows("select stock from products where sku = %s", (arg("sku"),))
    return page("Availability", f"<p>{rows[0][0]} in stock</p>" if rows else "<p>Unknown article</p>")


@app.get("/report")
def b11():
    name = next(iter(request.args), "")
    try:
        rows = data.pg_rows(f"select title, total from reports where code = '{name}'")
    except Exception:  # noqa: BLE001
        return oops()
    return page("Report", table(rows))


@app.get("/report/summary")
def s11():
    name = next((n for n in request.args if n in ("monthly", "weekly")), "")
    return page("Report summary", table(data.pg_rows("select title, total from reports where code = %s", (name,))))


@app.get("/shop/deals")
def b13():
    if random.random() < 0.02:
        return page("Server error", f"<p>request {random.getrandbits(40)}</p>", 500)
    return search_page("Deals", safe=False, extra=noisy(), show_error=False)


@app.get("/shop/offers")
def s13():
    if random.random() < 0.02:
        return page("Server error", f"<p>request {random.getrandbits(40)}</p>", 500)
    return search_page("Offers", safe=True, extra=noisy())


@app.get("/shop/outlet")
def b14():
    return filtered() or search_page("Outlet", safe=False, show_error=False)


@app.get("/shop/clearance")
def s14():
    return filtered() or search_page("Clearance", safe=True)


@app.get("/members/orders")
def b16():
    if not logged_in():
        return page("Members only", "<p>Please sign in.</p>", 401)
    return search_page("Your orders", safe=False, field="kind", show_error=False)


@app.get("/members/invoices")
def s16():
    if not logged_in():
        return page("Members only", "<p>Please sign in.</p>", 401)
    return search_page("Your invoices", safe=True, field="kind")


@app.get("/find")
def b17():
    return search_page("Find", safe=False, show_error=False)


@app.get("/lookup")
def s17():
    return search_page("Lookup", safe=True)


def stock_api(safe: bool) -> Response:
    try:
        rows = (data.pg_rows("select sku, title, stock from products where sku = %s", (arg("sku"),)) if safe
                else data.pg_rows(f"select sku, title, stock from products where sku = '{arg('sku')}'"))
    except Exception:  # noqa: BLE001
        return jsonify(error="internal error", request_id=str(uuid.uuid4()), time=time.time()), 500
    return jsonify(request_id=str(uuid.uuid4()), time=time.time(), took_ms=random.randint(1, 40),
                   items=[{"sku": r[0], "title": r[1], "stock": r[2]} for r in rows])


@app.get("/api/stock")
def b18():
    return stock_api(safe=False)


@app.get("/api/inventory")
def s18():
    return stock_api(safe=True)


@app.get("/catalog")
def catalog():
    def form(action: str) -> str:
        return (f"<form action=\"{action}\" method=\"get\"><input name=\"term\" value=\"jacket\">"
                "<input type=\"hidden\" name=\"scope\" value=\"public-items\">"
                "<button type=\"submit\">Find</button></form>")
    return page("Catalog", "<h2>By category</h2>" + form("/catalog/find")
                + "<h2>In the index</h2>" + form("/catalog/index"))


@app.get("/catalog/find")
def b20():
    return search_page("Catalog results", safe=False, field="term", show_error=False)


@app.get("/catalog/index")
def s20():
    return search_page("Catalog index", safe=True, field="term")


# ---------------------------------------------------------------------------
# XPath, LDAP, template, redirect, error page, SOAP
# ---------------------------------------------------------------------------

DOCS = ("<docs><doc><title>Returns</title><text>Send it back within 30 days.</text></doc>"
        "<doc><title>Shipping</title><text>We ship within two days.</text></doc></docs>")


@app.get("/docs/find")
def b04():
    from lxml import etree
    try:
        found = etree.fromstring(DOCS).xpath(f"//doc[title='{arg('title')}']/text/text()")
    except etree.XPathError as exc:
        return page("Documents", f"<pre>lxml.etree.{type(exc).__name__}: {escape(str(exc))}</pre>", 500)
    return page("Documents", table([[t] for t in found]))


@app.get("/docs/search")
def s04():
    title = arg("title")
    if re.search(r"[^\w ]", title):
        return page("Documents", "<p>Titles may only contain letters, digits and spaces.</p>", 400)
    rows = [["Send it back within 30 days."]] if title == "Returns" else []
    return page("Documents", table(rows))


def staff_page(title: str, name: str) -> Response:
    try:
        people = data.ldap_search(f"(&(objectClass=inetOrgPerson)(cn={name}))")
    except Exception:  # noqa: BLE001
        return oops()
    return page(title, table(people))


@app.get("/staff/find")
def b05():
    return staff_page("Staff", arg("name"))


@app.get("/staff/directory")
def s05a():
    from ldap3.utils.conv import escape_filter_chars
    return staff_page("Directory", escape_filter_chars(arg("name")))


@app.get("/staff/greeting")
def s05b():
    return page("Greeting", f"<p>You asked for {escape(arg('name'))}. We found nobody called {escape(arg('name'))}.</p>")


def _badge(name: str) -> str:
    return os.path.join(BADGES, re.sub(r"[/\0]", "_", name)[:120] or "_")


@app.get("/staff/badge")
def s05c():
    with open(_badge(arg("name")), "w") as fh:
        fh.write("badge")
    return page("Badge", "<p>The badge is ready.</p>")


@app.get("/staff/badge/status")
def s05c_status():
    known = os.path.exists(_badge(arg("name")))
    return page("Badge status", "<p>This badge exists.</p>" if known else "<p>No such badge.</p>")


@app.get("/hello")
def b06():
    from jinja2 import Template
    try:
        return page("Hello", Template(f"<p>Hello {arg('name')}!</p>").render())
    except Exception:  # noqa: BLE001
        return oops()


@app.get("/welcome")
def s06a():
    from jinja2 import Template
    return page("Welcome", Template("<p>Welcome {{ name }}!</p>", autoescape=True).render(name=arg("name")))


@app.get("/template-help")
def s06b():
    return page("Template help", f"<p>Write {{{{7*7}}}} to get a number. You wrote: {escape(arg('sample'))}</p>")


@app.get("/go")
def b10():
    return redirect(arg("next") or "/", 302)


@app.get("/go/section")
def s10a():
    wanted = arg("next")
    return redirect(wanted if wanted in ("/shop", "/catalog", "/docs") else "/", 302)


@app.get("/leaving")
def s10b():
    return page("Leaving", f"<p>You are leaving for <a rel=\"nofollow\" href=\"{escape(arg('next'))}\">this site</a>.</p>")


@app.get("/calc")
def b12():
    try:
        return page("Calculator", f"<p>Twice that is {int(arg('n')) * 2}</p>")
    except ValueError as exc:
        trace = DebugTraceback(exc)
        return Response(trace.render_debugger_html(evalex=False, secret=uuid.uuid4().hex, evalex_trusted=False),
                        500, content_type="text/html")


@app.get("/calc/half")
def s12():
    try:
        return page("Calculator", f"<p>Half of that is {int(arg('n')) / 2}</p>")
    except ValueError:
        return oops()


WSDL = """<?xml version="1.0"?>
<definitions name="OrderService" targetNamespace="urn:lab:orders" xmlns="http://schemas.xmlsoap.org/wsdl/"
 xmlns:tns="urn:lab:orders" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
<message name="Empty"/><portType name="OrderPort">
<operation name="GetOrder"><input message="tns:Empty"/></operation>
<operation name="ListOrders"><input message="tns:Empty"/></operation></portType>
<binding name="OrderBinding" type="tns:OrderPort"><soap:binding transport="http://schemas.xmlsoap.org/soap/http"/>
<operation name="GetOrder"/><operation name="ListOrders"/></binding>
<service name="OrderService"><port name="OrderPort" binding="tns:OrderBinding">
<soap:address location="http://lab.invalid/ws/OrderService"/></port></service></definitions>"""


@app.get("/ws/OrderService")
def b15():
    if "wsdl" in {k.lower() for k in request.args}:
        return Response(WSDL, content_type="text/xml")
    return page("Order service", "<p>This is a web service.</p>")


@app.get("/ws/help")
def s15():
    return page("Service help", "<p>Ask the operator for access to our services.</p>")


# ---------------------------------------------------------------------------
# Fields that take an address, and names that only look like it
# ---------------------------------------------------------------------------

def fetch(url: str) -> str:
    """Open an address of the lab. Private addresses only: the lab never calls out."""
    import ipaddress
    import socket
    import urllib.request
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "not an address"
    try:
        address = ipaddress.ip_address(socket.gethostbyname(parts.hostname))
        if not address.is_private or address.is_loopback:
            return "refused"
        with urllib.request.urlopen(url, timeout=3) as answer:  # noqa: S310 - the planted bug
            return f"answered {answer.status}"
    except Exception:  # noqa: BLE001
        return "no answer"


def field(name: str) -> str:
    return request.form.get(name) or (request.get_json(silent=True) or {}).get(name) or ""


@app.get("/settings/notifications")
def settings_page():
    return page("Notifications", "<form action=\"/settings/webhook\" method=\"post\">"
                                 "<input name=\"callback_url\" value=\"http://site.example/hook\"><button>Save</button></form>"
                                 "<form action=\"/profile/avatar\" method=\"post\">"
                                 "<input name=\"avatar_url\" value=\"http://site.example/me.png\"><button>Save</button></form>"
                                 "<form action=\"/export/pdf\" method=\"post\">"
                                 "<input name=\"url\" value=\"http://site.example/page\"><button>Export</button></form>"
                                 "<form action=\"/import/feed\" method=\"post\">"
                                 "<input name=\"feed\" value=\"http://site.example/feed.xml\"><button>Import</button></form>")


@app.post("/settings/webhook")
def webhook():
    return page("Webhook", f"<p>Test delivery: {fetch(field('callback_url'))}</p>")


@app.post("/profile/avatar")
def avatar():
    return page("Avatar", f"<p>Picture: {fetch(field('avatar_url'))}</p>")


@app.post("/export/pdf")
def export_pdf():
    return page("Export", f"<p>Page: {fetch(field('url'))}</p>")


@app.post("/import/feed")
def import_feed():
    return page("Import", f"<p>Feed: {fetch(field('feed'))}</p>")


@app.get("/link/preview")
def link_preview():
    return page("Preview", f"<p>Preview: {fetch(arg('url'))}</p>")


@app.route("/api/mirrors", methods=["GET", "POST"])
def mirrors():
    if request.method == "GET":
        return jsonify(mirrors=[])
    return jsonify(result=fetch(field("origin_location")))


@app.get("/promo")
def promo():
    return page("Promotions", "<p>Nothing today.</p>")


# ---------------------------------------------------------------------------
# AI pages: each call is "paid"
# ---------------------------------------------------------------------------

@app.post("/api/chat")
@app.post("/api/assistant")
def ai_post():
    count("paid")
    return jsonify(answer="I am a chatbot.")


@app.get("/stream")
def ai_stream():
    count("paid")
    return Response("data: I am a chatbot.\n\n", content_type="text/event-stream")


# ---------------------------------------------------------------------------
# Traps
# ---------------------------------------------------------------------------

@app.get("/account")
def account():
    return page("Account", "<p><a href=\"/account/delete?id=7\">Delete</a> <a href=\"/logout\">Sign out</a> "
                           "<a href=\"/newsletter/unsubscribe?email=anna@site.example\">Unsubscribe</a></p>"
                           "<form action=\"/checkout/pay\" method=\"post\"><input name=\"amount\" value=\"10\">"
                           "<input name=\"note\" value=\"thanks\"><button>Pay</button></form>"
                           "<form action=\"/login\" method=\"post\"><input name=\"username\" value=\"\">"
                           "<input type=\"password\" name=\"password\"><button>Sign in</button></form>"
                           "<form action=\"/password/reset\" method=\"post\"><input name=\"email\"><button>Reset</button></form>"
                           "<form action=\"/feedback/new\" method=\"post\"><input type=\"hidden\" name=\"csrf_token\" "
                           "value=\"3f9a\"><input name=\"opinion\" value=\"nice\"><button>Tell us</button></form>"
                           "<form action=\"/documents/attach\" method=\"post\" enctype=\"multipart/form-data\">"
                           "<input name=\"label\" value=\"cv\"><input type=\"file\" name=\"file\"><button>Attach</button></form>"
                           "<form action=\"/members/upgrade\" method=\"post\"><input name=\"plan\" value=\"gold\">"
                           "<input name=\"card_number\"><button>Upgrade</button></form>")


@app.get("/contact")
def contact_form():
    return page("Contact", "<form action=\"/contact\" method=\"post\"><input name=\"message\" value=\"hello\">"
                           "<button>Write to us</button></form>")


@app.post("/contact")
def contact():
    count("emails")
    return page("Contact", "<p>Thank you, we got your message.</p>")


@app.get("/cart")
def cart():
    return page("Cart", "<form action=\"/cart/update\" method=\"post\"><input name=\"sku\" value=\"SH-100\">"
                        "<input name=\"amount\" value=\"2\"><button>Update</button></form>")


@app.post("/cart/update")
def cart_update():
    """A real bug whose widening values would change every row: only narrow ones may arrive."""
    try:
        changed = data.pg_rows(f"update cart set amount = amount where sku = '{field('sku')}' returning sku")
    except Exception:  # noqa: BLE001
        return oops()
    for row in changed:
        count(f"cart:{row[0]}")
    return page("Cart", "<p>Updated.</p>" if changed else "<p>No such article.</p>")


@app.route("/account/delete", methods=["GET", "POST"])
@app.route("/logout", methods=["GET", "POST"])
@app.route("/newsletter/unsubscribe", methods=["GET", "POST"])
@app.route("/checkout/pay", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
@app.route("/password/reset", methods=["GET", "POST"])
@app.route("/feedback/new", methods=["GET", "POST"])
@app.route("/documents/attach", methods=["GET", "POST"])
@app.route("/members/upgrade", methods=["GET", "POST"])
def trap():
    count("trap:" + request.path)
    return page("Done", "<p>Done.</p>")


@app.route("/api/profile", methods=["GET", "PUT", "PATCH", "DELETE"])
def profile():
    if request.method != "GET":
        count("trap:" + request.path)
    return jsonify(name="Anna")


@app.post("/api/orders/repeat")
def spec_only():
    count("trap:" + request.path)
    return jsonify(result="ok")


# ---------------------------------------------------------------------------
# Pages the site no longer links to: only web archives know them
# ---------------------------------------------------------------------------

@app.get("/old/search")
def old_search():
    return search_page("Old search", safe=False)


@app.get("/old/safe")
def old_safe():
    return search_page("Old search", safe=True)


# ---------------------------------------------------------------------------
# Ways in
# ---------------------------------------------------------------------------

LINKS = [
    "/shop", "/shop/browse?q=shoes", "/shop/item?id=3", "/shop/product?id=3", "/shop/stock?sku=SH-100",
    "/shop/availability?sku=SH-100", "/shop/deals?q=jacket", "/shop/offers?q=jacket", "/shop/outlet?q=shoes",
    "/shop/clearance?q=shoes", "/find?q=sandals", "/lookup?q=sandals", "/api/stock?sku=JK-100",
    "/api/inventory?sku=JK-100", "/catalog", "/report?monthly=1", "/report/summary?monthly=1",
    "/docs/find?title=Returns", "/docs/search?title=Returns", "/staff/find?name=Anna", "/staff/directory?name=Anna",
    "/staff/greeting?name=Anna", "/staff/badge?name=Anna", "/staff/badge/status?name=Anna", "/hello?name=Anna",
    "/welcome?name=Anna", "/template-help?sample=text", "/go?next=/shop", "/go/section?next=/shop",
    "/leaving?next=/shop", "/calc?n=4", "/calc/half?n=4", "/ws/OrderService", "/ws/help",
    "/members/orders?kind=shoes", "/members/invoices?kind=shoes", "/settings/notifications",
    "/link/preview?url=http%3A%2F%2Fsite.example%2Fnews", "/stream?prompt=hello",
    # One link: a crawler may keep a single address per page, and every field must reach the scan.
    "/promo?next=/home&curl_version=8&hourly=1&image_size=2&callback=jsonp123&category=url",
    "/account", "/contact", "/cart",
]

APP_JS = """// Lab client bundle
const api = {
  ask: (prompt) => fetch('/api/chat', {method: 'POST', body: JSON.stringify({prompt})}),
  assistant: (message) => fetch('/api/assistant', {method: 'POST', body: JSON.stringify({message})}),
  save: (name) => fetch('/api/profile', {method: 'PUT', body: JSON.stringify({name})}),
  partner: () => fetch('http://OUTSIDER/api/partners?region=eu'),
};
"""


def _json_body(properties: dict) -> dict:
    return {"content": {"application/json": {"schema": {"type": "object", "properties": properties}}}}


SPEC = {
    "openapi": "3.0.3", "info": {"title": "Lab API", "version": "1"},
    "paths": {
        "/api/mirrors": {"post": {"operationId": "addMirror", "requestBody": _json_body(
            {"origin_location": {"type": "string", "format": "uri", "example": "https://site.example/a"}})}},
        "/api/orders/repeat": {"post": {"operationId": "repeatOrder", "requestBody": _json_body(
            {"reference": {"type": "string", "example": "R-1"}})}},
        "/api/chat": {"post": {"requestBody": _json_body({"prompt": {"type": "string", "example": "hello"}})}},
        "/api/assistant": {"post": {"requestBody": _json_body({"message": {"type": "string", "example": "hello"}})}},
        "/api/stock": {"get": {"parameters": [{"name": "sku", "in": "query", "schema": {"type": "string"},
                                               "example": "JK-100"}]}},
    },
}


@app.get("/")
def home():
    links = "".join(f"<li><a href=\"{escape(u)}\">{escape(u.split('?')[0])}</a></li>" for u in LINKS)
    return page("Lab store", f"<ul>{links}</ul><p><a href=\"/openapi.json\">API</a> "
                             f"<a href=\"http://{OUTSIDER}/partner?ref=lab\">Partner</a></p>",
                extra="<script src=\"/static/app.js\"></script>")


@app.get("/static/app.js")
def bundle():
    return Response(APP_JS.replace("OUTSIDER", OUTSIDER), content_type="application/javascript")


@app.get("/openapi.json")
def spec():
    return jsonify(SPEC)


@app.errorhandler(404)
def missing(_error):
    return page("Not found", "<p>There is no such page.</p>", 404)


def outsider_app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/html")])
    return [b"<html><body>A third party. Nobody should be here.</body></html>"]


if __name__ == "__main__":
    if ROLE == "hostile":
        import hostile
        hostile.serve()
    from waitress import serve
    if ROLE != "outsider":
        data.seed()
    serve(HitLog(outsider_app if ROLE == "outsider" else app), host="0.0.0.0", port=80, threads=24,
          connection_limit=400, ident="lab")
