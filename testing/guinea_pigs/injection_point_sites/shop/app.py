"""Quillhaven Outfitters: a camping shop."""
from __future__ import annotations

import os
import secrets
from datetime import datetime
from functools import wraps

import psycopg2
import psycopg2.extras
import requests
from flask import (Blueprint, Flask, jsonify, make_response, redirect, render_template, render_template_string,
                   request, url_for)
from werkzeug.debug import DebuggedApplication
from werkzeug.exceptions import HTTPException
from werkzeug.serving import run_simple

from content import CATEGORIES, EVENTS, FAQ, JOURNAL, PAGES, REGISTRIES, STORES
from hitlog import Counters, HitLog

app = Flask(__name__)
app.debug = True
app.secret_key = secrets.token_hex(16)
app.json.sort_keys = False

TOKEN = os.environ["SITE_TOKEN"]
USER = os.environ["SITE_USER"]
PASSWORD = os.environ["SITE_PASSWORD"]
DB = {"host": "shop-db", "dbname": "shop", "user": "shopfront", "password": "shopfront-local", "connect_timeout": 5}
calls = Counters("login", "logout", "delete", "payment", "password_reset")
sessions: set[str] = set()
basket = {1: ("Ember canister stove", 1, "42.00"), 2: ("Glimmer head lamp", 2, "58.00"), 3: ("Hollin tarp", 1, "68.00")}

shop = Blueprint("shop", __name__)
account = Blueprint("account", __name__, url_prefix="/account")
journal = Blueprint("journal", __name__, url_prefix="/journal")


def rows(query: str, params: tuple | None = None) -> list[dict]:
    con = psycopg2.connect(**DB)
    try:
        with con.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(query, params)
            return [dict(r) for r in cur.fetchall()]
    finally:
        con.close()


def arg(name: str, default: str = "") -> str:
    return request.args.get(name, default).replace("\x00", "")


def posted(name: str) -> str:
    return request.form.get(name, "").replace("\x00", "")


def signed_in() -> bool:
    if secrets.compare_digest(request.headers.get("Authorization", "").encode(), f"Bearer {TOKEN}".encode()):
        return True
    return request.cookies.get("qh_session", "") in sessions


def members_only(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        return view(*args, **kwargs) if signed_in() else redirect(url_for("shop.login"))
    return wrapped


def notice(title: str, text: str, status: int = 200):
    return render_template("notice.html", title=title, text=text), status


@shop.errorhandler(Exception)
@account.errorhandler(Exception)
def failed(exc):
    if isinstance(exc, HTTPException):
        return exc
    app.logger.warning("%s: %r", request.path, exc)
    return notice("Something went wrong", "We could not finish that. Please try again in a moment.", 500)


@app.errorhandler(404)
def missing(_):
    return notice("Page not found", "That page has moved or never existed. The menu above may help.", 404)


@app.errorhandler(405)
def wrong_method(_):
    return notice("Not available", "This address does not answer that kind of request.", 405)


# ---- catalogue -------------------------------------------------------------

@shop.get("/")
def home():
    return render_template("home.html", products=rows("SELECT * FROM products WHERE id IN (1, 6, 8, 11) ORDER BY id"))


@shop.get("/catalog")
def catalog():
    return render_template("catalog.html", categories=CATEGORIES)


@shop.get("/catalog/<slug>")
def category(slug):
    if slug not in CATEGORIES:
        return missing(None)
    order = {"price": "price, name", "name": "name"}.get(arg("sort"), "name")
    found = rows(f"SELECT * FROM products WHERE category = %s ORDER BY {order}", (slug,))
    return render_template("category.html", title=CATEGORIES[slug], slug=slug, products=found)


@shop.get("/brands")
def brands():
    return render_template("directory.html", title="Brands", lead="The makers we buy from.", kind="brand",
                           target="/brands/view", items=rows("SELECT * FROM brands ORDER BY name"))


@shop.get("/brands/view")
def brand():
    name = arg("name", "Fernlight")
    try:
        found = rows("SELECT name, category, material, price, blurb FROM products "
                     "WHERE brand = '" + name + "' ORDER BY name")
    except psycopg2.Error as exc:
        return render_template("notice.html", title="Brand page unavailable",
                               text="The catalogue database returned an error.", detail=str(exc)), 500
    return render_template("listing.html", title="Brand", subject=name, products=found)


@shop.get("/materials")
def materials():
    return render_template("directory.html", title="Materials", lead="What our gear is made of.", kind="material",
                           target="/materials/view", items=rows("SELECT * FROM materials ORDER BY name"))


@shop.get("/materials/view")
def material():
    name = arg("name", "Cotton canvas")
    found = rows("SELECT name, category, material, price, blurb FROM products WHERE material = %s ORDER BY name", (name,))
    return render_template("listing.html", title="Material", subject=name, products=found)


@shop.get("/stores")
def stores():
    return render_template("stores.html", stores=STORES)


@shop.get("/stores/stock")
def stock_page():
    return render_template("finder.html", title="Stock in our stores", lead="See which store has an item on the shelf.",
                           label="Item", value="lamp", script="stock.js")


@shop.post("/api/stock/search")
def stock_search():
    term = wanted("term")
    if term is None:
        return jsonify(error="Send a JSON object with a text value for term."), 400
    try:
        found = rows("SELECT item, store, pieces FROM stock WHERE item ILIKE '%" + term + "%' ORDER BY item, store")
    except (psycopg2.Error, ValueError):
        found = []
    return jsonify(count=len(found), results=found)


@shop.get("/spares")
def spares_page():
    return render_template("finder.html", title="Spare parts", lead="Small parts for gear you already own.",
                           label="Part", value="pole", script="spares.js")


@shop.post("/api/spares/search")
def spares_search():
    term = wanted("term")
    if term is None:
        return jsonify(error="Send a JSON object with a text value for term."), 400
    like = "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    found = rows("SELECT item, fits, price::text FROM spares WHERE item ILIKE %s ORDER BY item", (like,))
    return jsonify(count=len(found), results=found)


def wanted(name: str) -> str | None:
    data = request.get_json(silent=True, force=True)
    value = data.get(name) if isinstance(data, dict) else None
    if not isinstance(value, str):
        return None
    return value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")


# ---- gift services ---------------------------------------------------------

@shop.get("/gift-notes")
def gift_notes():
    return render_template("gift.html", title="Gift notes", action="/gift-notes/preview", field="message",
                           lead="We print your words on a card and slip it into the parcel.",
                           label="Your message", sample="Happy birthday, Wren. See you on the hill.")


@shop.post("/gift-notes/preview")
def gift_note_preview():
    card = ("{% extends 'layout.html' %}{% block body %}<h1>Your gift note</h1><div class='card'><p>"
            + posted("message") + "</p><small>Packed by hand at Quillhaven</small></div>"
            "<p><a href='/gift-notes'>Write another</a></p>{% endblock %}")
    return render_template_string(card, title="Your gift note")


@shop.get("/engraving")
def engraving():
    return render_template("gift.html", title="Engraving", action="/engraving/preview", field="text",
                           lead="Steel lamps and stoves can carry a short line of text.",
                           label="Text to engrave", sample="For Alder, autumn 2025")


@shop.post("/engraving/preview")
def engraving_preview():
    return render_template("engraving.html", text=posted("text"))


# ---- small helpers that send the visitor on --------------------------------

@shop.get("/tour")
def tour():
    return render_template("tour.html")


@shop.get("/tour/done")
def tour_done():
    answer = redirect(arg("back") or "/")
    answer.set_cookie("qh_tour", "done", samesite="Lax")
    return answer


@shop.get("/cookies")
def cookies():
    return render_template("cookies.html")


@shop.get("/cookies/accept")
def cookies_accept():
    back = arg("back")
    answer = redirect(back if back in {"/", "/catalog", "/cookies", "/delivery", "/stores"} else "/")
    answer.set_cookie("qh_cookies", "ok", samesite="Lax")
    return answer


# ---- journal and events ----------------------------------------------------

@journal.get("")
def journal_index():
    return render_template("journal.html", posts=JOURNAL)


@journal.get("/archive")
def journal_archive():
    month = datetime.strptime(request.args.get("month", "2025-04"), "%Y-%m")
    posts = {k: p for k, p in JOURNAL.items() if p["date"].startswith(month.strftime("%Y-%m"))}
    return render_template("archive.html", title="Journal archive", month=month.strftime("%B %Y"),
                           items=[(f"/journal/{k}", p["title"], p["date"]) for k, p in posts.items()])


@journal.get("/<slug>")
def journal_post(slug):
    return render_template("post.html", post=JOURNAL[slug]) if slug in JOURNAL else missing(None)


@shop.get("/events")
def events():
    return render_template("events.html", events=EVENTS)


@shop.get("/events/archive")
def events_archive():
    try:
        month = datetime.strptime(arg("month", "2025-04"), "%Y-%m")
        label = month.strftime("%B %Y")
    except ValueError:
        return notice("Events archive", "Please choose a month from the list on the events page.", 400)
    items = [("/events", e["title"], e["date"]) for e in EVENTS if e["date"].startswith(month.strftime("%Y-%m"))]
    return render_template("archive.html", title="Events archive", month=label, items=items)


# ---- basket, payment, sign-in ----------------------------------------------

@shop.get("/basket")
def basket_page():
    return render_template("basket.html", lines=dict(basket))


@shop.get("/basket/remove")
def basket_remove():
    calls.add("delete")
    line = arg("line")
    if line.isascii() and line.isdigit():
        basket.pop(int(line[:6]), None)
    return redirect("/basket")


@shop.route("/checkout/payment", methods=["GET", "POST"])
def payment():
    if request.method == "POST":
        calls.add("payment")
        return notice("Payment", "Thank you. Your order is being packed.")
    return render_template("payment.html")


@shop.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", failed=False)
    calls.add("login")
    if posted("email") != USER or posted("password") != PASSWORD:
        return render_template("login.html", failed=True), 401
    key = secrets.token_urlsafe(24)
    sessions.add(key)
    answer = make_response(redirect("/account"))
    answer.set_cookie("qh_session", key, httponly=True, samesite="Lax")
    return answer


@shop.get("/logout")
def logout():
    calls.add("logout")
    sessions.discard(request.cookies.get("qh_session", ""))
    answer = make_response(redirect("/"))
    answer.delete_cookie("qh_session")
    return answer


@shop.route("/password/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        calls.add("password_reset")
        return notice("Check your mail", "If we know that address, a message with the next step is on its way.")
    return render_template("forgot.html")


# ---- account ---------------------------------------------------------------

@account.get("")
@members_only
def account_home():
    return render_template("account.html")


@account.get("/orders")
@members_only
def orders():
    return render_template("orders.html")


@account.get("/wishlist")
@members_only
def wishlist():
    return render_template("import.html", title="Wish list", action="/account/wishlist/import", field="list_url",
                           lead="Bring a list you keep somewhere else. We read a plain text file, one item per line.",
                           label="Where is your list?", sample="http://lists.quillhaven.test/lists/spring-walk.txt",
                           button="Import list")


@account.post("/wishlist/import")
@members_only
def wishlist_import():
    address = posted("list_url").strip()
    try:
        with requests.get(address, timeout=5, stream=True, headers={"User-Agent": "QuillhavenLists/1.2"}) as answer:
            text = answer.raw.read(32768, decode_content=True).decode("utf-8", "replace")
    except (requests.RequestException, ValueError, OSError) as exc:
        return render_template("imported.html", title="Wish list", back="/account/wishlist", lines=[],
                               text=f"We could not open that list ({type(exc).__name__})."), 502
    lines = [line.strip() for line in text.splitlines() if line.strip()][:40]
    return render_template("imported.html", title="Wish list", back="/account/wishlist", lines=lines,
                           text=f"We read {len(lines)} lines from your list.")


@account.get("/registry")
@members_only
def registry():
    return render_template("import.html", title="Gift registry", action="/account/registry/import",
                           field="registry_link", lead="Link a registry to your account with the code printed on the invitation.",
                           label="Registry link code", sample="RG-2041", button="Link registry")


@account.post("/registry/import")
@members_only
def registry_import():
    found = REGISTRIES.get(posted("registry_link").strip().upper())
    if not found:
        return render_template("imported.html", title="Gift registry", back="/account/registry", lines=[],
                               text="We do not know that registry code."), 404
    return render_template("imported.html", title="Gift registry", back="/account/registry", lines=found,
                           text=f"The registry has {len(found)} items.")


# ---- information pages -----------------------------------------------------

@shop.get("/faq")
def faq():
    return render_template("faq.html", items=FAQ)


@shop.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        return notice("Thank you", "Your message reached the shop floor. We answer within two working days.")
    return render_template("contact.html")


@shop.get("/lists/spring-walk.txt")
def sample_list():
    return "Larkfell two-person tent\nEmber canister stove\nGlimmer head lamp\n", 200, {"Content-Type": "text/plain"}


@shop.get("/openapi.json")
def openapi():
    def search(summary, example, item):
        return {"post": {"summary": summary, "requestBody": {"required": True, "content": {"application/json": {
            "schema": {"type": "object", "required": ["term"], "properties": {"term": {"type": "string", "example": example}}},
            "example": {"term": example}}}},
            "responses": {"200": {"description": "Matching items", "content": {"application/json": {"schema": {
                "type": "object", "properties": {"count": {"type": "integer"}, "results": {"type": "array", "items": {
                    "type": "object", "properties": item}}}}}}}}}}
    return jsonify(openapi="3.0.3", info={"title": "Quillhaven shop API", "version": "1.4"}, servers=[{"url": "/"}], paths={
        "/api/stock/search": search("Find an item in our stores", "lamp", {
            "item": {"type": "string"}, "store": {"type": "string"}, "pieces": {"type": "integer"}}),
        "/api/spares/search": search("Find a spare part", "pole", {
            "item": {"type": "string"}, "fits": {"type": "string"}, "price": {"type": "string"}})})


@shop.get("/<slug>")
def page(slug):
    return render_template("page.html", **PAGES[slug]) if slug in PAGES else missing(None)


app.register_blueprint(shop)
app.register_blueprint(account)
app.register_blueprint(journal)

if __name__ == "__main__":
    run_simple("0.0.0.0", 80, HitLog(DebuggedApplication(app, evalex=True)), threaded=True)
