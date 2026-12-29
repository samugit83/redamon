"""Pellworth Cleaning: the customer site of a cleaning company."""
from __future__ import annotations

import random
import re
import time
from datetime import date, datetime
from fnmatch import fnmatchcase

from flask import Flask, abort, jsonify, redirect, render_template, request
from markupsafe import Markup, escape
from werkzeug.serving import run_simple

from content import (ARTICLES, AUDITS, BUILDINGS, CHECKLIST, GLOSSARY, KEYS, LOST, MESSAGES, PAGES, PRICES, ROTA, SERVICES,
                     SUPPLIES, TEAM)
from hitlog import HitLog

app = Flask(__name__)
app.json.sort_keys = False
PAGE_SIZE = 4


def arg(name: str, default: str = "") -> str:
    return request.args.get(name, default)


def sent(name: str) -> str:
    return request.form.get(name, "")


def spoken(value: str) -> Markup:
    """The visitor's words between quotation marks, with their own quotation marks kept."""
    return Markup('"' + value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") + '"')


def say(title: str, *lines, status: int = 200):
    return render_template("text.html", title=title, lines=lines), status


def check(value: str, pattern: str, hint: str):
    """None when the value fits; otherwise a page that names the first character that does not."""
    if re.fullmatch(pattern, value):
        return None
    odd = re.search(r"[^0-9A-Za-z -]", value)
    where = Markup("Unexpected character {} at position {}. ").format(spoken(odd.group()), odd.start() + 1) if odd else Markup("")
    return say("Please check your entry", where + escape(hint), status=400)


def stumble(share: float):
    if random.random() < share:
        abort(500)


@app.errorhandler(404)
def missing(_):
    return say("Nothing here", "We looked under the mat as well.", status=404)


# ---- reading ---------------------------------------------------------------

@app.get("/")
def home():
    return render_template("home.html", title="Clean rooms, quiet people", services=SERVICES)


@app.get("/search")
def search():
    q, area = arg("q").strip(), arg("area")
    words = set(re.findall(r"\w+", q.lower()))
    found = [a for a in ARTICLES if words & set(re.findall(r"\w+", " ".join(a).lower())) and area in ("", a[0])]
    return render_template("search.html", title="Search", q=q, area=area, found=found, areas=sorted({a[0] for a in ARTICLES}))


@app.get("/services")
def services():
    return render_template("services.html", title="Services", services=SERVICES)


@app.get("/services/view")
def service():
    name = arg("name", "Office round")
    if name not in SERVICES:
        return say("Services", Markup("We do not offer {}.").format(spoken(name)), status=404)
    return say(name, SERVICES[name], f"Price: {PRICES[name][0]}. Time: {PRICES[name][1]}.")


@app.get("/prices")
def prices():
    return render_template("prices.html", title="Prices", prices=PRICES)


@app.get("/prices/compare")
def compare():
    first, second = arg("first", "Office round"), arg("second", "Deep clean")
    unknown = [name for name in (first, second) if name not in PRICES]
    if unknown:
        return say("Compare", Markup("There is no price for {}.").format(spoken(unknown[0])))
    return render_template("compare.html", title="Compare", names=(first, second), prices=PRICES)


@app.get("/coverage")
def coverage():
    postcode = arg("postcode")
    if not postcode:
        return render_template("ask.html", title="Do we come to you?", action="/coverage", method="get", button="Check",
                               fields=[("postcode", "Postcode", "PW4 21")])
    return check(postcode, r"[A-Z]{2}[0-9] [0-9]{2}", "A postcode looks like PW4 21.") or say(
        "Do we come to you?", f"Yes, {postcode} is on our round." if postcode.startswith("PW") else f"Not yet. {postcode} is too far for our vans.")


@app.get("/calendar")
def calendar():
    week = arg("week", "2025-W15")
    refused = check(week, r"20[0-9]{2}-W(0[1-9]|[1-4][0-9]|5[0-2])", "A week looks like 2025-W15.")
    if refused:
        return refused
    monday = date.fromisocalendar(int(week[:4]), int(week[6:]), 1)
    return render_template("calendar.html", title=f"Week {week[6:]}", monday=monday, week=week)


@app.get("/team")
def team():
    return render_template("team.html", title="Team", people=TEAM)


@app.get("/team/find")
def team_find():
    name = arg("name").strip()
    people = [p for p in TEAM if name and name.lower() in p[0].lower()]
    return render_template("found.html", title="Find a colleague", action="/team/find", field="name", label="Name", value=name or "O'Dowd",
                           asked=spoken(name) if name else None, rows=people)


@app.get("/team/pattern")
def team_pattern():
    match = arg("match", "*")[:60]
    people = [p for p in TEAM if fnmatchcase(p[0].lower(), re.sub(r"[\[\]]", "", match.lower()))]
    return render_template("found.html", title="Names by pattern", action="/team/pattern", field="match", value=match,
                           label="Pattern, where * stands for any letters and ? for one", asked=spoken(match), rows=people)


@app.get("/supplies")
def supplies():
    order = {"name": 1, "price": 2}.get(arg("sort"), 0)
    page = arg("page", "1")
    number = int(page) if re.fullmatch(r"[1-3]", page) else 1
    items = sorted(SUPPLIES, key=lambda s: s[order])[(number - 1) * PAGE_SIZE:number * PAGE_SIZE]
    return render_template("supplies.html", title="Supplies", items=items, number=number, sort=("code", "name", "price")[order])


@app.get("/supplies/item")
def supply():
    code = arg("code", "CL-01")
    item = next((s for s in SUPPLIES if s[0] == code), None)
    return say(item[1], f"Article {item[0]}, {item[2]:.2f} each.") if item else say("Supplies", Markup("No article {}.").format(spoken(code)), status=404)


@app.get("/live")
def live():
    building = arg("building", "mill")
    return render_template("live.html", title="Right now", name=BUILDINGS.get(building), asked=spoken(building), now=datetime.now(),
                           people=random.randint(1, 9), ticket=f"{random.getrandbits(40):010x}", floors=random.sample(range(1, 7), 3), buildings=BUILDINGS)


@app.get("/stats")
def stats():
    month = arg("month", "2025-03")
    time.sleep(random.uniform(1.2, 3.2))
    refused = check(month, r"20[0-9]{2}-(0[1-9]|1[0-2])", "A month looks like 2025-03.")
    if refused:
        return refused
    seed = sum(map(ord, month))
    return render_template("stats.html", title=f"Figures for {month}", visits=seed % 90 + 210, hours=seed * 3 % 400 + 600)


@app.get("/audits")
def audits():
    return render_template("audits.html", title="Monthly notes", audits=AUDITS)


@app.get("/audits/view")
def audit():
    stumble(0.08)
    no = arg("no", "121")
    note = AUDITS.get(int(no)) if re.fullmatch(r"[0-9]{1,6}", no) else None
    return say(f"Note {no}", f"{note[0]}, {note[1]}", note[2]) if note else say("Monthly notes", "There is no note with this number.", status=404)


@app.get("/tips")
def tips():
    topic = arg("topic", "Floors")
    lines = [f"{title}. {text}" for area, title, text in ARTICLES if area == topic]
    lines += random.sample([f"{title}. {text}" for area, title, text in ARTICLES if area != topic], 2)
    return render_template("tips.html", title="Tips", topic=topic, lines=lines, topics=sorted({a[0] for a in ARTICLES}))


@app.get("/mailings")
def mailings():
    return render_template("mailings.html", title="Letters to tenants", name=arg("name", "Mrs Winter"))


@app.get("/glossary")
def glossary():
    letter = arg("letter", "s")
    return render_template("glossary.html", title="Glossary", letter=letter, terms=GLOSSARY.get(letter.lower(), []), letters=GLOSSARY)


@app.get("/jump")
def jump():
    return redirect({"prices": "/prices", "team": "/team", "jobs": "/jobs", "calendar": "/calendar"}.get(arg("to"), "/"))


# ---- forms -----------------------------------------------------------------

@app.get("/quote")
def quote():
    return render_template("ask.html", title="A quick estimate", action="/quote/estimate", method="post", button="Estimate", fields=[
        ("rooms", "Rooms", "6"), ("area", "Square metres", "180"), ("windows", "Windows", "14"), ("visits", "Visits a month", "4")])


@app.post("/quote/estimate")
def estimate():
    values = {}
    for name, top in (("rooms", 200), ("area", 5000), ("windows", 800), ("visits", 31)):
        text = sent(name)
        if not re.fullmatch(r"[0-9]{1,4}", text) or int(text) > top:
            return say("A quick estimate", Markup("The number of {} cannot be {}. Enter a whole number up to {}.").format(name, spoken(text), top), status=422)
        values[name] = int(text)
    each = 12 + values["rooms"] * 2.5 + values["area"] * 0.11 + values["windows"] * 0.4
    return say("A quick estimate", f"About {each:.2f} per visit, {each * values['visits']:.2f} per month.")


@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    if request.method == "GET":
        return render_template("ask.html", title="Feedback", action="/feedback", method="post", button="Send", fields=[
            ("name", "Name", "Ada Winter"), ("rating", "Stars, 1 to 5", "4"), ("comment", "Comment", "The hall smells of lemon now.")])
    if not re.fullmatch(r"[1-5]", sent("rating")):
        return say("Feedback", "Please give one to five stars.", status=422)
    return render_template("thanks.html", title="Thank you", name=sent("name"), stars=int(sent("rating")), comment=sent("comment"))


@app.get("/signs")
def signs():
    return render_template("ask.html", title="Signs", action="/signs/preview", method="post", button="Preview", fields=[("text", "Text", "Wet floor, please don't run")])


@app.post("/signs/preview")
def sign():
    return render_template("sign.html", title="Your sign", text=spoken(sent("text")))


@app.get("/lost")
def lost():
    return render_template("ask.html", title="Lost property", action="/lost/find", method="post", button="Find", fields=[("item", "What", "umbrella"), ("place", "Where", "Mill")])


@app.post("/lost/find")
def lost_find():
    stumble(0.06)
    item, place = sent("item").lower(), sent("place").lower()
    rows = [line for line in LOST if item in line[0].lower() and place in line[1].lower()]
    return render_template("rows.html", title="Lost property", rows=rows, back="/lost", none="Nobody has handed that in.")


@app.get("/keys")
def keys():
    return render_template("ask.html", title="Keys", action="/keys/lookup", method="post", button="Look up", fields=[("holder", "Who holds them?", "Jory Pike")])


@app.post("/keys/lookup")
def keys_lookup():
    time.sleep(random.uniform(0.8, 2.4))
    holder = sent("holder")
    text = Markup("{} holds {} keys.").format(holder, KEYS[holder]) if holder in KEYS else Markup("{} holds no keys.").format(spoken(holder))
    return say("Keys", text)


# ---- JSON ------------------------------------------------------------------

def body() -> dict:
    data = request.get_json(silent=True, force=True)
    return data if isinstance(data, dict) else {}


def refuse(text: str, status: int = 422):
    return jsonify(error=text), status


@app.get("/rota")
def rota():
    return render_template("calls.html", title="Rota", lead="Who is where this week.", call="/api/rota/search", fields=[("name", "Name", "Tomas"), ("day", "Day", "Monday")])


@app.post("/api/rota/search")
def rota_search():
    name, day = body().get("name", ""), body().get("day", "")
    if not isinstance(name, str) or not isinstance(day, str):
        return refuse("name and day are texts")
    rows = [{"name": n, "day": d, "place": p} for n, d, p in ROTA if name.lower() in n.lower() and day in ("", d)]
    return jsonify(asked=f"{name} / {day}", count=len(rows), rows=rows)


@app.get("/checklists")
def checklists():
    return render_template("calls.html", title="Checklists", lead="What is done and what is left.", call="/api/checklists/filter", fields=[("room", "Room", "kitchen"), ("state", "State", "open")])


@app.post("/api/checklists/filter")
def checklists_filter():
    room, state = body().get("room"), body().get("state")
    if room not in ("kitchen", "lobby", "stairs") or state not in ("open", "done"):
        return refuse(f"no list for room {room!s} with state {state!s}")
    return jsonify(updated=datetime.now().isoformat(timespec="seconds"), tasks=[t for r, t, done in CHECKLIST if r == room and done == (state == "done")])


@app.get("/dilution")
def dilution():
    return render_template("calls.html", title="Dilution", lead="How much concentrate goes into the bucket.", call="/api/dilution/convert", fields=[("litres", "Litres", "8"), ("ratio", "Ratio", "1:40")])


@app.post("/api/dilution/convert")
def dilution_convert():
    litres, ratio = str(body().get("litres", "")), str(body().get("ratio", ""))
    if not re.fullmatch(r"[0-9]{1,3}(\.[0-9])?", litres) or not re.fullmatch(r"1:[1-9][0-9]{0,2}", ratio):
        return refuse(f"cannot read litres={litres} ratio={ratio}", 400)
    return jsonify(millilitres=round(float(litres) * 1000 / int(ratio[2:])))


@app.get("/board")
def board():
    return render_template("calls.html", title="Notice board", lead="Short messages from the teams.", call="/api/board/search", fields=[("phrase", "Phrase", "door")])


@app.post("/api/board/search")
def board_search():
    phrase = body().get("phrase")
    if not isinstance(phrase, str):
        return refuse("phrase is a text")
    if random.random() < 0.05:
        return jsonify(error="the board is being wiped, try again"), 500
    return jsonify(phrase=phrase, messages=[m for m in MESSAGES if phrase.lower() in m.lower()])


@app.get("/openapi.json")
def openapi():
    def call(summary: str, **example):
        return {"post": {"summary": summary, "requestBody": {"required": True, "content": {"application/json": {
            "schema": {"type": "object", "required": list(example), "properties": {k: {"type": "string", "example": v} for k, v in example.items()}},
            "example": example}}}, "responses": {"200": {"description": "The answer"}}}}
    return jsonify(openapi="3.0.3", info={"title": "Pellworth team API", "version": "1.1"}, servers=[{"url": "/"}], paths={
        "/api/rota/search": call("Search the rota", name="Tomas", day="Monday"),
        "/api/checklists/filter": call("Tasks of a room", room="kitchen", state="open"),
        "/api/dilution/convert": call("Concentrate for a bucket", litres="8", ratio="1:40"),
        "/api/board/search": call("Search the notice board", phrase="door")})


@app.get("/<slug>")
def page(slug):
    return say(PAGES[slug][0], *PAGES[slug][1]) if slug in PAGES else missing(None)


if __name__ == "__main__":
    run_simple("0.0.0.0", 80, HitLog(app), threaded=True)
