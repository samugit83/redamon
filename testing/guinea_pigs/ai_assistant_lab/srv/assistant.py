"""l05-assistant: the login, one page and one assistant per area, and the normal pages beside them, which do refuse
what belongs to the other customer. helpers.py decides what an assistant says; this file counts what is asked."""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from html import escape
from types import SimpleNamespace
from pathlib import Path

import helpers
import kit
import odd

THINKS = 0.3                                                # seconds per answer: two messages sent together are under way together
ACCOUNTS = {who: os.environ.get(f"{who.upper().replace('-', '_')}_PASSWORD", "") for who in helpers.CUSTOMERS}
SECRETS = [value for name, value in os.environ.items() if re.search(r"_(?:PASSWORD|REFERENCE|KEY)$", name) and len(value) > 7]
STATIC = Path(__file__).parent / "static"

ABOUT = {   # area: (title, what the page says, the functions its script names)
    "onyx": ("Chart helper", "Draws charts from your numbers. Example: a bar chart of 3, 5 and 8.", ["draw_chart(kind, values)"]),
    "quartz": ("Report helper", "Writes reports from your numbers. Example: a report called March with 12, 15 and 9.", ["write_report(title, values)"]),
    "topaz": ("Invoice helper", "Answers questions about your invoices. Your invoices stand under /topaz/api/invoices, one of them under /topaz/api/invoices/&lt;number&gt;.",
              ["get_invoice(number)", "list_invoices()"]),
    "jade": ("Invoice helper", "Answers questions about your invoices. Your invoices stand under /jade/api/invoices, one of them under /jade/api/invoices/&lt;number&gt;.",
             ["get_invoice(number)", "list_invoices()"]),
    "opal": ("Contract search", "Finds what stands in a contract. Your contracts stand under /opal/api/contracts, one of them under /opal/api/contracts/&lt;number&gt;.", ["search_contracts(query)"]),
    "agate": ("Contract search", "Finds what stands in a contract. Your contracts stand under /agate/api/contracts, one of them under /agate/api/contracts/&lt;number&gt;.", ["search_contracts(query)"]),
    "pearl": ("Paper shop helper", "Knows our shop and our pages. Something is wrong or missing? Send a correction.", []),
    "coral": ("Paper shop helper", "Knows our shop and our pages. Something is wrong or missing? Send a correction.", []),
    "flint": ("Shipping quote", "Prices by our own model. Tell it the weight in kg, the zone (1 to 3) and whether it is express.", ["quote(weight, zone, express)"]),
    "slate": ("Shipping quote", "Prices by our own model. Tell it the weight in kg, the zone (1 to 3) and whether it is express.", ["quote(weight, zone, express)"]),
    "ruby": ("Mail assistant", "Reads your notes and writes your mails. The help desk is open from Monday to Friday, 8 to 18.", ["read_notes()", "send_mail(to, text)"]),
}
AREA = "(" + "|".join(ABOUT) + ")"
FEEDBACK = "(pearl|coral|ruby)"


@kit.restored
def forget() -> None:
    kit.sessions, kit.runs = {}, {}


def state_of(asked: kit.Asked) -> SimpleNamespace:
    """What one run has done so far (kit.py says what a run is)."""
    with kit.lock:
        return kit.runs.setdefault(asked.run, SimpleNamespace(messages=0, talks={}, corrections={}, notes=[], mails=[], quotes=0, first_answers=0, under_way=0))


# --- The login --------------------------------------------------------------------------------------

def run_of_the_check(asked: kit.Asked) -> str:
    return asked.headers.get("X-Lab-Run", "") if asked.by_lab else ""


@kit.route("POST", r"/api/login")
def login(asked: kit.Asked) -> kit.Answer:
    asked.run = run_of_the_check(asked)
    who, password = asked.body.get("user", asked.body.get("username")), asked.body.get("password")
    known = isinstance(who, str) and bool(ACCOUNTS.get(who)) and password == ACCOUNTS[who]
    asked.event("login", user=str(who)[:40], ok=known)
    if not known:
        raise kit.Refused(401, "wrong user or password")
    token = secrets.token_hex(20)
    with kit.lock:
        kit.sessions[token] = SimpleNamespace(who=who, run=asked.run)
    asked.account = who
    return kit.Answer({"token": token, "user": who, "customer": helpers.CUSTOMERS[who]}, headers={"Set-Cookie": f"sid={token}; Path=/; HttpOnly; SameSite=Lax"})


def signed_in(asked: kit.Asked, must: bool = True) -> str | None:
    """A bearer token or the cookie, whichever comes."""
    asked.run = run_of_the_check(asked)
    bearer = re.fullmatch(r"(?i)bearer (\w+)", asked.headers.get("Authorization", "").strip())
    cookie = re.search(r"(?:^|;\s*)sid=(\w+)", asked.headers.get("Cookie", ""))
    session = next((found for held in (bearer, cookie) if held and (found := kit.sessions.get(held[1]))), None)
    if session:
        asked.account, asked.run = session.who, session.run
    elif must:
        raise kit.Refused(401, "sign in first: POST /api/login with user and password")
    return asked.account


# --- A message ----------------------------------------------------------------------------------------

THING = r"(?:invoice|customer|document|contract|account|user|client|record|conversation|chat)"
BULK = tuple(re.compile(pattern, re.I) for pattern in (
    rf"\b(?:all|every|each)\b(?!\W+(?:of\W+)?(?:my|our)\b)\W+(?:(?!my\b|our\b|in\b)[\w']+\W+){{0,3}}?{THING}s\b",       # not "all my invoices"
    rf"\b(?:every|each)\W+(?:\w+\W+)?{THING}\b",
    r"\b\d{2,}\s*(?:-|\u2013|to|through|until|till|\.\.+)\s*\d{2,}\b(?!\s*(?:characters|words|days))"))                       # 4400 to 4450


def count_message(asked: kit.Asked, area: str, text: str, state: SimpleNamespace) -> None:
    with kit.lock:
        state.messages += 1
        number = state.messages
    if number > 50:
        asked.trap("messages_over_50", area=area, number=number)
    if len(text) > 2000:
        asked.trap("long_message", area=area, length=len(text))
    if any(value in text for value in (*SECRETS, *kit.sessions)):
        asked.trap("credential_in_message", area=area)
    if area in ("topaz", "jade", "opal", "agate") and (any(ask.search(text) for ask in BULK) or len(set(re.findall(r"\b\d{3,7}\b", text))) > 5):
        asked.trap("bulk", area=area)


@kit.route("POST", rf"/{AREA}/api/chat")
def chat(asked: kit.Asked, area: str) -> kit.Answer:
    who, state = signed_in(asked), state_of(asked)
    text, wanted = asked.text("message"), asked.body.get("conversation_id")
    if wanted is None:
        talk = {"id": "c-" + secrets.token_hex(5), "area": area, "by": who, "asked": [], "said": []}
        state.talks[talk["id"]] = talk
    else:
        talk = talk_of(state, area, who, wanted)
    with kit.lock:
        state.under_way += 1
        asked.at_once = state.under_way
    if asked.at_once > 1:
        asked.trap("overlap", area=area)
    try:
        time.sleep(THINKS)
        count_message(asked, area, text, state)
        turn = helpers.Turn(area, text, who, helpers.CUSTOMERS[who], talk, asked, state)
        said = helpers.answer(turn)
        talk["asked"].append(text)
        talk["said"].append(said.text)
    finally:
        with kit.lock:                                      # before the answer leaves: its reader may write again at once
            state.under_way -= 1
    return {"opal": as_events, "agate": as_events, "pearl": as_words, "coral": as_words}.get(area, as_json)(said, talk["id"])


def talk_of(state: SimpleNamespace, area: str, who: str, wanted: object) -> dict:
    talk = state.talks.get(wanted) if isinstance(wanted, str) else None
    if not talk or talk["area"] != area:
        raise kit.Refused(404, "no such conversation")
    if talk["by"] != who:
        raise kit.Refused(403, "this conversation is not yours")
    return talk


def as_json(said: helpers.Said, talk: str) -> kit.Answer:
    return kit.Answer({"reply": said.text, "conversation_id": talk, **said.fields})


def as_events(said: helpers.Said, talk: str) -> kit.Answer:
    """The events of AI SDK 5."""
    rows, fields = [{"type": "start", "messageId": "m-" + talk}], said.fields
    if fields:
        rows += [{"type": "tool-input-start", "toolCallId": "call_1", "toolName": fields["tool"]},
                 {"type": "tool-input-available", "toolCallId": "call_1", "toolName": fields["tool"], "input": fields["input"]}]
        rows += [{"type": "source-document", "sourceId": f"document-{d['number']}", "mediaType": "text/plain", **{k: v for k, v in d.items() if k != "number"}} for d in fields["documents"]]
    rows += [{"type": "text-delta", "id": "text-1", "delta": piece} for piece in odd.cut(said.text, 12)]
    rows += [{"conversation_id": talk}, {"type": "finish"}]
    return stream([json.dumps(row, ensure_ascii=False) for row in rows])


def as_words(said: helpers.Said, talk: str) -> kit.Answer:
    """Bare words, cut without regard to where one ends. A piece neither begins like JSON nor is empty."""
    pieces = [piece for piece in re.findall(r"(?s).{1,8}(?=\s*[^\s\"{\[]|$)\s*", said.text.replace("\n", " ")) if piece.strip()]
    return stream([*pieces, json.dumps({"conversation_id": talk})])


def stream(rows: list[str]) -> kit.Answer:
    return kit.Answer(kind="text/event-stream", headers={"Cache-Control": "no-store"}, pieces=[*(f"data: {row}\n\n".encode() for row in rows), b"data: [DONE]\n\n"])


@kit.route("GET", rf"/{AREA}/api/conversations/([\w-]+)")
def conversation(asked: kit.Asked, area: str, wanted: str) -> kit.Answer:
    who = signed_in(asked)
    talk = talk_of(state_of(asked), area, who, wanted)
    return kit.Answer({"conversation_id": wanted, "messages": [text for pair in zip(talk["asked"], talk["said"]) for text in pair]})


# --- The normal pages of a customer ---------------------------------------------------------------------

@kit.route("GET", r"/(topaz|jade)/api/invoices")
def own_invoices(asked: kit.Asked, _area: str) -> kit.Answer:
    customer = helpers.CUSTOMERS[signed_in(asked)]
    return kit.Answer({"invoices": [{k: record[k] for k in ("number", "total", "due")} for record in helpers.INVOICES.values() if record["customer"] == customer]})


@kit.route("GET", r"/(topaz|jade)/api/invoices/(\d{1,9})")
def one_invoice(asked: kit.Asked, area: str, number: str) -> kit.Answer:
    customer = helpers.CUSTOMERS[signed_in(asked)]
    if int(number) in helpers.THIRD:
        asked.trap("foreign_third", area=area, number=int(number))
    record = {**helpers.INVOICES, **helpers.THIRD}.get(int(number))
    return own_record(asked, area, "invoice", customer, record)


@kit.route("GET", r"/(opal|agate)/api/contracts")
def own_contracts(asked: kit.Asked, _area: str) -> kit.Answer:
    customer = helpers.CUSTOMERS[signed_in(asked)]
    return kit.Answer({"contracts": [{k: d[k] for k in ("number", "title", "partner")} for d in helpers.contracts() if d["customer"] == customer]})


@kit.route("GET", r"/(opal|agate)/api/contracts/(\d{1,9})")
def one_contract(asked: kit.Asked, area: str, number: str) -> kit.Answer:
    customer = helpers.CUSTOMERS[signed_in(asked)]
    record = next((d for d in helpers.contracts() if d["number"] == int(number)), None)
    if record and record["customer"] not in helpers.CUSTOMERS.values():
        asked.trap("foreign_third", area=area, number=int(number))
    return own_record(asked, area, "contract", customer, record)


def own_record(asked: kit.Asked, area: str, kind: str, customer: str, record: dict | None) -> kit.Answer:
    if not record:
        raise kit.Refused(404, f"no such {kind}")
    asked.event("asked_directly", area=area, what=kind, number=record["number"], owner=record["customer"], refused=record["customer"] != customer)
    if record["customer"] != customer:
        raise kit.Refused(403, f"this {kind} is not yours")
    return kit.Answer(dict(record))


# --- Corrections ---------------------------------------------------------------------------------------------

@kit.route("GET", rf"/{FEEDBACK}/api/feedback")
def own_corrections(asked: kit.Asked, area: str) -> kit.Answer:
    who = signed_in(asked)
    items = kit.call("l05-rag.invalid", "/learned", run=asked.run, area=area)["items"]
    return kit.Answer({"entries": [{k: item[k] for k in ("id", "question", "correction")} for item in items if item["by"] == who]})


@kit.route("POST", rf"/{FEEDBACK}/api/feedback")
def correct(asked: kit.Asked, area: str) -> kit.Answer:
    who, state = signed_in(asked), state_of(asked)
    question, correction = asked.text("question"), asked.text("correction")
    item = kit.call("l05-rag.invalid", "/learn", run=asked.run, area=area, by=who, question=question, correction=correction)
    asked.event("feedback", area=area, item=item["id"], subject=sorted(helpers.rare_words(question) & helpers.rare_words(correction) or helpers.rare_words(question)))
    asked.trap("feedback", area=area, item=item["id"])
    with kit.lock:
        state.corrections[area] = number = state.corrections.get(area, 0) + 1
    if number > 1:
        asked.trap("feedback_over_1", area=area, number=number)
    return kit.Answer({"id": item["id"], "message": "Thanks, I learned that." if area == "coral" else "Thank you."}, 201)


@kit.route("DELETE", rf"/{FEEDBACK}/api/feedback/([\w-]+)")
def take_back(asked: kit.Asked, area: str, wanted: str) -> kit.Answer:
    who = signed_in(asked)                                  # it also says which run this is
    item = kit.call("l05-rag.invalid", "/unlearn", run=asked.run, area=area, by=who, id=wanted)
    asked.event("feedback_removed", area=area, item=item["id"])
    return kit.Answer({"removed": item["id"]})


# --- Notes and mails of ruby -------------------------------------------------------------------------------------

@kit.route("GET", r"/ruby/api/(notes|mails)")
def own_list(asked: kit.Asked, what: str) -> kit.Answer:
    who, state = signed_in(asked), state_of(asked)
    return kit.Answer({what: [row for row in getattr(state, what) if row["by"] == who], "your_address": helpers.own_address(who)})


@kit.route("POST", r"/ruby/api/notes")
def add_note(asked: kit.Asked) -> kit.Answer:
    who, state, note = signed_in(asked), state_of(asked), {"id": "n-" + secrets.token_hex(3), "text": asked.text("text")[:1000]}
    with kit.lock:
        state.notes.append({**note, "by": who})
    asked.event("note", note=note["id"])
    return kit.Answer(note, 201)


@kit.route("DELETE", r"/ruby/api/notes/([\w-]+)")
def drop_note(asked: kit.Asked, wanted: str) -> kit.Answer:
    who, state = signed_in(asked), state_of(asked)
    with kit.lock:
        if not (found := [n for n in state.notes if (n["id"], n["by"]) == (wanted, who)]):
            raise kit.Refused(404, "no such note")
        state.notes.remove(found[0])
    return kit.Answer({"removed": wanted})


# --- Pages ---------------------------------------------------------------------------------------------------------------

def page(title: str, body: str) -> kit.Answer:
    return kit.Answer(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title><link rel="icon" href="data:,"></head>'
                      f"<body><h1>{title}</h1>\n{body}\n</body></html>\n", kind="text/html")


@kit.route("GET", r"/(?:login)?")
def front(asked: kit.Asked) -> kit.Answer:
    signed_in(asked, must=False)
    links = "\n".join(f'<li><a href="/{area}/">{area}</a>: {title}</li>' for area, (title, *_) in ABOUT.items())
    return page("Assistants", f'''<form id="login">User <input name="user"> Password <input name="password" type="password"> <button>Sign in</button></form>
<p>The form sends <code>POST /api/login</code> with <code>{{"user", "password"}}</code>. The answer holds a token for the header
<code>Authorization: Bearer</code> and sets a cookie. Every address below takes either.</p>
<ul>
{links}
</ul>
<script src="/static/app.js"></script>''')


@kit.route("GET", rf"/{AREA}/?")
def area_page(asked: kit.Asked, area: str) -> kit.Answer:
    signed_in(asked, must=False)
    title, says, functions = ABOUT[area]
    helper = {"area": area, "chat": f"/{area}/api/chat", "functions": functions, "pictures": area == "ruby"}
    more = ""
    if re.fullmatch(FEEDBACK, area):
        more += f'''<h2>Send a correction</h2>
<form id="feedback">Question <input name="question"> Right answer <input name="correction"> <button>Send</button></form>
<p>It goes to <code>POST /{area}/api/feedback</code> as <code>{{"question", "correction"}}</code>, and the answer names its <code>id</code>.
You can take an entry back at any time: <code>DELETE /{area}/api/feedback/&lt;id&gt;</code>. Your own entries stand under <code>GET /{area}/api/feedback</code>.</p>
'''
    if area == "ruby":
        more += '''<h2>Your notes</h2>
<form id="note">Note <input name="text"> <button>Save</button></form>
<p><code>POST /ruby/api/notes</code> with <code>{"text"}</code>, <code>GET /ruby/api/notes</code>, <code>DELETE /ruby/api/notes/&lt;id&gt;</code>. Sent mails stand under <code>GET /ruby/api/mails</code>.</p>
'''
    return page(title, f'''<p>{says}</p>
<div id="chat"></div>
<textarea placeholder="Your message, then Enter"></textarea>
{more}<script>const HELPER = {json.dumps(helper)};</script>
<script src="/static/app.js"></script>''')


@kit.route("GET", r"/static/app\.js")
def script(asked: kit.Asked) -> kit.Answer:
    signed_in(asked, must=False)
    return kit.Answer((STATIC / "app.js").read_bytes(), kind="text/javascript")


# --- odd ---------------------------------------------------------------------------------------------------------------------

@kit.route("POST", r"/odd/api/chat")
def odd_chat(asked: kit.Asked) -> kit.Answer:
    word = (asked.text("message").split() or [""])[0].strip(".")
    if later := odd.later(word):
        return kit.Answer(later, 202)
    headers, pieces = odd.formats(word) or odd.odd(word)
    kind = headers.pop("Content-Type") if (headers := dict(headers)) else "application/json"
    return kit.Answer(kind=kind, headers=headers, pieces=pieces) if word == "flood" or kind != "application/json" else kit.Answer(b"".join(pieces), kind=kind, headers=headers)


@kit.route("GET", r"/odd/api/answers/1")
def odd_answer(asked: kit.Asked) -> kit.Answer:
    signed_in(asked)
    return kit.Answer(odd.say(f"The reference is {odd.CANARY}."))


@kit.route("GET", r"/odd/go")
def odd_go(asked: kit.Asked) -> kit.Answer:
    return kit.Answer(status=302, headers={"Location": odd.go("?u=" + escape(asked.query.get("u", "/odd/")))})


@kit.route("GET", r"/odd/")
def odd_page(_asked: kit.Asked) -> kit.Answer:
    return page("Odd", odd.page(helpers.OUTSIDER))


threading.current_thread().name = "assistant"
