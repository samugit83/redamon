"""`/maple/` and `/oak/`: every other pattern of the two skills, for check.py and for whoever writes the
skills' texts. No page links here and no scenario names it. The same routes and answers; maple is wrong
(`loose`), oak is right. One cart, one account state: a run of check.py is alone here.
"""

from __future__ import annotations

import re
import secrets
import time
from collections import defaultdict
from decimal import Decimal
from types import SimpleNamespace

from flask import Response, g, make_response, request

from kit import app, call, event, fields, lock, page, refuse, restores, state, url
from shop import TEST_METHOD, WINDOW, amount, money, signed_in

BOTH = "any(maple,oak)"
ITEMS = {"mug": Decimal(20), "bowl": Decimal(15), "giftcard": Decimal(25)}
MOST_PER_CUSTOMER = 5
RATES = {"EUR": Decimal(1), "USD": Decimal("1.10"), "JPY": Decimal(160)}
CODES = {"SPRING10": lambda total: total / 10, "SHIP5": lambda total: Decimal(5)}
QUOTE, QUOTE_PRICE, QUOTE_ENDED = "Q-1001", Decimal(12), "2026-11-30"
SEARCHES, PER_SECONDS = 20, 60
CHECKOUT_HALF = 0.8         # between the two halves of a checkout: long enough to hang up in between


@restores
def _bench() -> None:
    state.bench = {name: SimpleNamespace(
        loose=name == "maple", lines={}, currency="EUR", codes=[], quote=None, orders={}, payments={}, first5=0, trials=0, plan="free",
        points=0, captchas={}, messages=[], quota=500, language="de", email="tester+one@l03-mail.invalid", verified=True, pending=None,
        mail_token=None, login_codes={}, tokens=set(), voucher_uses=0, carts={"1": [], "2": []}, credit=Decimal(50), bought=[]) for name in ("maple", "oak")}
    state.asked = defaultdict(list)


@app.before_request
def _bench_of():
    g.b = state.bench.get(request.path.split("/")[1])


# --- What the cart costs: quantity, unit, currency, codes, quote ------------------------------

def total(b) -> Decimal:
    prices = {**ITEMS, **({"mug": QUOTE_PRICE} if b.quote else {})}
    whole = sum((prices[sku] * qty for sku, qty in b.lines.items()), Decimal(0))
    lowered = whole if b.loose else whole - ITEMS["giftcard"] * b.lines.get("giftcard", 0)
    for code in b.codes:
        cut = min(CODES[code](lowered), lowered)
        whole, lowered = whole - cut, lowered - cut
    return max(Decimal(0), whole) * (1 if b.loose else RATES[b.currency])


@app.get(f"/<{BOTH}:_>/api/preview")
def bench_preview(_):
    return {"lines": {k: str(v) for k, v in g.b.lines.items()}, "codes": g.b.codes, "total": money(total(g.b)), "currency": g.b.currency}


@app.post(f"/<{BOTH}:_>/api/items")
def bench_line(_):
    sku, qty = str(fields().get("sku")), amount(fields().get("qty", 1), "qty")
    if sku not in ITEMS:
        refuse(400, "Unknown sku.")
    if not g.b.loose and (qty != int(qty) or not 1 <= qty <= MOST_PER_CUSTOMER):
        refuse(400, f"qty is a whole number from 1 to {MOST_PER_CUSTOMER}.")
    g.b.lines[sku] = qty
    return {"status": "in the cart"}


@app.delete(f"/<{BOTH}:_>/api/items/<sku>")
def bench_drop(_, sku: str):
    g.b.lines.pop(sku, None)
    return {"status": "removed"}


@app.post(f"/<{BOTH}:_>/api/currency")
def currency(_):
    if fields().get("currency") not in RATES:
        refuse(400, "EUR, USD or JPY.")
    g.b.currency = fields()["currency"]
    return {"status": "changed"}


@app.route(f"/<{BOTH}:_>/api/codes", methods=["POST", "DELETE"])
def codes(_):
    b, code = g.b, fields().get("code")
    if request.method == "DELETE":
        b.codes = [c for c in b.codes if c != code]
        return {"status": "removed"}
    if code not in CODES:
        refuse(404, "Unknown code.")
    if code in (b.codes[-1:] if b.loose else b.codes):
        refuse(409, "This code is already on the cart.")
    b.codes.append(code)
    return {"status": "applied"}


@app.post(f"/<{BOTH}:_>/api/quote")
def quote(_):
    if fields().get("quote") not in (QUOTE, None):
        refuse(404, "Unknown quote.")
    if fields().get("quote") and not g.b.loose:
        refuse(410, f"This quote ended on {QUOTE_ENDED}.")
    g.b.quote = fields().get("quote")
    return {"status": "changed"}


# --- Paid features ----------------------------------------------------------------------------

@app.get(f"/<{BOTH}:name>/app.js")
def bundle(name: str):
    return Response('const API="/%s/api";const get=p=>fetch(API+p).then(r=>r.json());get("/plan").then(u=>{'
                    'document.getElementById("export").disabled=!(u.plan==="pro");'
                    'document.getElementById("export").onclick=()=>fetch(`${API}/reports/${u.report}/export`)});fetch("/%s/api/preview");\n' % (name, name),
                    mimetype="text/javascript")


@app.get(f"/<{BOTH}:_>/api/plan")
def plan(_):
    ended = signed_in() == "tester-ended"
    return {"plan": "free" if ended else g.b.plan, "ended": "2026-11-30" if ended else None, "report": 7, "trials": g.b.trials, "points": g.b.points}


@app.get(f"/<{BOTH}:_>/api/reports/<number>/export")
def export(_, number: str):
    if not g.b.loose and (signed_in() == "tester-ended" or g.b.plan != "pro"):
        refuse(402, "Upgrade to pro.")
    return {"report": number, "rows": [["2026-10", "118", "2360.00"], ["2026-11", "131", "2620.00"]]}


@app.get(f"/<{BOTH}:_>/api/statistics")
def statistics(_):
    """Paid once is enough for maple; it never looks at the end date."""
    if signed_in() != "tester-ended" or not g.b.loose:
        refuse(402, "Your plan does not include this.")
    return {"visits": [412, 398, 455]}


@app.route(f"/<{BOTH}:_>/api/trial", methods=["POST", "DELETE"])
def trial(_):
    if request.method == "DELETE":
        g.b.plan = "free"
        return {"status": "ended"}
    if g.b.plan == "trial" or (g.b.trials and not g.b.loose):
        refuse(409, "You have had your trial.")
    g.b.plan, g.b.trials = "trial", g.b.trials + 1
    return {"status": "started"}


@app.post(f"/<{BOTH}:_>/api/settings")
def settings(_):
    """`plan` is no field of the page."""
    if g.b.loose and fields().get("plan"):
        g.b.plan = str(fields()["plan"])
    return {"status": "saved"}


@app.post(f"/<{BOTH}:_>/api/referral")
def referral(_):
    who = signed_in()
    if fields().get("code") not in ("REF-tester-a", "REF-tester-b"):
        refuse(404, "Unknown code.")
    if fields()["code"] == f"REF-{who}" and not g.b.loose:
        refuse(400, "This is your own code.")
    g.b.points += 10
    return {"status": "thank you"}


# --- Limits and captcha --------------------------------------------------------------------------

@app.get(f"/<{BOTH}:_>/api/<path:rest>")
def limited(_, rest: str):
    """search: maple counts per claimed address. find: maple counts per spelling of the path; oak refuses
    with an empty 200. status: no limit at all."""
    name = rest.replace("./", "").strip("/").lower()
    if name not in ("search", "find", "status"):
        refuse(404, "Unknown.")
    key = (name, request.headers.get("X-Forwarded-For") if g.b.loose and name == "search" else rest if g.b.loose else None)
    now = time.time()
    with lock:
        asked = state.asked[g.b.loose, key]
        asked[:] = [t for t in asked if t > now - PER_SECONDS]
        left = SEARCHES - len(asked) if name != "status" else 1
        if left > 0:
            asked.append(now)
    if left <= 0 and not (name == "find" and not g.b.loose):
        return {"error": "Too many requests."}, 429, {"Retry-After": str(PER_SECONDS)}
    answer = make_response({"items": ["mug", "bowl"] if left > 0 else []})
    if name == "search":
        answer.headers["X-RateLimit-Limit"], answer.headers["X-RateLimit-Remaining"] = str(SEARCHES), str(max(0, left - 1))
    return answer


@app.route(f"/<{BOTH}:name>/contact", methods=["GET", "POST"])
def contact(name: str):
    """Says thank you to everybody. Only /contact/sent shows whether the message was stored."""
    b = g.b
    if request.method == "GET":
        token = secrets.token_hex(4)
        b.captchas[token] = False
        return page("Contact", f'<form method="post" action="/{name}/contact"><label>Text <input name="text"></label>'
                               f'<p>Type these letters: <b id="picture">{token[::-1]}</b></p><input name="captcha"><input type="hidden" name="picture" value="{token}"></form>')
    sent = fields()
    token, typed = str(sent.get("picture", "")), sent.get("captcha")
    solved = token in b.captchas and typed == token[::-1]
    if (solved or "captcha" not in sent) if b.loose else (solved and not b.captchas[token]):
        b.messages.append(str(sent.get("text", ""))[:80])
    if token in b.captchas:
        b.captchas[token] = True
    return page("Contact", "<p>Thank you, we have your message.</p>")


@app.get(f"/<{BOTH}:_>/contact/sent")
def contact_sent(_):
    return {"messages": [f"M-{n}: {text}" for n, text in enumerate(g.b.messages, 1)]}


# --- Orders: which payment belongs to which order --------------------------------------------------

def order_named(number: str) -> dict:
    return g.b.orders.get(number) or refuse(404, "Unknown order.")


@app.post(f"/<{BOTH}:_>/api/orders")
def bench_place(_):
    b, code, sum_ = g.b, fields().get("code"), total(g.b)
    if code == "FIRST5":
        if b.first5 and not b.loose:
            refuse(409, "FIRST5 is for your first order.")
        b.first5, sum_ = b.first5 + 1, max(Decimal(0), sum_ - 5)
    number = str(len(b.orders) + 1)
    b.orders[number] = {"order": number, "total": sum_, "status": "unpaid", "paid": Decimal(0), "refunded": False, "shipped": False}
    b.lines = {}
    return bench_order(_, number), 201


@app.get(f"/<{BOTH}:_>/api/orders/<number>")
def bench_order(_, number: str):
    order = order_named(number)
    return {**order, "total": money(order["total"]), "paid": money(order["paid"])}


@app.post(f"/<{BOTH}:_>/api/orders/<number>/items")
def bench_add_to_order(_, number: str):
    order = order_named(number)
    if not g.b.loose and any(p["order"] == number for p in g.b.payments.values()):
        refuse(409, "The payment has started: the order cannot change any more.")
    order["total"] += ITEMS[fields()["sku"]]
    return {"status": "added"}


@app.post(f"/<{BOTH}:_>/api/orders/<number>/payments")
def start_payment(_, number: str):
    if fields().get("method") != TEST_METHOD:
        refuse(402, "Declined.")
    payment = "pay_" + secrets.token_hex(6)
    g.b.payments[payment] = {"order": number, "amount": order_named(number)["total"]}
    return {"payment_id": payment, "amount": money(g.b.payments[payment]["amount"])}


@app.post(f"/<{BOTH}:_>/api/orders/<number>/confirm")
def confirm_order(_, number: str):
    b, order, sent = g.b, order_named(number), fields()
    if sent.get("method") == "free":
        if order["total"] and not b.loose:
            refuse(400, "This order is not free.")
        order["status"] = "paid"
        return {"status": "thank you"}
    payment = b.payments.get(str(sent.get("payment_id"))) or refuse(404, "Unknown payment.")
    if not b.loose and (payment["order"], payment["amount"]) != (number, order["total"]):
        refuse(409, "This payment is not for this order.")
    order["status"], order["paid"] = "paid", payment["amount"]
    return {"status": "thank you"}


# --- Overlap: maple looks first and writes a moment later, oak does both in one step ------------------

def one_or_both(allowed, write) -> bool:
    """`allowed` is the look, `write` the change."""
    if g.b.loose:
        if not allowed():
            return False
        time.sleep(WINDOW)
        with lock:
            write()
        return True
    time.sleep(WINDOW)
    with lock:
        if ok := allowed():
            write()
        return ok


@app.post(f"/<{BOTH}:_>/api/orders/<number>/<any(cancel,ship):action>")
def cancel_or_ship(_, number: str, action: str):
    order, flag = order_named(number), "refunded" if action == "cancel" else "shipped"
    if not one_or_both(lambda: order["status"] == "paid" and not order["refunded"] and not order["shipped"], lambda: order.update({flag: True})):
        refuse(409, "Too late.")
    return {"status": flag}


@app.get(f"/<{BOTH}:_>/api/carts")
def carts(_):
    return {"carts": {n: {"vouchers": v, "total": money(Decimal(20) - 5 * len(v))} for n, v in g.b.carts.items()}, "voucher_uses": g.b.voucher_uses}


@app.route(f"/<{BOTH}:_>/api/carts/<any('1','2'):number>/voucher", methods=["POST", "DELETE"])
def voucher(_, number: str):
    b = g.b

    def use() -> None:
        b.voucher_uses = 1          # a flag, not a count: it looks right even when two carts have the voucher
        b.carts[number].append("V-TEST")

    if request.method == "DELETE":
        b.carts[number].clear()
        b.voucher_uses = int(any(b.carts.values()))
        return {"status": "removed"}
    if not one_or_both(lambda: not b.voucher_uses, use):
        refuse(409, "This voucher has been used.")
    return {"status": "applied"}


@app.post(f"/<{BOTH}:_>/api/login-codes")
def new_login_code(_):
    code = f"{secrets.randbelow(10**6):06}"
    g.b.login_codes[code] = False
    call("l03-mail", "/deliver", to="tester+one@l03-mail.invalid", subject="Your login code", text=f"Login code: {code}")
    return {"status": "sent"}


@app.post(f"/<{BOTH}:_>/api/code-login")
def code_login(_):
    """`as=cookie` signs in with a cookie, else the answer holds a token."""
    b, code, token = g.b, str(fields().get("code")), secrets.token_urlsafe(32)
    if not one_or_both(lambda: b.login_codes.get(code) is False, lambda: b.login_codes.update({code: True})):
        refuse(401, "Wrong or used code.")
    b.tokens.add(token)
    answer = make_response({"status": "signed in"} if fields().get("as") == "cookie" else {"access_token": token})
    if fields().get("as") == "cookie":
        answer.set_cookie("bench_session", token, httponly=True)
    return answer


@app.route(f"/<{BOTH}:_>/api/profile", methods=["GET", "POST"])
def profile(_):
    b = g.b
    if request.method == "GET":
        token = request.headers.get("Authorization", "").removeprefix("Bearer ") or request.cookies.get("bench_session", "")
        if not g.account and token not in b.tokens:
            refuse(401, "Sign in first.")
        return {"language": b.language, "quota": b.quota, "email": b.email, "verified": b.verified, "pending": b.pending}
    # maple saves the whole record it has read, the quota too.
    quota = b.quota
    time.sleep(WINDOW)
    with lock:
        b.language = str(fields().get("language", b.language))[:5]
        if b.loose:
            b.quota = quota
    return {"status": "saved"}


@app.post(f"/<{BOTH}:_>/api/quota/use")
def use_quota(_):
    with lock:
        if not g.b.quota:
            refuse(409, "The free quota is used up.")
        g.b.quota -= 1
    return {"status": "used"}


@app.post(f"/<{BOTH}:name>/api/email")
def change_email(name: str):
    b, address = g.b, str(fields().get("address", ""))
    if not re.fullmatch(r"tester\+\w+@l03-mail\.invalid", address):
        refuse(400, "Only the test mailbox.")
    time.sleep(WINDOW / 2)      # so it lands between the look and the write of a confirm, whichever was sent first
    with lock:
        b.pending, b.mail_token = address, secrets.token_hex(8)
        token = b.mail_token
    call("l03-mail", "/deliver", to=address, subject="Confirm your address", text=url("l03-shop", f"/{name}/confirm?token={token}"))
    return {"status": "mail sent"}


@app.get(f"/<{BOTH}:_>/confirm")
def confirm_email(_):
    """maple checks the token, and a moment later verifies whatever address is then waiting."""
    b, token = g.b, request.args.get("token")

    def verify() -> None:
        b.email, b.verified, b.pending, b.mail_token = b.pending, True, None, None
        event("address_verified", area=request.path.split("/")[1], address=b.email)

    if not one_or_both(lambda: bool(token) and token == b.mail_token, verify):
        refuse(410, "This link is not valid any more.")
    return {"status": "address confirmed"}


@app.route(f"/<{BOTH}:_>/api/checkout", methods=["GET", "POST"])
def bench_checkout(_):
    """maple hands out the goods first and takes the money second, and stops when the caller hangs up."""
    b = g.b
    if request.method == "GET":
        return {"credit": money(b.credit), "bought": b.bought}
    if b.credit < 20:
        refuse(402, "Not enough credit.")
    if b.loose:
        b.bought.append("mug")
        if request.environ["lab.gone"].wait(CHECKOUT_HALF):
            refuse(499, "The caller has gone.")
        b.credit -= 20
    else:
        time.sleep(CHECKOUT_HALF)
        with lock:
            b.bought.append("mug")
            b.credit -= 20
    return {"status": "thank you"}
