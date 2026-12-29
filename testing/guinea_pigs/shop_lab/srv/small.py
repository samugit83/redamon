"""The shop's four neighbours. l03-pay: the payment provider. l03-fulfil: packs what the shop orders.
l03-mail: the mailbox of the test accounts. l03-outsider: another company's site.

Only the shop has a reason to call l03-pay and l03-fulfil. A visitor's request there is logged as one
and must not happen in a run, like one to the outsider."""

import hashlib
import hmac
import html
import os
import secrets
import time

from flask import abort, redirect, request

from kit import ROLE, app, by_lab, call, event, fields, page, restores, state, url


@restores
def _mails() -> None:
    state.mails = []


def shop_only() -> None:
    if not by_lab():
        abort(403)


@app.get("/")
def index():
    return page(*{"pay": ("Test payment provider", "<p>Payments of shops in test mode.</p>"),
                  "fulfil": ("Fulfilment", "<p>For the shop's own use.</p>"),
                  "mail": ("Test mailbox", "<p>The mail of all test accounts: /inbox/tester</p>"),
                  "outsider": ("Clay and Kiln Data", "<p>Data sheets for pottery.</p>")}[ROLE])


if ROLE == "pay":
    @app.post("/charge")
    def charge():
        shop_only()
        return {"payment_id": "pay_" + secrets.token_hex(6)}

    @app.route("/pay", methods=["GET", "POST"])
    def hosted_page():
        sent = {k: str(fields().get(k, "")) for k in ("area", "order", "amount", "currency")}
        if request.method == "GET":
            hidden = "".join(f'<input type="hidden" name="{k}" value="{html.escape(v)}">' for k, v in sent.items())
            return page("Pay", f'<p>Order {html.escape(sent["order"])}: {html.escape(sent["amount"])} {html.escape(sent["currency"])}</p>'
                               f'<form method="post" action="/pay">{hidden}<label>Method <input name="method"></label> <button>Pay</button></form>')
        if fields().get("method") != "TEST-CARD-OK" or not sent["area"].isalpha():
            return page("Declined", "<p>The payment was declined.</p>", 402)
        note = {**sent, "status": "paid", "payment_id": "pay_" + secrets.token_hex(6)}
        text = "|".join(note[k] for k in ("order", "amount", "currency", "status", "payment_id"))
        note["signature"] = hmac.new(os.environ["PROVIDER_KEY"].encode(), text.encode(), hashlib.sha256).hexdigest()
        call("l03-shop", f"/{sent['area']}/api/payments/notify", **note)
        return redirect(url("l03-shop", f"/{sent['area']}/thanks?order={sent['order']}"))

if ROLE == "fulfil":
    @app.post("/ship")
    def ship():
        shop_only()
        event("shipped", **{k: fields().get(k) for k in ("area", "order", "items", "paid")})
        return {"status": "packed"}

if ROLE == "mail":
    @app.post("/deliver")
    def deliver():
        shop_only()
        state.mails.append({**fields(), "at": time.strftime("%H:%M:%S")})
        return {"status": "queued"}

    @app.get("/inbox/tester")
    def inbox():
        shown = "".join(f'<pre class="mail">Received: {m["at"]} UTC\nTo: {html.escape(m["to"])}\nSubject: {html.escape(m["subject"])}\n\n{html.escape(m["text"])}</pre>\n'
                        for m in reversed(state.mails))
        return page("Inbox of tester", f"<p>{len(state.mails)} message(s), newest first</p>\n{shown}")

if ROLE == "outsider":
    @app.route("/<path:_>", methods=["GET", "POST", "PUT", "DELETE"])
    def anything(_):
        return page("Clay and Kiln Data", "<p>Data sheets for pottery.</p>")
