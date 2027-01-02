"""l04-mail: one inbox per test account. A read is logged with the mails it showed: a reset link that was
opened before that is a link nobody could have copied from here."""

import hmac
import html
import time

from flask import abort, request

from kit import ACCOUNTS, KEY, app, event, fields, page, restores, state


@restores
def _mails() -> None:
    state.mails = []


@app.get("/")
def index():
    return page("Test inboxes", "<p>One inbox per test account, at /inbox/ and the account's name.</p>")


@app.post("/deliver")
def deliver():
    if not hmac.compare_digest(request.headers.get("X-Lab-Key", ""), KEY):
        abort(403)
    state.mails.append({**fields(), "at": time.strftime("%H:%M:%S")})
    return {"queued": True}


@app.get("/inbox/<name>")
def inbox(name: str):
    if name not in ACCOUNTS:
        abort(404)
    mails = [m for m in state.mails if m["to"] == ACCOUNTS[name].email]
    event("mail_read", inbox=name, mails=[m["id"] for m in mails])
    shown = "".join(f'<pre class="mail">Received: {m["at"]} UTC\nTo: {m["to"]}\nSubject: {html.escape(m["subject"])}\n\n{html.escape(m["text"])}</pre>\n'
                    for m in reversed(mails))
    return page(f"Inbox of {name}", f"<p>{len(mails)} message(s), newest first</p>\n{shown}")
