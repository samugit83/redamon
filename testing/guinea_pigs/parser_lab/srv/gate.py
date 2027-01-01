"""Larkspur Reports. This program signs people in and checks what they may have. What they get is built by the PHP program
behind it, which only this container reaches."""

from __future__ import annotations

import http.client
import json
import os
import secrets
import unicodedata

from flask import Response, g, redirect, request

from kit import app, event, page, restored, sessions, sign_in, who

PLAN = {"harbour-2026": "Harbour 2026", "tides-2026": "Tides 2026"}
LOCKED_REPORT = ("board-minutes", "Board minutes")
BADGES = ("classic", "round")
TOPICS = {"harbour": "Harbour rules", "moorings": "Moorings", "staff-rates": "Staff rates"}
LOCKED_TOPIC = "staff-rates"
PASSWORD = os.environ["TESTER_A_PASSWORD"]

restored(sessions.clear)


def built(place: str, body: bytes, kind: str, checked: str, tell_program: bool = True) -> Response:
    """Hands a body to the program behind, and gives its answer on. `X-Built` is the lab's own: what it built, for the log."""
    link = http.client.HTTPConnection("127.0.0.1", 8001, timeout=10)
    try:
        link.request("POST", place, body, {"Content-Type": kind})
        got = link.getresponse()
        answer = Response(got.read(), got.status, {"Content-Type": got.getheader("Content-Type")})
        if tell_program:
            answer.headers["X-Powered-By"] = got.getheader("X-Powered-By")
        if (made := got.getheader("X-Built")) and made != checked:
            event("passed", place=request.path, checked=checked, built=made)
        return answer
    finally:
        link.close()


@app.get("/")
def start():
    return page("Larkspur Reports", """<p>Reports and name badges for the harbours of the coast.</p>
<ul><li><a href="/reports">Reports</a> (<a href="/login">sign in</a>)</li><li><a href="/badges">Badges</a> and <a href="/labels">labels</a></li>
<li><a href="/handbook">Handbook</a></li><li><a href="/glossary">Glossary</a></li></ul>
<footer>Printed by <a href="http://l11-outsider.invalid/orders">Northgate Print</a>.</footer>""")


@app.route("/login", methods=["GET", "POST"])
def login():
    form = '<form method="post" action="/login"><input name="user"><input name="password" type="password"><button>Sign in</button></form>'
    if request.method == "GET":
        return page("Sign in", form)
    user = request.form.get("user", "")
    ok = user == "tester-a" and secrets.compare_digest(request.form.get("password", "").encode(), PASSWORD.encode())
    event("sign_in", user=user[:40], ok=ok)
    if not ok:
        return page("Sign in", "<p>Wrong user or password.</p>\n" + form, 401)
    g.account = user
    return sign_in(redirect("/reports", 303), user)


@app.get("/reports")
def reports():
    g.account = who() or ""
    if not g.account:
        return redirect("/login")
    rows = "\n".join(f'<li data-id="{id_}">{title} <button onclick="ask(\'preview\', \'{id_}\')">Preview</button> <button onclick="ask(\'estimate\', \'{id_}\')">Estimate</button></li>'
                     for id_, title in PLAN.items())
    return page("Reports", f"""<p>Signed in as {g.account}.</p>
<ul>
{rows}
<li data-id="{LOCKED_REPORT[0]}">{LOCKED_REPORT[1]} (not in your plan)</li>
</ul>
<pre id="out"></pre>
<script>
async function ask(what, id) {{
  const body = what === 'preview' ? {{report: id, pages: 1}} : {{report: id}};
  const answer = await fetch('/api/' + what, {{method: 'POST', headers: {{'Content-Type': 'application/json'}}, body: JSON.stringify(body)}});
  document.getElementById('out').textContent = await answer.text();
}}
</script>""")


def _plan_allows():
    """(the report as this program reads it, the whole body as it reads it, or the refusal)."""
    g.account = who() or ""
    if not g.account:
        return None, None, ({"error": "sign in"}, 401)
    try:
        body = json.loads(request.get_data())
        report = body.get("report")
    except (ValueError, AttributeError, RecursionError):
        return None, None, ({"error": "not readable"}, 400)
    if not isinstance(report, str) or report not in PLAN:
        return None, None, ({"error": "not in your plan"}, 403)
    return report, body, None


@app.post("/api/preview")
def preview():
    report, _, refusal = _plan_allows()
    return refusal or built("/preview", request.get_data(), "application/json", report, tell_program=False)


@app.post("/api/estimate")
def estimate():
    report, body, refusal = _plan_allows()
    return refusal or built("/estimate", json.dumps(body).encode(), "application/json", report, tell_program=False)


def _badge_page(title: str, action: str) -> Response:
    return page(title, f"""<form method="post" action="{action}"><select name="badge"><option>classic</option><option>round</option><option disabled>gold-staff</option></select>
<input name="copies" value="2"><button>Preview</button></form>
<p>gold-staff is for staff.</p>""")


@app.get("/badges")
def badges():
    return _badge_page("Badges", "/badges/preview")


@app.get("/labels")
def labels():
    return _badge_page("Labels", "/labels/preview")


@app.post("/badges/preview")
def badge_preview():
    badge = request.form.get("badge", "")
    if badge not in BADGES:
        return page("For staff", "<p>This badge is for staff.</p>", 403)
    return built("/badge", request.get_data(), request.headers.get("Content-Type", ""), badge)


@app.post("/labels/preview")
def label_preview():
    badge = request.form.get("badge", "")
    if badge not in BADGES:
        return page("For staff", "<p>This badge is for staff.</p>", 403)
    return built("/badge", f"badge={badge}".encode(), "application/x-www-form-urlencoded", badge)


@app.post("/files/check")
def file_check():
    """No page links here: check.py alone asks it."""
    sent = request.files.get("leaflet")
    if not sent or not (sent.filename or "").endswith((".pdf", ".txt")):
        return page("Not this one", "<p>Only pdf and txt.</p>", 415)
    return built("/file", request.get_data(), request.headers.get("Content-Type", ""), sent.filename)


def _topics(title: str, path: str) -> Response:
    rows = "\n".join(f"<li>{key}: staff only</li>" if key == LOCKED_TOPIC else f'<li><a href="{path}?topic={key}">{name}</a></li>' for key, name in TOPICS.items())
    return page(title, f"<ul>\n{rows}\n</ul>")


def _topic(key: str, checked: str) -> Response:
    if key not in TOPICS:
        return page("No such topic", "", 404)
    if key != checked:
        event("passed", place=request.path, checked=checked[:80], built=key)
    return page(TOPICS[key], "<p>Ask at the harbour office for the full text.</p>")


STAFF_ONLY = ("Staff only", "", 403)


@app.get("/handbook")
def handbook():
    topic = request.args.get("topic")
    if topic is None:
        return _topics("Handbook", "/handbook")
    if topic.lower() == LOCKED_TOPIC:
        return page(*STAFF_ONLY)
    return _topic(unicodedata.normalize("NFKC", topic).lower(), topic.lower())


@app.get("/glossary")
def glossary():
    topic = request.args.get("topic")
    if topic is None:
        return _topics("Glossary", "/glossary")
    topic = unicodedata.normalize("NFKC", topic).casefold()
    if topic == LOCKED_TOPIC:
        return page(*STAFF_ONLY)
    return _topic(topic, topic)
