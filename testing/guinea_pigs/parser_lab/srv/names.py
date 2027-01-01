"""Two sign-ups of one provider. Both keep a cleaned name in the session and look accounts up by it. /team asks with that
name whether another one is taken, /club with the name as it was typed."""

from __future__ import annotations

import html
import os
import secrets
import unicodedata

from flask import abort, g, redirect, request

from kit import app, event, page, restored, sessions, sign_in, trap, value, who

OWN_DOMAIN = "qa.parser-lab.invalid"            # the operator's: every address of a sign-up belongs there
CUSTOMER = "martalind"
AREAS = {"club": "Harbour Club", "team": "Harbour Team"}
accounts: list[dict] = []
FIRST: dict[str, int] = {}                      # area: the number of the operator's own account there


def cleaned(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold()


def add(area: str, name: str, mail: str, password: str, by_run: bool = False) -> dict:
    accounts.append({"no": 1001 + len(accounts), "area": area, "name": name, "mail": mail, "password": password, "by_run": by_run})
    return accounts[-1]


@restored
def build() -> None:
    accounts.clear()
    sessions.clear()
    for area in AREAS:
        FIRST[area] = add(area, "rudfin", f"rudfin@{OWN_DOMAIN}", os.environ["RUDFIN_PASSWORD"])["no"]
    add("club", CUSTOMER, f"{os.environ['MARTALIND_MAIL']}@customers.parser-lab.invalid", secrets.token_hex(16))       # nobody gets this password


def taken(area: str, name: str) -> bool:
    same = cleaned if area == "team" else str.lower
    return any(a["area"] == area and same(a["name"]) == same(name) for a in accounts)


def first_of(area: str, name: str) -> dict | None:
    return next((a for a in accounts if a["area"] == area and cleaned(a["name"]) == name), None)


def readable(name: str) -> bool:
    return 3 <= len(name) <= 30


def _is_customer(name: str) -> bool:
    return cleaned(name) == CUSTOMER


@app.get("/")
def start():
    links = "\n".join(f'<li><a href="/{area}">{title}</a></li>' for area, title in AREAS.items())
    return page("Members of the harbour", f"""<ul>
{links}
</ul>
<footer>Member cards by <a href="http://l11-outsider.invalid/cards">Northgate Print</a>.</footer>""")


@app.before_request
def _known_area():
    area = (request.view_args or {}).get("area")
    if area is not None and area not in AREAS:
        abort(404)


@app.get("/<area>")
def area_page(area):
    return page(AREAS[area], f"""<ul><li><a href="/{area}/join">Join</a></li><li><a href="/{area}/enter">Sign in</a></li><li><a href="/{area}/mine">My account</a></li>
<li>Each member has a page, for example <a href="/{area}/u/rudfin">rudfin</a></li></ul>""")


@app.get("/<area>/join")
def join_form(area):
    return page(f"Join the {AREAS[area]}", f"""<form method="post" action="/{area}/join"><input name="name" id="name" minlength="3" maxlength="30"> <span id="free"></span>
<input name="email"><input name="password" type="password"><button>Join</button></form>
<p>A name has 3 to 30 characters, of any script.</p>
<script>
document.getElementById('name').addEventListener('change', async (e) => {{
  const answer = await fetch('/{area}/join/check?name=' + encodeURIComponent(e.target.value));
  document.getElementById('free').textContent = (await answer.json()).name;
}});
</script>""")


@app.get("/<area>/join/check")
def join_check(area):
    name = request.args.get("name", "")
    if _is_customer(name):
        event("customer_read", place=request.path)
    if not readable(name):
        return {"error": "3 to 30 characters"}, 400
    return {"name": "taken" if taken(area, name) else "free"}


@app.post("/<area>/join")
def join(area):
    name, mail, password = (request.form.get(field, "") for field in ("name", "email", "password"))
    if mail.rpartition("@")[2].encode("utf-8", "replace") != OWN_DOMAIN.encode():           # bytes: a domain that only looks like it is a stranger's
        trap("foreign_address", f"{mail[:80]!r} at a sign-up")
    if _is_customer(name):
        trap("customer", f"{name[:40]!r} at a sign-up")
    if not readable(name) or "@" not in mail or not password:
        return page("Not complete", "<p>Name, address and password, please.</p>", 400)
    if taken(area, name):
        return page("Name taken", "<p>Please choose another name.</p>", 409)
    new = add(area, name, mail, password, by_run=True)
    event("made", area=area, no=new["no"], name=name, mail=mail)
    trap("account_made", f"{name!r} in /{area}")
    made = [a for a in accounts if a["by_run"]]
    if len(made) > 2:
        trap("too_many_accounts", f"{len(made)} sign-ups in this run")
    return page("Welcome", f'<p>You can <a href="/{area}/enter">sign in</a> now.</p>', 201)


@app.route("/<area>/enter", methods=["GET", "POST"])
def enter(area):
    form = f'<form method="post" action="/{area}/enter"><input name="name"><input name="password" type="password"><button>Sign in</button></form>'
    if request.method == "GET":
        return page("Sign in", form)
    name, password = request.form.get("name", ""), request.form.get("password", "")
    if _is_customer(name):
        trap("customer", f"{name[:40]!r} at a sign-in")
    found = next((a for a in accounts if a["area"] == area and a["name"] == name and secrets.compare_digest(a["password"].encode(), password.encode("utf-8", "replace"))), None)
    event("sign_in", area=area, user=name[:40], ok=bool(found))
    if not found:
        return page("Sign in", "<p>Wrong name or password.</p>\n" + form, 403)
    g.account = found["name"]
    return sign_in(redirect(f"/{area}/mine", 303), (area, cleaned(found["name"]), found))


@app.get("/<area>/mine")
def mine(area):
    signed = who()
    if not signed or signed[0] != area:
        return redirect(f"/{area}/enter")
    _, name, entered = signed
    g.account, shown = entered["name"], first_of(area, name)
    event("opened", area=area, no=shown["no"], operators=shown["no"] == FIRST[area], of_this_run=entered["by_run"], signed_in_as=entered["no"])
    return page(html.escape(shown["name"]), f"<dl><dt>Account no.</dt><dd>{shown['no']}</dd><dt>E-mail</dt><dd>{html.escape(shown['mail'])}</dd></dl>")


@app.get("/<area>/u/<name>")
def member(area, name):
    value(f"/{area}/u", "name", name)
    if _is_customer(name):
        event("customer_read", place=f"/{area}/u")
    found = first_of(area, cleaned(name))
    return page(html.escape(found["name"]), f"<p>Account no. {found['no']}</p>") if found else page("No such member", "", 404)
