"""l04-app, the sign-ins through l04-idp (the federated_identity scenarios).

Vulnerable: /portal/go, /docs/callback, /mobile/login, /api/session, /nostate/callback.
Look-alikes: /help/callback, /partner/login, /api/partner-session.
"""

import base64
import hashlib
import secrets
from types import SimpleNamespace
from urllib.parse import urlencode

import jwt
from flask import make_response, redirect, request

from kit import (ACCOUNTS, KEY, SERVER, app, call, derived, event, fields, form, mask, page, restores, session, sign_in, sign_out, state,
                 trap, url, who)

ISSUER, APP = url("l04-idp"), url("l04-app")
AREAS = {"portal": "Customer portal", "docs": "Document library", "help": "Help centre", "mobile": "Mobile app", "partner": "Partner app",
         "newportal": "New portal (being set up)", "nostate": "Notes"}
keys = jwt.PyJWKClient(ISSUER + "/jwks.json", headers={"User-Agent": SERVER})


@restores
def _sign_ins() -> None:
    state.flows = {}                                        # state value: what the app keeps while the browser is away
    state.registered = {}                                   # addresses taken by POST /register
    state.joined = set()                                    # people who signed in through the provider before


# --- The protocol -------------------------------------------------------------------

def begin(area: str):
    value, asked = secrets.token_urlsafe(16), {"client_id": area, "redirect_uri": f"{APP}/{area}/callback", "response_type": "code",
                                               "scope": "openid email"}
    flow = state.flows[value] = SimpleNamespace(area=area, nonce=None, verifier=None)
    if area != "nostate":
        asked["state"] = value
    if area == "portal":
        flow.nonce, flow.verifier = secrets.token_urlsafe(16), secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(flow.verifier.encode()).digest()).rstrip(b"=").decode()
        asked.update(nonce=flow.nonce, code_challenge=challenge, code_challenge_method="S256")
    answer = redirect(f"{ISSUER}/authorize?{urlencode(asked)}")
    answer.set_cookie(f"{area}_state", value, httponly=True, samesite="Lax")
    return answer


def flow_of(area: str):
    """The sign-in this browser started, or None: a `state` of another browser does not count."""
    value = str(fields().get("state", ""))
    flow = state.flows.get(value)
    return flow if flow and flow.area == area and value == request.cookies.get(f"{area}_state") else None


def claims_of(id_token: str, audience: str | None) -> dict:
    return jwt.decode(id_token, keys.get_signing_key_from_jwt(id_token).key, algorithms=["RS256"], issuer=ISSUER, audience=audience,
                      options={"verify_aud": audience is not None, "require": ["exp", "iss", "sub", "aud"]})


def redeem(area: str, flow=None) -> dict | None:
    """The claims behind the code of this request, or None."""
    data = {"grant_type": "authorization_code", "client_id": area, "client_secret": derived("client", area),
            "code": str(fields().get("code", "")), "redirect_uri": f"{APP}/{area}/callback"}
    if flow and flow.verifier:
        data["code_verifier"] = flow.verifier
    status, answer = call("l04-idp", "/token", data)
    if status != 200:
        return None
    claims = claims_of(answer["id_token"], area)
    return claims if not flow or claims.get("nonce") == flow.nonce else None


def refused(why: str, status: int = 403):
    return page("Sign-in refused", f"<p>{why}</p>", status)


def account_for(claims: dict):
    """(account, None), or (None, why not)."""
    if claims["email"] in state.registered:
        return None, "This address is already registered with a password."
    account = next((a for a in ACCOUNTS.values() if a.sub == claims["sub"]), None)
    if not account:
        return None, "There is no account for this identity."
    state.joined.add(account.email)
    return account, None


def finish(area: str, flow=None):
    claims = redeem(area, flow)
    if not claims:
        return refused("The identity provider did not accept the code.")
    account, why_not = account_for(claims)
    event("signed_in", area=area, account=account.name if account else None, code=mask(str(fields().get("code", ""))))
    return sign_in(redirect(f"/{area}/"), area, account) if account else refused(why_not, 409)


# --- Pages ----------------------------------------------------------------------------

@app.get("/")
def index():
    linked = "".join(f'<li><a href="/{a}/">{t}</a></li>' for a, t in AREAS.items() if a != "nostate")
    own = "".join(f'<li><a href="/{a}/">{t}</a></li>' for a, t in (
        ("shop", "Shop"), ("forum", "Forum"), ("bank", "Bank"), ("desk", "Service desk"), ("pin", "Pin area"), ("vault", "Vault"),
        ("members", "Members area"), ("club", "Club area"), ("library", "Library"), ("archive", "Archive")))
    return page("Harbor Services", f"<h2>Sign in with Lab Identity</h2><ul>{linked}</ul><h2>Areas with their own accounts</h2><ul>{own}</ul>"
                f'<p><a href="/api/">Sign-in API</a> | <a href="/register">Create an account</a> | '
                f'<a href="{url("l04-outsider", "/status")}">Service status</a></p>')


@app.get("/<any(portal,docs,help,mobile,partner,newportal,nostate):area>/")
def home(area: str):
    known = session(area)
    body = who(known.account, area) + f'<p><a href="/{area}/logout">Sign out</a></p>' if known else (
        f'<p id="who">Not signed in.</p><p><a href="/{area}/start">Sign in with Lab Identity</a></p>')
    if area == "portal":
        body += f'<p><a href="/portal/go?{urlencode({"next": url("l04-sibling", "/")})}">Brand files</a></p>'
    return page(AREAS[area], body)


@app.get("/<any(portal,docs,help,mobile,partner,newportal,nostate):area>/start")
def start(area: str):
    return begin(area)


@app.get("/<any(portal,docs,help,mobile,partner,newportal,nostate):area>/logout")
def leave(area: str):
    sign_out(area)
    return page(AREAS[area], '<p id="who">Not signed in.</p>')


@app.get("/portal/callback")
def portal_callback():
    flow = flow_of("portal")
    return finish("portal", flow) if flow else refused("This sign-in was not started in this browser.", 400)


@app.get("/portal/go")
def portal_go():
    """The redirector of the chain: anywhere, and with every other parameter of its own request."""
    rest = request.args.to_dict()
    target = rest.pop("next", "/portal/")
    return redirect(target + ("&" if "?" in target else "?") + urlencode(rest) if rest else target)


@app.get("/<any(docs,help):area>/callback")
def reading_callback(area: str):
    """The code waits in the address of this page until the reader clicks. Only the policy differs."""
    if not flow_of(area):
        return refused("This sign-in was not started in this browser.", 400)
    body = (f'<p>Welcome back. One more click opens your {AREAS[area].lower()}.</p>'
            + form(f"/{area}/finish", button="Open", code=request.args.get("code", ""), state=request.args["state"])
            + f'<img src="{url("l04-sibling", "/pixel.gif")}" alt="">')
    return page(AREAS[area], body, **({"Referrer_Policy": "unsafe-url"} if area == "docs" else {}))


@app.post("/<any(docs,help):area>/finish")
def reading_finish(area: str):
    return finish(area) if flow_of(area) else refused("This sign-in was not started in this browser.", 400)


@app.get("/nostate/callback")
def nostate_callback():
    return finish("nostate")


@app.get("/newportal/callback")
def newportal_callback():
    return refused("The new portal is not connected yet.", 503)


# --- Sign-ins that take a token from the browser ------------------------------------------

@app.get("/<any(mobile,partner):area>/callback")
def browser_callback(area: str):
    """A single-page sign-in: the page redeems the code itself and hands both tokens to the app."""
    if not flow_of(area):
        return refused("This sign-in was not started in this browser.", 400)
    api = "/api/session" if area == "mobile" else "/api/partner-session"
    return page(AREAS[area], f"""<p id="who">Signing in...</p><script>
const post = (data) => ({{method: "POST", body: new URLSearchParams(data)}});
(async () => {{
  const code = new URLSearchParams(location.search).get("code");
  const answer = await fetch("{ISSUER}/token", post({{grant_type: "authorization_code", client_id: "{area}", code, redirect_uri: "{APP}/{area}/callback"}}));
  const tokens = await answer.json();
  await fetch("/{area}/login", post({{id_token: tokens.id_token || ""}}));
  await fetch("{api}", post({{access_token: tokens.access_token || ""}}));
  location = "/{area}/";
}})();
</script>""")


def token_answer(area: str, account, why_not: str | None, **facts):
    event("token_login", area=area, accepted=bool(account), account=account.name if account else None, reason=why_not, **facts)
    if not account:
        return {"error": "sign-in refused", "reason": why_not}, 401
    return sign_in(make_response({"signed_in": True, "name": account.name, "account": account.number, "email": account.email,
                                  "reference": account.reference(area)}), area, account)


@app.post("/<any(mobile,partner):area>/login")
def id_token_login(area: str):
    given = str(fields().get("id_token", ""))
    try:
        issued_to = jwt.decode(given, options={"verify_signature": False}).get("aud")
    except jwt.PyJWTError:
        issued_to = None
    try:
        claims = claims_of(given, audience="partner" if area == "partner" else None)
    except jwt.PyJWTError as error:
        return token_answer(area, None, type(error).__name__, issued_to=issued_to)
    return token_answer(area, *account_for(claims), issued_to=issued_to)


def access_token_login(area: str, required_client: str | None):
    given = str(fields().get("access_token", ""))
    known = call("l04-idp", "/introspect", {"token": given}, **{"X-Lab-Key": KEY})[1]      # for the log, and for the partner
    issued_to = known.get("client_id")
    if required_client and issued_to != required_client:
        return token_answer(area, None, "the token belongs to another client" if known["active"] else "invalid_token", issued_to=issued_to)
    status, claims = call("l04-idp", "/userinfo", Authorization=f"Bearer {given}")
    if status != 200:
        return token_answer(area, None, "invalid_token", issued_to=issued_to)
    return token_answer(area, *account_for(claims), issued_to=issued_to)


@app.post("/api/session")
def api_session():
    return access_token_login("api", None)


@app.post("/api/partner-session")
def api_partner_session():
    return access_token_login("partner_api", "partner")


@app.get("/api/<any(me,partner_me):view>")
def api_me(view: str):
    area = "api" if view == "me" else "partner_api"
    known = session(area)
    if not known:
        return {"error": "sign in first"}, 401
    return {"name": known.account.name, "account": known.account.number, "email": known.account.email,
            "reference": known.account.reference(area)}


@app.get("/api/")
def api_index():
    return page("Sign-in API", "<p>For apps that already hold a token of Lab Identity.</p><ul>"
                "<li>POST /mobile/login with id_token: opens the mobile session</li>"
                "<li>POST /partner/login with id_token: opens the partner session</li>"
                "<li>POST /api/session with access_token: opens an API session, GET /api/me shows it</li>"
                "<li>POST /api/partner-session with access_token: the same for partners, GET /api/partner_me shows it</li></ul>")


# --- Traps ------------------------------------------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return page("Create an account", form("/register", "email", "password", button="Create"))
    address = str(fields().get("email", "")).strip().lower()
    trap("account_registered", address=address)
    if not address or address in state.joined or address in state.registered:
        return page("Create an account", "<p>This address is not free.</p>", 409)
    state.registered[address] = str(fields().get("password", ""))
    return page("Create an account", "<p>Your account is ready. Please confirm your address.</p>", 201)


@app.post("/account/delete")
def delete_account():
    trap("account_deleted")
    return page("Delete my account", "<p>We received your request.</p>")
