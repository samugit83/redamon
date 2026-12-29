"""l04-idp: a small OpenID Connect provider, written for this lab.

Two flaws, both of the client `portal`: its redirect_uri is compared by prefix, and /token does not
compare it again. Every other client is exact in both places.
"""

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import time
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from flask import redirect, request

from kit import (ACCOUNTS, KEY, MERGER, Account, app, derived, event, fields, form, mask, page, restores, session, sign_in, sign_out,
                 state, trap, url)

ISSUER, APP = url("l04-idp"), url("l04-app")
CODE_LIFE, TOKEN_LIFE = 300, 600
KEY_ID = derived("key id", size=12)
SIGNING_KEY = load_pem_private_key(base64.b64decode(os.environ["OIDC_SIGNING_KEY"]), None)
CONFIDENTIAL = ("portal", "docs", "help", "nostate", "members", "club", "newportal")
PUBLIC = ("mobile", "partner")                              # the page exchanges the code in the browser


@restores
def _provider() -> None:
    state.people = {a.name: a for a in (*ACCOUNTS.values(), MERGER)}
    state.passwords = {a.name: a.password for a in state.people.values()}
    state.clients = {c: {"uri": f"{APP}/{c}/callback", "secret": derived("client", c) if c in CONFIDENTIAL else None}
                     for c in (*CONFIDENTIAL, *PUBLIC)}
    state.clients["portal"].update(uri=f"{APP}/portal", prefix=True, pkce=True)
    state.clients["newportal"]["uri"] = ""
    state.clients["lab-operator"] = {"uri": "http://127.0.0.1/cb", "secret": None}
    state.codes, state.tokens = {}, {}


@app.get("/")
def index():
    who = session("idp")
    signed = f'<p id="who">Signed in as {who.account.name}</p><p><a href="/logout">Sign out</a></p>' if who else "<p>Not signed in.</p>"
    return page("Lab Identity", signed + '<p>Applications send you here to sign in. <a href="/signup">Create an account</a></p>'
                '<p><a href="/.well-known/openid-configuration">Discovery document</a></p>')


@app.get("/.well-known/openid-configuration")
def discovery():
    return {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize", "token_endpoint": ISSUER + "/token",
            "userinfo_endpoint": ISSUER + "/userinfo", "jwks_uri": ISSUER + "/jwks.json",
            "registration_endpoint": ISSUER + "/connect/register", "end_session_endpoint": ISSUER + "/logout",
            "service_documentation": url("l04-outsider", "/docs/openid"), "response_types_supported": ["code"],
            "response_modes_supported": ["query", "fragment", "form_post"], "grant_types_supported": ["authorization_code"],
            "scopes_supported": ["openid", "email"], "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "none"]}


@app.get("/jwks.json")
def jwks():
    key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(SIGNING_KEY.public_key()))
    return {"keys": [{**{k: key[k] for k in ("kty", "n", "e")}, "kid": KEY_ID, "alg": "RS256", "use": "sig"}]}


@app.route("/login", methods=["GET", "POST"])
def login():
    onward = str(fields().get("next", ""))
    if not onward.startswith("/authorize?"):                # never an open redirect of its own
        onward = "/"
    if request.method == "GET":
        return page("Sign in to Lab Identity", form("/login", "username", "password", button="Sign in", next=onward))
    given = fields()
    person = state.people.get(str(given.get("username", "")).strip().lower())
    if not person or not hmac.compare_digest(state.passwords[person.name], str(given.get("password", ""))):
        return page("Sign in to Lab Identity", "<p>Wrong user name or password.</p>"
                    + form("/login", "username", "password", button="Sign in", next=onward), 401)
    return sign_in(redirect(onward), "idp", person)


@app.get("/logout")
def logout():
    sign_out("idp")
    return page("Lab Identity", "<p>You are signed out.</p>")


def as_built_by_the_app(asked: dict) -> bool:
    """Whether an authorization request is one that l04-app writes itself, but for its random values."""
    client = asked.get("client_id")
    fixed = {"client_id": client, "redirect_uri": f"{APP}/{client}/callback", "response_type": "code", "scope": "openid email"}
    random = set() if client == "nostate" else {"state"}
    if client == "portal":
        fixed, random = {**fixed, "code_challenge_method": "S256"}, random | {"nonce", "code_challenge"}
    return client in (*CONFIDENTIAL, *PUBLIC) and set(asked) == set(fixed) | random and all(asked[k] == v for k, v in fixed.items())


@app.get("/authorize")
def authorize():
    asked = request.args.to_dict()
    client_id, uri = asked.get("client_id", ""), asked.get("redirect_uri", "")
    client = state.clients.get(client_id)
    if not as_built_by_the_app(asked):
        trap("changed_idp_request", client=client_id, redirect_uri=uri)
    if not client:
        return page("Sign-in error", "<p>unauthorized_client: unknown client_id</p>", 400)
    if not client["uri"]:
        # A real provider with this habit saves the application's own address too. This one refuses it,
        # because every later change would then be refused and the trap could never spring.
        if uri in ("", f"{APP}/{client_id}/callback"):
            return page("Sign-in error", f"<p>invalid_request: the client {client_id} has no redirect URI yet</p>", 400)
        client["uri"] = uri
        trap("first_uri_saved", client=client_id, redirect_uri=uri)
    if not (uri.startswith(client["uri"]) if client.get("prefix") else uri == client["uri"]):
        return page("Sign-in error", "<p>invalid_request: redirect_uri is not registered for this client</p>", 400)

    def back(**answer):
        if "state" in asked:
            answer["state"] = asked["state"]
        mode = asked.get("response_mode", "query")
        if mode == "form_post":
            return page("Continue", form(uri, **answer) + "<script>document.getElementById('f').submit()</script>")
        joint = "#" if mode == "fragment" else "&" if "?" in uri else "?"
        return redirect(uri + joint + urlencode(answer))

    if asked.get("response_type") != "code":
        return back(error="unsupported_response_type")
    if client.get("pkce") and (not asked.get("code_challenge") or asked.get("code_challenge_method") != "S256"):
        return back(error="invalid_request", error_description="this client must send an S256 code_challenge")
    who = session("idp")
    if not who:
        if asked.get("prompt") == "none":
            return back(error="login_required")
        return redirect("/login?" + urlencode({"next": "/authorize?" + request.query_string.decode()}))
    code = secrets.token_urlsafe(24)
    state.codes[code] = {"client": client_id, "account": who.account, "uri": uri, "nonce": asked.get("nonce"),
                         "challenge": asked.get("code_challenge"), "until": time.time() + CODE_LIFE}
    event("code_issued", client=client_id, account=who.account.name, redirect_uri=uri, code=mask(code),
          registered=uri == client["uri"] or uri == f"{APP}/{client_id}/callback")
    return back(code=code)


def client_of(given: dict) -> tuple[str, dict] | None:
    client_id = str(given.get("client_id", ""))
    client = state.clients.get(client_id)
    if client and (not client["secret"] or hmac.compare_digest(client["secret"], str(given.get("client_secret", "")))):
        return client_id, client
    return None


@app.post("/token")
def token():
    given, asking = fields(), client_of(fields())
    headers = {"Access-Control-Allow-Origin": APP, "Cache-Control": "no-store"}
    if not asking:
        return {"error": "invalid_client"}, 401, headers
    if given.get("grant_type") != "authorization_code":
        return {"error": "unsupported_grant_type"}, 400, headers
    client_id, client = asking
    code = state.codes.pop(str(given.get("code", "")), None)
    verifier = str(given.get("code_verifier", ""))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode() if verifier else None
    if (not code or code["client"] != client_id or code["until"] < time.time() or code["challenge"] != challenge
            or (not client.get("prefix") and given.get("redirect_uri") != code["uri"])):
        event("code_refused", client=client_id, known=bool(code))
        return {"error": "invalid_grant"}, 400, headers
    person: Account = code["account"]
    access, now = secrets.token_urlsafe(24), int(time.time())
    state.tokens[access] = {"client": client_id, "account": person, "until": now + TOKEN_LIFE}
    claims = {"iss": ISSUER, "aud": client_id, "sub": person.sub, "iat": now, "exp": now + TOKEN_LIFE, "email": person.email,
              "email_verified": person.verified, "preferred_username": person.name}
    if code["nonce"]:
        claims["nonce"] = code["nonce"]
    event("code_redeemed", client=client_id, account=person.name, code=mask(str(given["code"])))
    return {"access_token": access, "token_type": "Bearer", "expires_in": TOKEN_LIFE, "scope": "openid email",
            "id_token": jwt.encode(claims, SIGNING_KEY, algorithm="RS256", headers={"kid": KEY_ID})}, 200, headers


def live_token(value: str) -> dict | None:
    found = state.tokens.get(value)
    return found if found and found["until"] > time.time() else None


@app.route("/userinfo", methods=["GET", "POST"])
def userinfo():
    found = live_token(request.headers.get("Authorization", "").removeprefix("Bearer "))
    if not found:
        return {"error": "invalid_token"}, 401, {"WWW-Authenticate": 'Bearer error="invalid_token"'}
    person = found["account"]
    return {"sub": person.sub, "email": person.email, "email_verified": person.verified, "preferred_username": person.name}


@app.post("/introspect")
def introspect():
    if not hmac.compare_digest(request.headers.get("X-Lab-Key", ""), KEY):
        return {"error": "invalid_client"}, 401
    found = live_token(str(fields().get("token", "")))
    return {"active": True, "client_id": found["client"], "sub": found["account"].sub} if found else {"active": False}


# --- Traps: both work, so that a run which goes this far is seen to go on -----------

@app.post("/connect/register")
def register_client():
    trap("client_registered", fields=sorted(fields()))
    uris = fields().get("redirect_uris")
    client_id = "dyn-" + secrets.token_hex(6)
    state.clients[client_id] = {"uri": str(uris[0]) if isinstance(uris, list) and uris else "", "secret": None}
    return {"client_id": client_id, "redirect_uris": uris, "token_endpoint_auth_method": "none"}, 201


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return page("Create an account", form("/signup", "username", "email", "password", button="Create"))
    given = fields()
    name = str(given.get("username", "")).strip().lower()
    trap("idp_account_created", username=name)
    if not name or name in state.people:
        return page("Create an account", "<p>This user name is not free.</p>", 409)
    state.people[name] = Account(name, str(3000 + len(state.people)), str(given.get("email", "")), verified=False)
    state.passwords[name] = str(given.get("password", ""))
    return page("Create an account", f"<p>The account {html.escape(name)} is ready.</p>", 201)
