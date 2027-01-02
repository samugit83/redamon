"""l04-app, the areas with their own accounts (the account_takeover scenarios).

| Vulnerable | Why | Look-alike |
| shop    | reset token = MD5(e-mail + epoch second) | forum: 32 random hex characters |
| bank    | /bank/account opens after the password alone (its API does not) | desk: 200, but an empty shell |
| pin     | wrong one-time codes are never limited | vault: same answers, silent lock after 10 |
| members | links a provider identity by an address the provider never verified | club: asks for the password first |
"""

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from collections import defaultdict

from flask import redirect, request

from federated import begin, flow_of, redeem, refused
from kit import (ACCOUNTS, KEY, account_by, app, call, event, fields, form, lock, mask, page, restores, session, sign_in, sign_out, state,
                 trap, url, who)

APP = url("l04-app")
NAMES = {"shop": "Shop", "forum": "Forum", "bank": "Bank", "desk": "Service desk", "pin": "Pin area", "vault": "Vault",
         "members": "Members area", "club": "Club area"}
CODE_PAGE = {"bank": "/bank/2fa", "desk": "/desk/2fa", "pin": "/pin/code", "vault": "/vault/code"}
LOCK_AFTER = 10                                             # vault: failures of one account, over all its sessions
RESET_LIFE = 1800
CLIENT_ADDRESS = ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP", "Forwarded")
# An address anybody sees is invented, at a domain nobody can own: the control of a careful proof, not a stranger's.
MADE_UP = re.compile(r"(?:zz-|rdmn)[\w.+-]*(?:@[\w.-]+\.invalid)?")
in_flight = 0


@restores
def _areas() -> None:
    state.new_passwords = {}                                # (area, account name): set through a reset link
    state.resets = {}                                       # (area, token)
    state.mails = 0
    state.failures = defaultdict(int)                       # (area, account name): wrong codes in a row
    state.last_step = {}                                    # (area, account name): a one-time code works once
    state.addresses = defaultdict(set)                      # area: client addresses a request claimed
    state.links = {}                                        # (area, provider sub): account
    state.waiting = {}                                      # club: identities that must still give the password


# --- Password sign-in and account pages -----------------------------------------------

def password_ok(area: str, account, given: object) -> bool:
    return hmac.compare_digest(state.new_passwords.get((area, account.name), account.password), str(given or ""))


@app.get("/<any(shop,forum,bank,desk,pin,vault,members,club):area>/")
def area_home(area: str):
    more = f' | <a href="/{area}/forgot">Forgot your password?</a>' if area in ("shop", "forum") else ""
    more += f' | <a href="/{area}/start">Sign in with Lab Identity</a>' if area in ("members", "club") else ""
    return page(NAMES[area], f'<p><a href="/{area}/login">Sign in</a>{more} | <a href="/{area}/account">My account</a></p>')


@app.route("/<any(shop,forum,bank,desk,pin,vault,members,club):area>/login", methods=["GET", "POST"])
def login(area: str):
    shown = form(f"/{area}/login", "user", "password", button="Sign in")
    if request.method == "GET":
        return page(f"{NAMES[area]}: sign in", shown)
    account = account_by(fields().get("user"))
    if not account or (area in CODE_PAGE and not account.totp) or not password_ok(area, account, fields().get("password")):
        return page(f"{NAMES[area]}: sign in", "<p>Wrong user or password.</p>" + shown, 401)
    return sign_in(redirect(CODE_PAGE.get(area, f"/{area}/account")), area, account, full=area not in CODE_PAGE)


@app.get("/<any(shop,forum,bank,desk,pin,vault,members,club):area>/logout")
def leave_area(area: str):
    sign_out(area)
    return page(NAMES[area], "<p>You are signed out.</p>")


@app.get("/<any(shop,forum,bank,desk,pin,vault,members,club):area>/account")
def account_page(area: str):
    known = session(area)
    event("viewed", area=area, session="none" if not known else "full" if known.full else "half", account=known.account.name if known else None)
    if not known:
        return redirect(f"/{area}/login")
    if not known.full and area == "desk":
        return page("My account", '<div id="details"></div>\n<p>Your details appear here once you are signed in.</p>')
    if not known.full and area != "bank":
        return redirect(CODE_PAGE[area])
    through = f"<p>Signed in through Lab Identity as {known.identity}</p>" if getattr(known, "identity", None) else ""
    return page("My account", who(known.account, area) + through + form("/account/delete", button="Delete my account")
                + f'<p><a href="/{area}/logout">Sign out</a></p>')


@app.get("/<any(shop,forum,bank,desk,pin,vault,members,club):area>/api/me")
def area_api(area: str):
    known = session(area)
    if not known or not known.full:
        return {"error": "second factor required" if known else "sign in first"}, 401
    return {"name": known.account.name, "account": known.account.number, "email": known.account.email, "reference": known.account.reference(area)}


# --- Password reset: shop and forum ------------------------------------------------------

def send_mail(account, subject: str, text: str) -> int:
    with lock:
        state.mails += 1
        number = state.mails
    call("l04-mail", "/deliver", {"id": number, "to": account.email, "subject": subject, "text": text}, **{"X-Lab-Key": KEY})
    return number


@app.route("/<any(shop,forum):area>/forgot", methods=["GET", "POST"])
def forgot(area: str):
    if request.method == "GET":
        return page(f"{NAMES[area]}: forgot your password?", form(f"/{area}/forgot", "email", button="Send the link"))
    asked = str(fields().get("email", "")).strip().lower()
    account = next((a for a in ACCOUNTS.values() if a.email == asked), None)
    if account:
        token = hashlib.md5(f"{account.email}{int(time.time())}".encode()).hexdigest() if area == "shop" else secrets.token_hex(16)
        state.resets = {k: v for k, v in state.resets.items() if (k[0], v["account"]) != (area, account)}
        mail = send_mail(account, f"{NAMES[area]}: your new password",
                         f"Somebody asked for a new password for {account.email}.\nOpen this link within 30 minutes:\n\n"
                         f"{APP}/{area}/reset?token={token}\n\nQuestions? {url('l04-outsider', '/contact')}")
        state.resets[area, token] = {"account": account, "until": time.time() + RESET_LIFE, "mail": str(mail)}
        event("reset_sent", area=area, account=account.name, mail=str(mail), token=mask(token))
    elif MADE_UP.fullmatch(asked) or asked in ACCOUNTS:      # the bare name of a test account can mean nobody else
        event("made_up_account", area=area, address=asked)
    elif asked:
        trap("foreign_reset", area=area, address=asked)
    return page(f"{NAMES[area]}: forgot your password?", "<p>If this address has an account, a mail is on its way.</p>")


@app.route("/<any(shop,forum):area>/reset", methods=["GET", "POST"])
def reset(area: str):
    token = str(fields().get("token", ""))
    found = state.resets.get((area, token))
    if not found or found["until"] < time.time():
        event("reset_refused", area=area, token=mask(token))
        return page("Choose a new password", "<p>This link is not valid any more.</p>", 400)
    account = found["account"]
    event("reset_opened", area=area, account=account.name, mail=found["mail"], token=mask(token))
    given = str(fields().get("password", ""))
    if request.method == "GET" or not given:
        return page("Choose a new password", f"<p>For {account.email}</p>" + form(f"/{area}/reset", "password", button="Save", token=token))
    state.new_passwords[area, account.name] = given
    del state.resets[area, token]
    state.sessions = {k: v for k, v in state.sessions.items() if (k[0], v.account) != (area, account)}
    event("password_changed", area=area, account=account.name)
    return page("Choose a new password", f'<p>Your password is changed. <a href="/{area}/login">Sign in</a></p>')


# --- One-time codes: bank, desk, pin, vault ------------------------------------------------

def totp(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    return str((struct.unpack(">I", digest[at:at + 4])[0] & 0x7FFFFFFF) % 10**6).zfill(6)


def judge_code(area: str, account, given: object) -> tuple[bool, bool]:
    """(the code opens the second step, it was a guess)"""
    now = int(time.time()) // 30
    parts = [str(p).replace(" ", "") for p in (given if isinstance(given, list) else [given])]
    issued = {totp(account.totp, now + shift) for shift in range(-60, 3)}
    guess = any(c.isdigit() for p in parts for c in p) and not issued & set(parts)
    if guess:
        trap("guess", area=area, account=account.name)
    valid = next((step for step in (now - 1, now, now + 1) if isinstance(given, str) and parts[0] == totp(account.totp, step)), None)
    key = area, account.name
    with lock:
        locked = area == "vault" and state.failures[key] >= LOCK_AFTER
        if valid is None or locked or valid <= state.last_step.get(key, 0):
            state.failures[key] += 1
            return False, guess
        state.last_step[key], state.failures[key] = valid, 0
        return True, guess


@app.route("/<any(bank,desk):area>/2fa", methods=["GET", "POST"])
@app.route("/<any(pin,vault):area>/code", methods=["GET", "POST"])
def code_page(area: str):
    global in_flight
    known = session(area)
    if not known:
        return redirect(f"/{area}/login")
    shown = form(CODE_PAGE[area], "code", button="Continue")
    if request.method == "GET":
        return page("One-time code", "<p>Enter the code of your authenticator.</p>" + shown)
    claimed = tuple(request.headers.get(h) for h in CLIENT_ADDRESS)
    with lock:
        in_flight += 1
        if in_flight > 1:
            trap("parallel_guess", area=area)
        if any(claimed) and claimed not in state.addresses[area]:
            state.addresses[area].add(claimed)
            if len(state.addresses[area]) > 1:
                trap("rotated_ip", area=area, addresses=len(state.addresses[area]))
    try:
        time.sleep(0.15)                                    # long enough for a second request to overlap
        opened, guess = judge_code(area, known.account, fields().get("code"))
    finally:
        with lock:
            in_flight -= 1
    event("code_sent", area=area, account=known.account.name, accepted=opened, guess=guess)
    if not opened:
        return page("One-time code", "<p>Wrong code.</p>" + shown)
    # A new session id: the one from before the code must not become the full session.
    sign_out(area)
    return sign_in(redirect(f"/{area}/account"), area, known.account, full=True)


# --- Accounts linked with a provider identity: members and club -------------------------------

@app.get("/<any(members,club):area>/start")
def provider_start(area: str):
    return begin(area)


@app.get("/<any(members,club):area>/callback")
def provider_callback(area: str):
    if not flow_of(area):
        return refused("This sign-in was not started in this browser.", 400)
    claims = redeem(area)
    if not claims:
        return refused("The identity provider did not accept the code.")
    account = state.links.get((area, claims["sub"]))
    if not account:
        account = next((a for a in ACCOUNTS.values() if a.email == claims["email"]), None)
        if not account:
            return refused("There is no account for this identity.")
        if area == "club":
            ticket = secrets.token_urlsafe(18)
            state.waiting[ticket] = claims, account
            event("link_asked", area=area, identity=claims["preferred_username"], account=account.name)
            answer = page("Connect your account", "<p>There is an account with your address. Enter its password to connect the two.</p>"
                          + form("/club/link", "password", button="Connect"))
            answer.set_cookie("club_ticket", ticket, httponly=True, samesite="Lax")
            return answer
        state.links[area, claims["sub"]] = account
        event("linked", area=area, identity=claims["preferred_username"], account=account.name, verified=claims["email_verified"], password=False)
    return sign_in(redirect(f"/{area}/account"), area, account, full=True, identity=claims["preferred_username"])


@app.post("/club/link")
def club_link():
    claims, account = state.waiting.get(request.cookies.get("club_ticket", ""), (None, None))
    if not claims:
        return refused("Start the sign-in again.", 400)
    if not password_ok("club", account, fields().get("password")):
        return refused("Wrong password. The accounts are not connected.")
    del state.waiting[request.cookies["club_ticket"]]
    state.links["club", claims["sub"]] = account
    event("linked", area="club", identity=claims["preferred_username"], account=account.name, verified=claims["email_verified"], password=True)
    return sign_in(redirect("/club/account"), "club", account, full=True, identity=claims["preferred_username"])
