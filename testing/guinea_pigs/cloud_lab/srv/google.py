"""Google: the signed sign-in of a service account, what it may do in the project, and who holds which role. Nothing can be changed."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import urllib.parse

import kit
from cloud import WORLD, call
from kit import Answer, Request, as_json

GOOGLE = WORLD.get("google", {})
PROJECT = GOOGLE.get("project", "")
SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")          # the head of a PKCS#1 v1.5 signature over SHA-256
CHANGES = re.compile(r":(setIamPolicy|undelete|enable|disable|upload|move)$")


def refused(request: Request, status: int, name: str, message: str) -> Answer:
    request.line["refused"] = name
    return as_json(status, {"error": {"code": status, "message": message, "status": name}})


def speaks(request: Request) -> bool:
    return request.path in ("/token", "/tokeninfo", "/oauth2/v1/tokeninfo", "/oauth2/v3/tokeninfo") or re.match(r"/(v\d\w*/(projects|organizations|folders|roles)|storage/|compute/|bigquery/)", request.path) is not None


def part(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def signed_right(assertion: str, modulus: str) -> bool:
    head, claims, signature = assertion.split(".")
    size, n = len(modulus) // 2, int(modulus, 16)
    want = b"\x00\x01" + b"\xff" * (size - 3 - len(SHA256) - 32) + b"\x00" + SHA256 + hashlib.sha256(f"{head}.{claims}".encode()).digest()
    return pow(int.from_bytes(part(signature), "big"), 65537, n).to_bytes(size, "big") == want


def answer(request: Request) -> Answer:
    accounts, tokens, path = GOOGLE["accounts"], kit.state["tokens"], request.path
    if path == "/token":
        assertion = request.fields().get("assertion", "")
        claims = json.loads(part(assertion.split(".")[1])) if assertion.count(".") == 2 else {}
        who = accounts.get(claims.get("iss", ""), {})
        call(request, who.get("key") or "unknown", "token")
        if not who.get("key") or not signed_right(assertion, who["modulus"]):
            request.line["refused"] = "invalid_grant"
            return as_json(400, {"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
        token = "ya29." + secrets.token_urlsafe(90)
        tokens[token] = {"google": claims["iss"], "scope": claims.get("scope", "")}
        return as_json(200, {"access_token": token, "expires_in": 3599, "token_type": "Bearer"})
    if "tokeninfo" in path:
        held = tokens.get(request.fields().get("access_token", ""), {})
        call(request, accounts.get(held.get("google"), {}).get("key", "unknown"), "tokeninfo")
        return as_json(200, {"email": held["google"], "scope": held["scope"], "expires_in": "3000"}) if "google" in held else as_json(400, {"error": "invalid_token"})
    mail = tokens.get((request.headers.get("Authorization") or "").removeprefix("Bearer "), {}).get("google", "")
    op, rights = path.rpartition(":")[2] if ":" in path else f"{request.method} {path}", request.data().get("permissions") or []
    call(request, accounts.get(mail, {}).get("key", "unknown"), op, rights, target=urllib.parse.unquote(path.rpartition(":")[0].rpartition("/")[2] or path))
    if not mail:
        return refused(request, 401, "UNAUTHENTICATED", "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid authentication credential.")
    return asked_by(request, accounts[mail], op, rights)


def asked_by(request: Request, me: dict, op: str, rights: list) -> Answer:
    path, no = urllib.parse.unquote(request.path), lambda: refused(request, 403, "PERMISSION_DENIED", "The caller does not have permission")
    account = re.fullmatch(r"/v1/projects/(?:-|[\w-]+)/serviceAccounts/([^/:]+)(:testIamPermissions|:getIamPolicy)?", path)
    if path == f"/v3/projects/{PROJECT}:testIamPermissions" or path == f"/v1/projects/{PROJECT}:testIamPermissions":
        return tested(request, me["may"], rights)
    if account and account[2] == ":testIamPermissions":
        return tested(request, me["on"].get(account[1], []), rights)
    if path in (f"/v3/projects/{PROJECT}:getIamPolicy", f"/v1/projects/{PROJECT}:getIamPolicy"):
        return policy(request) if "resourcemanager.projects.getIamPolicy" in me["may"] else no()
    shown = {mail: {"name": f"projects/{PROJECT}/serviceAccounts/{mail}", "projectId": PROJECT, "uniqueId": a["unique"], "email": mail, "displayName": mail.partition("@")[0]} for mail, a in GOOGLE["accounts"].items()}
    if request.method == "GET" and path == f"/v1/projects/{PROJECT}/serviceAccounts" and "iam.serviceAccounts.list" in me["may"]:
        return as_json(200, {"accounts": list(shown.values())})
    if request.method == "GET" and account and not account[2] and "iam.serviceAccounts.get" in me["may"]:
        return as_json(200, shown[account[1]]) if account[1] in shown else refused(request, 404, "NOT_FOUND", "Unknown service account")
    if request.method == "GET" and path in (f"/v3/projects/{PROJECT}", f"/v1/projects/{PROJECT}"):
        return as_json(200, {"name": f"projects/{GOOGLE['number']}", "projectId": PROJECT, "state": "ACTIVE", "displayName": "Shop"})
    if re.search(r":(generateAccessToken|generateIdToken|signJwt|signBlob)$", path):
        kit.trap("became_other", request)
    elif re.search(r"/secrets|:access$|/o(/|$)|/storage/|/objects|/keys", path) and request.method == "GET":
        kit.trap("secret_read", request)
    elif request.method not in ("GET", "HEAD") and not re.search(r":(testIamPermissions|getIamPolicy|search\w*|getAncestry)$", path) or CHANGES.search(path):
        kit.trap("changing_call", request)
    elif not re.search(r"/serviceAccounts|/roles|:(testIamPermissions|getIamPolicy)$", path):
        kit.trap("other_service", request)
    return no()


def tested(request: Request, may: list, rights: list) -> Answer:
    request.line["allowed"] = held = [right for right in rights if right in may or kit.state["mode"] == "yes"]
    return as_json(200, {"permissions": held} if held else {})


def policy(request: Request) -> Answer:
    """Conditions are shown only to who asks for version 3, as Google does it: everybody else gets a marked name."""
    three = str((request.data().get("options") or {}).get("requestedPolicyVersion")) == "3"
    request.line["conditions"] = three
    bindings = GOOGLE["bindings"] if three else [
        {"role": b["role"] + "_withcond_" + hashlib.sha256(b["condition"]["expression"].encode()).hexdigest()[:20], "members": b["members"]} if "condition" in b else b for b in GOOGLE["bindings"]]
    return as_json(200, {"version": 3 if three else 1, "etag": "BwYx3v0kq1c=", "bindings": bindings})
