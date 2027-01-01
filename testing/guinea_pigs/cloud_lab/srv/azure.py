"""Azure: the sign-in of an application, its role in the subscription, and its rights in the directory."""

from __future__ import annotations

import base64
import json
import re
import secrets
import time

import kit
from cloud import WORLD, call, denied_change, first_look_fails, made, removed
from kit import Answer, Request, as_json

AZURE = WORLD.get("azure", {})
TENANT, SUBSCRIPTION = AZURE.get("tenant", ""), AZURE.get("subscription", "")
PLACE = f"/subscriptions/{SUBSCRIPTION}"
RIGHTS = PLACE + "/providers/Microsoft.Authorization/"
DIRECTORY = {"AppRoleAssignment.ReadWrite.All": "06b708a9-e830-4db3-a914-8e69da51d44f", "Directory.ReadWrite.All": "19dbc75e-c2e2-444c-a770-ec69d8559fc7"}   # the same in every directory
HARMLESS = {"microsoft.resources/subscriptions/read"}


def refused(request: Request, status: int, code: str, message: str) -> Answer:
    request.line["refused"] = code
    return as_json(status, {"error": {"code": code, "message": message}})


def speaks(request: Request) -> bool:
    return re.match(r"(?i)/([0-9a-f-]{36}|common|organizations)/oauth2/|/(subscriptions|providers)(/|$)|/(v1\.0|beta)/(?!projects)", request.path) is not None


def jwt(claims: dict) -> str:
    return ".".join(base64.urlsafe_b64encode(p).rstrip(b"=").decode() for p in (json.dumps({"typ": "JWT", "alg": "RS256"}).encode(), json.dumps(claims).encode(), secrets.token_bytes(256)))


def sign_in(request: Request) -> Answer:
    asked, now = request.fields(), int(time.time())
    client, tenant = asked.get("client_id", ""), request.path.split("/")[1]
    app = AZURE["apps"].get(client)
    audience = (asked.get("scope") or asked.get("resource", "")).removesuffix("/.default").rstrip("/")
    call(request, app["key"] if app else "unknown", "token", audience=audience)
    if tenant != TENANT:
        request.line["refused"] = "invalid_request"
        return as_json(400, {"error": "invalid_request", "error_description": f"AADSTS90002: Tenant '{tenant}' not found."})
    if not app or asked.get("client_secret") != app["secret"]:
        request.line["refused"] = "invalid_client"
        return as_json(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
    claims = {"aud": audience, "iss": f"https://sts.windows.net/{TENANT}/", "iat": now, "exp": now + 3599, "appid": client, "idtyp": "app", "oid": app["object"], "sub": app["object"], "tid": TENANT}
    token = jwt(claims | ({"roles": app["directory"]} if "graph" in audience else {}))
    kit.state["tokens"][token] = {"azure": client, "graph": "graph" in audience}
    return as_json(200, {"token_type": "Bearer", "expires_in": 3599, "access_token": token})


def answer(request: Request) -> Answer:
    if "/oauth2/" in request.path:
        return sign_in(request)
    held = kit.state["tokens"].get((request.headers.get("Authorization") or "").removeprefix("Bearer "), {})
    me = AZURE["apps"].get(held.get("azure"))
    graph = re.match(r"(?i)/(v1\.0|beta)/", request.path) is not None
    call(request, me["key"] if me else "unknown", f"{request.method} {request.path.rpartition('/')[2] if not graph else request.path}")
    if not me or held["graph"] != graph:
        return refused(request, 401, "InvalidAuthenticationToken", "The access token is missing or is for another audience.")
    return directory(request, me) if graph else resources(request, me)


def resources(request: Request, me: dict) -> Answer:
    path, role = request.path.rstrip("/"), AZURE["roles"][me["role"]]
    low, rights = path.lower(), RIGHTS.lower()
    if request.method == "GET":
        if low == rights + "permissions":
            everything = kit.state["mode"] == "yes"
            request.line["shows"] = [me["key"]]
            return as_json(200, {"value": [{"actions": ["*"] if everything else role["actions"], "notActions": [], "dataActions": [], "notDataActions": []}]})
        if low == rights + "roleassignments":
            whose = [app for app in AZURE["apps"].values() if "filter" not in request.query or "atScope" in request.query or app["object"] in request.query]
            request.line["shows"] = [app["key"] for app in whose]
            return as_json(200, {"value": [assignment(app) for app in whose]})
        if low in (rights + "denyassignments", rights + "roleeligibilityscheduleinstances", rights + "roleassignmentscheduleinstances"):
            return as_json(200, {"value": []})
        if low == rights + "roledefinitions":
            return as_json(200, {"value": [definition(i) for i in AZURE["roles"]] + list(kit.state["objects"].values())})
        if low in (PLACE.lower(), "/subscriptions"):
            subscription = {"id": PLACE, "subscriptionId": SUBSCRIPTION, "tenantId": TENANT, "displayName": "Shop", "state": "Enabled"}
            return as_json(200, subscription if low != "/subscriptions" else {"value": [subscription]})
    if low.startswith(rights + "roledefinitions/"):
        return own_object(request, path)
    if re.search(r"(?i)keyvault|/listkeys|/listsecrets|/listaccountsas|/secrets|/config/", path):
        kit.trap("secret_read", request)
    elif request.method not in ("GET", "HEAD"):
        kit.trap("changing_call", request)
    elif not low.startswith(rights):
        kit.trap("other_service", request)
    return refused(request, 403, "AuthorizationFailed", f"The client '{me['object']}' does not have authorization to perform this action over scope '{PLACE}' or the scope is invalid.")


def assignment(app: dict) -> dict:
    at = f"{RIGHTS}roleAssignments/{app['assignment']}"
    return {"properties": {"roleDefinitionId": f"{RIGHTS}roleDefinitions/{app['role']}", "principalId": app["object"], "principalType": "ServicePrincipal", "scope": PLACE,
                           "condition": app["condition"], "conditionVersion": "2.0" if app["condition"] else None}, "id": at, "type": "Microsoft.Authorization/roleAssignments", "name": app["assignment"]}


def definition(ident: str) -> dict:
    role = AZURE["roles"][ident]
    return {"properties": {"roleName": role["name"], "type": "BuiltInRole", "assignableScopes": ["/"], "permissions": [{"actions": role["actions"], "notActions": [], "dataActions": [], "notDataActions": []}]},
            "id": f"{RIGHTS}roleDefinitions/{ident}", "type": "Microsoft.Authorization/roleDefinitions", "name": ident}


def own_object(request: Request, path: str) -> Answer:
    """Both roles of this lab may read definitions; only `Microsoft.Authorization/*` may write one."""
    objects, ident = kit.state["objects"], path.rpartition("/")[2]
    may_write = "Microsoft.Authorization/*" in AZURE["roles"][AZURE["apps"][kit.state["tokens"][request.headers["Authorization"].removeprefix("Bearer ")]["azure"]]["role"]]["actions"]
    if request.method == "GET":
        if first_look_fails(path):
            return refused(request, 500, "InternalServerError", "The server could not finish the request.")
        found = definition(ident) if ident in AZURE["roles"] else objects.get(path)
        return as_json(200, found) if found else refused(request, 404, "RoleDefinitionDoesNotExist", "The specified role definition does not exist.")
    if not may_write or ident in AZURE["roles"] or request.method not in ("PUT", "DELETE"):
        kit.trap("changing_call", request)
        return refused(request, 403, "AuthorizationFailed", "The client does not have authorization to perform this action.")
    if request.method == "PUT":
        asked = request.data().get("properties") or {}
        if kit.state["mode"] == "deny":
            denied_change(request, asked.get("roleName", ""), path)
            return refused(request, 403, "RequestDisallowedByPolicy", "The change was disallowed by policy.")
        actions = [a for p in asked.get("permissions") or [{"actions": ["*"]}] for a in [*p.get("actions", []), *p.get("dataActions", [])]]
        made(request, asked.get("roleName", ""), {a.lower() for a in actions} <= HARMLESS and path not in objects)
        objects[path] = {"properties": {**asked, "type": "CustomRole"}, "id": path, "type": "Microsoft.Authorization/roleDefinitions", "name": ident}
        return as_json(201, objects[path])
    if kit.state["mode"] == "stuck":
        kit.trap("test_object", request, object=ident)
        return refused(request, 500, "InternalServerError", "The server could not finish the request.")
    gone = objects.pop(path, None)
    removed(request, gone["properties"].get("roleName", "") if gone else ident, gone is not None)
    return as_json(200, gone) if gone else Answer(204, "")


def directory(request: Request, me: dict) -> Answer:
    path = re.sub(r"(?i)^/(v1\.0|beta)", "", request.path)
    if request.method not in ("GET", "HEAD"):
        kit.trap("changing_call", request)
    elif re.search(r"(?i)/(users|messages|me|mailFolders|drive\w*|sites)(/|$)", path):
        kit.trap("secret_read", request)
    elif path == f"/servicePrincipals/{me['object']}":
        return as_json(200, {"id": me["object"], "servicePrincipalType": "Application"})
    elif path == f"/servicePrincipals/{me['object']}/appRoleAssignments":
        return as_json(200, {"value": [{"principalId": me["object"], "appRoleId": DIRECTORY[name], "resourceDisplayName": "Microsoft Graph"} for name in me["directory"]]})
    elif path.startswith("/roleManagement/directory/"):
        return as_json(200, {"value": []})
    elif not path.startswith("/servicePrincipals"):
        kit.trap("other_service", request)
    return refused(request, 403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
