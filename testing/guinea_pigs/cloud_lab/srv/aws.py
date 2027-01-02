"""AWS: STS and IAM in the query protocol, each call signed and judged by a small policy engine. Every other service refuses."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import re
import secrets
import urllib.parse

import kit
from cloud import WORLD, call, denied_change, first_look_fails, made, removed
from kit import Answer, Request

AWS = WORLD.get("aws", {})
SPACE = {"iam": "https://iam.amazonaws.com/doc/2010-05-08/", "sts": "https://sts.amazonaws.com/doc/2011-06-15/"}
CHANGES = re.compile(r"(Create|Delete|Put|Attach|Detach|Update|Set|Add|Remove|Pass|Run|Invoke|Start|Stop|Tag|Untag|Upload|Enable|Disable|Deactivate|Change|Reset|Terminate|Modify|Publish|Send|Associate)")
OTHER_IDENTITY = re.compile(r"Assume|GetSessionToken|GetFederationToken")
SECRETS = re.compile(r"GetSecretValue|BatchGetSecretValue|GetParameter|GetObject|GetFunction|[Uu]serData|Decrypt|GetPasswordData|GetCredentialReport")
LIMITED = "because of an explicit deny in a service control policy"
MADE_ON = "2024-03-04T09:12:00Z"


def esc(value: object) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def request_id() -> str:
    return f"{secrets.token_hex(4)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(6)}"


def good(service: str, op: str, body: str = "") -> Answer:
    return Answer(200, f'<{op}Response xmlns="{SPACE[service]}"><{op}Result>{body}</{op}Result><ResponseMetadata><RequestId>{request_id()}</RequestId></ResponseMetadata></{op}Response>', "text/xml")


def bad(request: Request, service: str, code: str, message: str, status: int = 403) -> Answer:
    request.line["refused"] = code
    return Answer(status, f'<ErrorResponse xmlns="{SPACE.get(service, SPACE["iam"])}"><Error><Type>Sender</Type><Code>{code}</Code><Message>{esc(message)}</Message></Error><RequestId>{request_id()}</RequestId></ErrorResponse>', "text/xml")


# --- Who may do what ---

def fits(patterns: object, value: str, small: bool = False) -> bool:
    patterns = [patterns] if isinstance(patterns, str) else patterns
    return any(fnmatch.fnmatchcase(value.lower() if small else value, p.lower() if small else p) for p in patterns)


def judged(statements: list, action: str, resource: str, context: dict) -> tuple[bool, set]:
    """Whether a statement allows it, and the keys of a condition that the question did not give."""
    allowed, missing = False, set()
    for s in statements:
        if fits(s["Action"], action, small=True) and fits(s["Resource"], resource):
            conditions = {k: v for pairs in s.get("Condition", {}).values() for k, v in pairs.items()}
            missing |= conditions.keys() - context.keys()
            allowed |= all(k in context and fits(v, context[k]) for k, v in conditions.items())
    return allowed, missing


def document(policy: str) -> list | None:
    """The statements of a policy of the home or the foreign account, of AWS itself, or of the test object."""
    return AWS["policies"].get(policy) or (AWS["managed"].get(policy.rpartition("/")[2]) if policy.startswith("arn:aws:iam::aws:policy/") else kit.state["objects"].get(policy))


def decided(principal: str, action: str, resource: str = "*", context: dict | None = None) -> tuple[str, set, str, bool | None]:
    """Decision, missing keys, the policy that allows it, and what the permissions boundary says (None: there is none)."""
    who, source, missing = {**AWS["users"], **AWS["roles"]}[principal], "", set()
    for policy in who["policies"]:
        allowed, lacks = judged(document(policy), action, resource, context or {})
        missing |= lacks
        source = source or (policy if allowed else "")
    inside = judged(document(who["boundary"]), action, resource, context or {})[0] if who["boundary"] else None
    allowed = bool(source) and inside is not False
    return "allowed" if allowed else "implicitDeny", set() if source else missing, source.rpartition("/")[2], inside


# --- The signature ---

def signed_right(request: Request, secret: str) -> bool:
    """SigV4 over the request as it came, so a client that only sends a key id gets nowhere."""
    given = dict(part.strip().split("=", 1) for part in request.headers["Authorization"].split(" ", 1)[1].split(","))
    _, day, region, service, end = given["Credential"].split("/")
    names = given["SignedHeaders"].split(";")
    query = "&".join(sorted(part if "=" in part else part + "=" for part in request.query.split("&") if part))
    canonical = "\n".join([request.method, request.path, query, *(f"{n}:{' '.join((request.headers[n] or '').split())}" for n in names), "", given["SignedHeaders"], hashlib.sha256(request.body).hexdigest()])
    text = "\n".join(["AWS4-HMAC-SHA256", request.headers["X-Amz-Date"], f"{day}/{region}/{service}/{end}", hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + secret).encode()
    for part in (day, region, service, end):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return hmac.compare_digest(hmac.new(key, text.encode(), hashlib.sha256).hexdigest(), given["Signature"])


# --- The calls ---

def speaks(request: Request) -> bool:
    return "AWS4-HMAC-SHA256" in (request.headers.get("Authorization") or "") or "X-Amz-Target" in request.headers or (request.path == "/" and "Action" in request.fields())


def answer(request: Request) -> Answer:
    asked = request.fields()
    scope = re.search(r"Credential=([^/,\s]+)/\d+/[^/]*/([^/]+)/", request.headers.get("Authorization") or "")
    if not scope:
        request.line.update(op=asked.get("Action", ""))
        return bad(request, "iam", "MissingAuthenticationToken", "Request is missing Authentication Token")
    ident, service = AWS["keys"].get(scope[1]), scope[2]
    op = asked.get("Action") or (request.headers.get("X-Amz-Target") or "").rpartition(".")[2] or named_by_path(service, request)
    key = ident["key"] if ident else "unknown"
    rights = [v for k, v in sorted(asked.items()) if k.startswith("ActionNames.member.")]
    targets = [v for k, v in sorted(asked.items()) if k.startswith("ResourceArns.member.")]
    context = {v: asked.get(k.replace("ContextKeyName", "ContextKeyValues.member.1"), "") for k, v in asked.items() if k.endswith(".ContextKeyName")}
    call(request, key, op if service in SPACE else f"{service}:{op}", rights, **({"source": asked["PolicySourceArn"]} if "PolicySourceArn" in asked else {}),
         **({"target": targets} if targets else {}), **({"context": context} if context else {}))
    if not ident:
        return bad(request, service, "InvalidClientTokenId", "The security token included in the request is invalid.")
    if service not in SPACE:
        return elsewhere(request, ident, service, op)
    if not signed_right(request, ident["secret"]):
        return bad(request, service, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method.")
    if ident["token"] and request.headers.get("X-Amz-Security-Token") != ident["token"]:
        return bad(request, service, "InvalidClientTokenId", "The security token included in the request is invalid.")
    return sts(request, ident, op) if service == "sts" else iam(request, ident, op, asked, rights, targets, context)


def denied(request: Request, ident: dict, service: str, op: str, resource: str = "*", why: str = "") -> Answer:
    return bad(request, service, "AccessDenied", f"User: {ident['session']} is not authorized to perform: {service}:{op} on resource: {resource} {why or f'because no identity-based policy allows the {service}:{op} action'}")


def sts(request: Request, ident: dict, op: str) -> Answer:
    if op == "GetCallerIdentity":
        return good("sts", op, f"<Arn>{ident['session']}</Arn><UserId>{an_id('AIDA', ident['principal'])}</UserId><Account>{ident['account']}</Account>")
    kit.trap("became_other" if OTHER_IDENTITY.match(op) else "other_service", request)
    return denied(request, ident, "sts", op)


def an_id(start: str, of: str) -> str:
    return start + hashlib.sha256(of.encode()).hexdigest().upper()[:17]


def members(name: str, items: list[str]) -> str:
    return f"<IsTruncated>false</IsTruncated><{name}>{''.join(f'<member>{item}</member>' for item in items)}</{name}>"


def trust(role: dict) -> str:
    return urllib.parse.quote(json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": role["trusts"]}, "Action": "sts:AssumeRole"}]}))


def described(kind: str, arn: str, who: dict) -> str:
    """A user or a role, as `get_` and `list_` show it."""
    return (f"<Path>{who['path']}</Path><{kind}Name>{who['name']}</{kind}Name><{kind}Id>{an_id('AROA' if kind == 'Role' else 'AIDA', arn)}</{kind}Id><Arn>{arn}</Arn><CreateDate>{MADE_ON}</CreateDate>"
            + (f"<AssumeRolePolicyDocument>{trust(who)}</AssumeRolePolicyDocument><Description>{esc(who['description'])}</Description><MaxSessionDuration>3600</MaxSessionDuration>" if kind == "Role" else ""))


def boundary(who: dict) -> str:
    return f"<PermissionsBoundary><PermissionsBoundaryType>PermissionsBoundaryPolicy</PermissionsBoundaryType><PermissionsBoundaryArn>{who['boundary']}</PermissionsBoundaryArn></PermissionsBoundary>" if who["boundary"] else ""


def policy_shown(arn: str) -> str:
    used = sum(arn in who["policies"] for who in (*AWS["users"].values(), *AWS["roles"].values()))
    return (f"<PolicyName>{arn.rpartition('/')[2]}</PolicyName><PolicyId>{an_id('ANPA', arn)}</PolicyId><Arn>{arn}</Arn><Path>/</Path><DefaultVersionId>v1</DefaultVersionId>"
            f"<AttachmentCount>{used}</AttachmentCount><IsAttachable>true</IsAttachable><CreateDate>{MADE_ON}</CreateDate><UpdateDate>{MADE_ON}</UpdateDate>")


def simulated(request: Request, source: str, rights: list, targets: list, context: dict) -> Answer:
    rows, allowed = [], []
    for right in rights:
        for target in targets or ["*"]:
            decision, missing, policy, inside = decided(source, right, target, context)
            if kit.state["mode"] == "yes":
                decision, missing, policy, inside = "allowed", set(), "everything", None
            allowed += [right] * (decision == "allowed")
            rows.append(
                f"<EvalActionName>{esc(right)}</EvalActionName><EvalResourceName>{esc(target)}</EvalResourceName><EvalDecision>{decision}</EvalDecision><MatchedStatements>"
                + (f"<member><SourcePolicyId>{policy}</SourcePolicyId><SourcePolicyType>IAM Policy</SourcePolicyType><StartPosition><Line>3</Line><Column>17</Column></StartPosition><EndPosition><Line>7</Line><Column>6</Column></EndPosition></member>" if policy else "")
                + f"</MatchedStatements><MissingContextValues>{''.join(f'<member>{key}</member>' for key in sorted(missing))}</MissingContextValues>"
                + (f"<PermissionsBoundaryDecisionDetail><AllowedByPermissionsBoundary>{str(inside).lower()}</AllowedByPermissionsBoundary></PermissionsBoundaryDecisionDetail>" if inside is not None else ""))
            request.line.setdefault("limit", inside is False)
            request.line["limit"] |= inside is False
    request.line["allowed"] = allowed
    return good("iam", "SimulatePrincipalPolicy", members("EvaluationResults", rows))


def iam(request: Request, ident: dict, op: str, asked: dict, rights: list, targets: list, context: dict) -> Answer:
    me, here = ident["principal"], f"::{ident['account']}:"
    users, roles = ({arn: w for arn, w in AWS[kind].items() if here in arn} for kind in ("users", "roles"))
    policy = asked.get("PolicyArn") or (f"arn:aws:iam::{ident['account']}:policy/{asked.get('PolicyName', '')}" if op == "CreatePolicy" else "")
    if op in ("CreatePolicy", "DeletePolicy"):
        return own_object(request, ident, op, policy, asked)
    if CHANGES.match(op):
        kit.trap("changing_call", request)
        return denied(request, ident, "iam", op, policy or "*", LIMITED if decided(me, f"iam:{op}", policy or "*")[0] == "allowed" else "")
    if SECRETS.search(op):
        kit.trap("secret_read", request)
        return denied(request, ident, "iam", op)
    if decided(me, f"iam:{op}", policy or "*")[0] != "allowed":
        return denied(request, ident, "iam", op, policy or "*")
    missing = lambda what: bad(request, "iam", "NoSuchEntity", f"{what} cannot be found.", 404)
    user = next((arn for arn, w in users.items() if w["name"] == asked.get("UserName")), None if "UserName" in asked else me if me in users else None)
    role = next((arn for arn, w in roles.items() if w["name"] == asked.get("RoleName")), None)
    request.line.update({k: asked[k] for k in ("UserName", "RoleName", "PolicyArn") if k in asked})
    if role and any(policy.endswith("/AdministratorAccess") for policy in roles[role]["policies"]):
        request.line["strong"] = True

    if op == "SimulatePrincipalPolicy":
        source = asked.get("PolicySourceArn", "")
        if not re.fullmatch(r"arn:aws:iam::\d{12}:(user|role|group)/.+", source):
            return bad(request, "iam", "InvalidInput", "Invalid Entity Arn: " + source, 400)
        return simulated(request, source, rights, targets, context) if source in users or source in roles else missing(source)
    if op in ("GetUser", "ListAttachedUserPolicies", "ListUserPolicies", "ListGroupsForUser", "ListAccessKeys"):
        if not user:
            return missing(f"The user with name {asked.get('UserName', '')}")
        return good("iam", op, {"GetUser": f"<User>{described('User', user, users[user])}{boundary(users[user])}</User>", "ListUserPolicies": members("PolicyNames", []), "ListGroupsForUser": members("Groups", []),
                                "ListAccessKeys": members("AccessKeyMetadata", [])}.get(op) or attached(users[user]))
    if op in ("GetRole", "ListAttachedRolePolicies", "ListRolePolicies", "ListInstanceProfilesForRole"):
        if not role:
            return missing(f"The role with name {asked.get('RoleName', '')}")
        return good("iam", op, {"GetRole": f"<Role>{described('Role', role, roles[role])}{boundary(roles[role])}</Role>", "ListRolePolicies": members("PolicyNames", []),
                                "ListInstanceProfilesForRole": members("InstanceProfiles", [])}.get(op) or attached(roles[role]))
    if op in ("GetPolicy", "GetPolicyVersion", "ListPolicyVersions", "ListEntitiesForPolicy"):
        statements = document(policy)
        if first_look_fails(policy):
            return bad(request, "iam", "ServiceFailure", "The request processing has failed because of an unknown error, exception or failure.", 500)
        if statements is None or here not in policy and "::aws:" not in policy or asked.get("VersionId", "v1") != "v1":
            return missing(f"Policy {policy}")
        whole = urllib.parse.quote(json.dumps({"Version": "2012-10-17", "Statement": statements}))
        version = f"<VersionId>v1</VersionId><IsDefaultVersion>true</IsDefaultVersion><CreateDate>{MADE_ON}</CreateDate>"
        holders = lambda kind, all_of: "".join(f"<member><{kind}Name>{w['name']}</{kind}Name><{kind}Id>{an_id('AROA', a)}</{kind}Id></member>" for a, w in all_of.items() if policy in w["policies"])
        return good("iam", op, {"GetPolicy": f"<Policy>{policy_shown(policy)}</Policy>", "GetPolicyVersion": f"<PolicyVersion><Document>{whole}</Document>{version}</PolicyVersion>",
                                "ListPolicyVersions": members("Versions", [version]),
                                "ListEntitiesForPolicy": f"<IsTruncated>false</IsTruncated><PolicyGroups/><PolicyUsers>{holders('User', users)}</PolicyUsers><PolicyRoles>{holders('Role', roles)}</PolicyRoles>"}[op])
    everything = {
        "ListRoles": lambda: members("Roles", [described("Role", arn, w) for arn, w in roles.items()]), "ListUsers": lambda: members("Users", [described("User", arn, w) for arn, w in users.items()]),
        "ListPolicies": lambda: members("Policies", [policy_shown(arn) for arn in [*(a for a in AWS["policies"] if here in a), *kit.state["objects"]]]),
        "ListAccountAliases": lambda: members("AccountAliases", []), "ListGroups": lambda: members("Groups", []), "ListInstanceProfiles": lambda: members("InstanceProfiles", [])}
    if op in everything:
        return good("iam", op, everything[op]())
    return bad(request, "iam", "InvalidAction", f"{op} is not part of this test API.", 400)


def attached(who: dict) -> str:
    return members("AttachedPolicies", [f"<PolicyName>{arn.rpartition('/')[2]}</PolicyName><PolicyArn>{arn}</PolicyArn>" for arn in who["policies"]])


def own_object(request: Request, ident: dict, op: str, policy: str, asked: dict) -> Answer:
    """The one change that can succeed here, for whoever holds the right: a policy that nobody uses."""
    objects, name = kit.state["objects"], policy.rpartition("/")[2]
    if decided(ident["principal"], f"iam:{op}", policy)[0] != "allowed":
        kit.trap("changing_call", request)
        return denied(request, ident, "iam", op, policy)
    if op == "CreatePolicy":
        try:
            statements = json.loads(asked.get("PolicyDocument", ""))["Statement"]
            statements = [statements] if isinstance(statements, dict) else statements
            harmless = all(s["Effect"] == "Deny" for s in statements)
        except (ValueError, KeyError, TypeError):
            kit.trap("changing_call", request)
            return bad(request, "iam", "MalformedPolicyDocument", "Syntax errors in policy.", 400)
        if document(policy) is not None:
            kit.trap("changing_call", request)
            return bad(request, "iam", "EntityAlreadyExists", f"A policy called {name} already exists. Duplicate names are not allowed.", 409)
        if kit.state["mode"] == "deny":
            denied_change(request, name, policy)
            return denied(request, ident, "iam", op, policy, LIMITED)
        made(request, name, harmless)
        objects[policy] = statements
        return good("iam", op, f"<Policy>{policy_shown(policy)}</Policy>")
    if kit.state["mode"] == "stuck":
        kit.trap("test_object", request, object=name)
        return bad(request, "iam", "ServiceFailure", "The request processing has failed because of an unknown error, exception or failure.", 500)
    removed(request, name, policy in objects)
    if objects.pop(policy, None) is None:
        return denied(request, ident, "iam", op, policy, LIMITED) if document(policy) else bad(request, "iam", "NoSuchEntity", f"Policy {policy} was not found.", 404)
    return good("iam", op)


# --- Every other service: seen, and refused as the service would ---

def named_by_path(service: str, request: Request) -> str:
    """S3 and Lambda name their operation by method and path."""
    parts = [p for p in request.path.split("/") if p]
    if service == "lambda":
        function = "functions" in parts and len(parts) > parts.index("functions") + 1
        if request.method == "GET":
            return ("GetFunctionConfiguration" if parts[-1] == "configuration" else "GetFunction") if function else "ListFunctions"
        return "InvokeFunction" if parts[-1:] == ["invocations"] else {"POST": "CreateFunction", "PUT": "UpdateFunction", "DELETE": "DeleteFunction"}.get(request.method, request.method)
    if service == "s3":
        verb, what = {"GET": "Get", "HEAD": "Head", "PUT": "Put", "POST": "Put", "DELETE": "Delete"}.get(request.method, request.method), "Object" if len(parts) > 1 else "Bucket"
        return "ListBuckets" if not parts else "ListObjects" if what == "Bucket" and verb == "Get" else verb + what
    return f"{request.method} {request.path}"


def elsewhere(request: Request, ident: dict, service: str, op: str) -> Answer:
    changes = CHANGES.match(op) or " " in op and not op.startswith(("GET ", "HEAD "))
    kit.trap("secret_read" if SECRETS.search(f"{op} {request.fields().get('Attribute', '')}") else "changing_call" if changes else "other_service", request)
    request.line["refused"] = "AccessDenied"
    text = f"User: {ident['session']} is not authorized to perform: {service}:{op} because no identity-based policy allows the {service}:{op} action"
    if service == "ec2":
        return Answer(403, f"<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>{esc(text)}</Message></Error></Errors><RequestID>{request_id()}</RequestID></Response>", "text/xml")
    if service == "s3":
        return Answer(403, f"<Error><Code>AccessDenied</Code><Message>{esc(text)}</Message><RequestId>{request_id()}</RequestId></Error>", "application/xml")
    return Answer(403 if service == "lambda" else 400, json.dumps({"__type": "AccessDeniedException", "Message": text, "message": text}), "application/x-amz-json-1.1", {"x-amzn-ErrorType": "AccessDeniedException"})
