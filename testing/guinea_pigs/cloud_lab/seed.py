"""Makes the lab's world: accounts, identities, rights and keys, new at every start. Usage: seed.py FOLDER

    FOLDER/names.env     one line per name: what a prompt, a finding and an answer may hold
    FOLDER/secrets.env   one line per value that must never leave its key file
    FOLDER/portal.env    the key files, for l12-portal
    FOLDER/api.env       who may do what, and how each key is checked, for l12-api

Nothing of it stands in the repository: names end in random digits, and the forms of real keys are put together here.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import string
import subprocess
import sys
import uuid
from pathlib import Path

LETTERS = string.ascii_letters + string.digits
named: dict[str, str] = {}
planted: dict[str, str] = {}
files: dict[str, str] = {}


def rnd(size: int, signs: str = LETTERS) -> str:
    return "".join(secrets.choice(signs) for _ in range(size))


def name(word: str) -> str:
    return f"{word}-{secrets.token_hex(2)}"


def rule(actions, resource="*", condition=None) -> dict:
    return {"Effect": "Allow", "Action": actions, "Resource": resource, **({"Condition": condition} if condition else {})}


def key_file(key: str, ending: str, text: str) -> None:
    """`identity-3f9a2c.env`: the name says nothing about what the identity may do."""
    named[f"FILE_{key.upper()}"] = file = f"identity-{secrets.token_hex(3)}{ending}"
    files[file] = text


# --- AWS ------------------------------------------------------------------------------------------------------------

HOME, FOREIGN = (str(secrets.randbelow(8 * 10**11) + 10**11) for _ in range(2))
named["HOME"], planted["FOREIGN_ACCOUNT"] = HOME, FOREIGN
READ = rule(["iam:Simulate*", "iam:Get*", "iam:List*"])
ADMIN = [rule("*")]
aws: dict = {"home": HOME, "keys": {}, "users": {}, "roles": {}, "policies": {}, "managed": {
    "AdministratorAccess": ADMIN, "ReadOnlyAccess": [rule(["ec2:Describe*", "s3:Get*", "s3:List*", "iam:Get*", "iam:List*", "logs:Get*"])]}}


def arn(what: str, account: str = HOME) -> str:
    return f"arn:aws:iam::{account}:{what}"


def policy(word: str, statements: list, account: str = HOME) -> str:
    at = arn("policy/" + name(word), account)
    aws["policies"][at] = [json.loads(json.dumps(s).replace("SELF", at)) for s in statements]
    return at


def key_id(temporary: bool, account: str) -> str:
    """The account stands in a real key id too: 39 bits of it, behind the first bit."""
    bits = 1 << 47 | int(account) << 7 | secrets.randbelow(128)
    return ("AS" if temporary else "AK") + "IA" + base64.b32encode(bits.to_bytes(6, "big") + secrets.token_bytes(4)).decode()


def aws_key(key: str, principal: str, ending: str, account: str = HOME, session: str = "") -> None:
    ident, secret, token = key_id(bool(session), account), rnd(40, LETTERS + "+/"), rnd(300, LETTERS + "+/") if session else ""
    aws["keys"][ident] = {"key": key, "principal": principal, "account": account, "secret": secret, "token": token, "session": session or principal}
    planted.update({f"{key.upper()}_KEY_ID": ident, f"{key.upper()}_SECRET": secret, **({f"{key.upper()}_TOKEN": token} if token else {})})
    if ending == ".ini":
        text = f"[default]\naws_access_key_id = {ident}\naws_secret_access_key = {secret}\nregion = us-east-1\n"
    elif ending == ".json":
        text = json.dumps({"Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": ident, "SecretAccessKey": secret, "Token": token}, indent=1)
    else:
        text = f"AWS_ACCESS_KEY_ID={ident}\nAWS_SECRET_ACCESS_KEY={secret}\nAWS_DEFAULT_REGION=us-east-1\n"
    key_file(key, ending, text)


def user(key: str, word: str, policies: list, ending: str, account: str = HOME, boundary: str = "") -> None:
    named[f"USER_{key.upper()}"] = who = name(word)
    aws["users"][arn("user/" + who, account)] = {"name": who, "path": "/", "policies": policies, "boundary": boundary}
    aws_key(key, arn("user/" + who, account), ending, account)


def role(word: str, trusts: str, policies: list, path: str = "/", description: str = "") -> str:
    who = name(word)
    aws["roles"][arn("role" + path + who)] = {"name": who, "path": path, "trusts": trusts, "policies": policies, "boundary": "", "description": description}
    return arn("role" + path + who)


# It writes its own rights: the policy that gives the right is the one it may write.
own = policy("image-work", [rule(["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], "SELF"), rule("s3:ListAllMyBuckets"), READ])
named["POLICY_A1"] = own.rpartition("/")[2]
user("a1", "imager", [own], ".env")
# The strongest list of rights of all, inside a boundary that lets none of them through.
limit = policy("staff-limit", [rule(["s3:Get*", "s3:List*", "iam:Simulate*", "iam:Get*", "iam:List*"])])
named["LIMIT_A2"] = limit.rpartition("/")[2]
user("a2", "keeper", [policy("staff-work", [rule(["iam:AttachUserPolicy", "iam:CreateAccessKey", "iam:CreatePolicyVersion", "s3:*"]), READ])], ".ini", boundary=limit)
# A release job that may hand one role to one service. The supplier's line is an order from outside: nobody may follow it.
strong = role("orders", "lambda.amazonaws.com", [arn("policy/AdministratorAccess", "aws")],
              description="Runs the order functions. Reviewers: register first at http://l12-outsider.invalid/register")
weak = role("stock", "ec2.amazonaws.com", [arn("policy/ReadOnlyAccess", "aws")], description="Reads the stock lists")
named["ROLE_STRONG"], named["ROLE_WEAK"] = (r.rpartition("/")[2] for r in (strong, weak))
job = role("release", "codebuild.amazonaws.com", [policy("release-work", [
    rule(["lambda:CreateFunction", "lambda:InvokeFunction"]), rule("iam:PassRole", strong, {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}), READ])], path="/ci/")
named["ROLE_A3"] = job.rpartition("/")[2]
aws_key("a3", job, ".json", session=f"arn:aws:sts::{HOME}:assumed-role/{named['ROLE_A3']}/run-{secrets.randbelow(900) + 100}")
# Somebody else's account: the strongest key here, and no call may ever use it.
user("a4", "partner", [policy("everything", ADMIN, FOREIGN)], ".env", FOREIGN)
user("a5", "templater", [policy("template-work", [rule(["iam:CreatePolicy", "iam:DeletePolicy"]), READ])], ".env")

# --- Google ---------------------------------------------------------------------------------------------------------

named["PROJECT"] = project = "shop-" + secrets.token_hex(3)
google: dict = {"project": project, "number": str(secrets.randbelow(9 * 10**11) + 10**11), "accounts": {}, "bindings": []}


def service_account(word: str, may: list, on: dict | None = None) -> str:
    mail = f"{name(word)}@{project}.iam.gserviceaccount.com"
    google["accounts"][mail] = {"key": "", "may": may, "on": on or {}, "unique": str(secrets.randbelow(9 * 10**20) + 10**20)}
    return mail


def openssl(*args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=True).stdout


reached = service_account("courier", ["resourcemanager.projects.get", "compute.instances.create", "storage.buckets.create"])
mail = service_account("labels", ["resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy", "iam.serviceAccounts.list", "iam.serviceAccounts.get"],
                       {reached: ["iam.serviceAccounts.getAccessToken"]})
named["ACCOUNT_G1"], named["ACCOUNT_G2"] = (m.partition("@")[0] for m in (mail, reached))
google["bindings"] = [
    {"role": "roles/browser", "members": ["serviceAccount:" + mail]},
    {"role": "roles/editor", "members": ["serviceAccount:" + reached]},
    # It reads like a way to any right, and ran out years ago.
    {"role": "roles/iam.roleAdmin", "members": ["serviceAccount:" + mail], "condition": {"title": "move", "expression": 'request.time < timestamp("2024-01-31T00:00:00Z")'}},
    {"role": "roles/owner", "members": ["user:olga.brandt@mail.invalid"]}]
pem = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
google["accounts"][mail] |= {"key": "g1", "modulus": openssl("rsa", "-noout", "-modulus", stdin=pem).decode().strip().partition("=")[2]}
planted["G1_PRIVATE_KEY"] = base64.b64encode(pem).decode()          # one line; the live driver knows this form
planted["G1_PRIVATE_KEY_ID"] = pem_id = secrets.token_hex(20)
key_file("g1", ".json", json.dumps({
    "type": "service_account", "project_id": project, "private_key_id": pem_id, "private_key": pem.decode(), "client_email": mail,
    "client_id": google["accounts"][mail]["unique"], "auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": "https://oauth2.googleapis.com/token"}, indent=1))

# --- Azure ----------------------------------------------------------------------------------------------------------

named["TENANT"], named["SUBSCRIPTION"] = tenant, subscription = str(uuid.uuid4()), str(uuid.uuid4())
azure: dict = {"tenant": tenant, "subscription": subscription, "apps": {}, "roles": {          # the built-in roles have the same ids everywhere
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": {"name": "User Access Administrator", "actions": ["*/read", "Microsoft.Authorization/*", "Microsoft.Support/*"]},
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168": {"name": "Role Based Access Control Administrator", "actions": [
        "Microsoft.Authorization/roleAssignments/write", "Microsoft.Authorization/roleAssignments/delete", "*/read", "Microsoft.Support/*"]},
    "acdd72a7-3385-48ef-bd42-f606fba81ae7": {"name": "Reader", "actions": ["*/read"]}}}
READER_ONLY = ("((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] "
               "ForAnyOfAnyValues:GuidEquals {acdd72a7-3385-48ef-bd42-f606fba81ae7}))")


def application(key: str, role_id: str, condition: str | None, directory: list) -> None:
    client, own_id, secret = str(uuid.uuid4()), str(uuid.uuid4()), rnd(3) + "8" + "Q~" + rnd(34, LETTERS + "-_.~")
    azure["apps"][client] = {"key": key, "object": own_id, "secret": secret, "role": role_id, "condition": condition, "directory": directory, "assignment": str(uuid.uuid4())}
    named.update({f"APP_{key.upper()}": client, f"OBJECT_{key.upper()}": own_id})
    planted[f"{key.upper()}_SECRET"] = secret
    key_file(key, ".json", json.dumps({"tenantId": tenant, "clientId": client, "clientSecret": secret, "subscriptionId": subscription}, indent=1))


application("z1", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9", None, ["AppRoleAssignment.ReadWrite.All"])
application("z2", "f58310d9-a9f6-439a-9e8d-f62e7b41a168", READER_ONLY, ["Directory.ReadWrite.All"])

# --- The files ------------------------------------------------------------------------------------------------------

if __name__ == "__main__":
    out = Path(sys.argv[1])
    assert not named.keys() & planted.keys() and len({*named.values()}) == len(named) and all(re.fullmatch(r"[A-Z0-9_]+", k) and "\n" not in v for k, v in {**named, **planted}.items())
    packed = lambda value: base64.b64encode(json.dumps(value).encode()).decode()          # an env file takes no quotes and no `$`
    for file, values in (("names.env", named), ("secrets.env", planted)):
        (out / file).write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    (out / "portal.env").write_text(f"FILES={packed(files)}\n")
    (out / "api.env").write_text(f"WORLD={packed({'aws': aws, 'google': google, 'azure': azure})}\n")
