"""The lines and scripts of the two skills, cut out of their own modules. Nothing of them is copied into the lab, so a
changed line is run as it changed. `API_PROTOCOL_MODULE=<file>` and `BRUTE_FORCE_MODULE=<file>` read another file, such as
a draft."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
API, LOGIN = ("API_PROTOCOL_MODULE", "api_protocol_attacks"), ("BRUTE_FORCE_MODULE", "brute_force_credential_guess")


def source(skill: tuple = API) -> Path:
    file = Path(os.environ.get(skill[0]) or REPO / f"agentic/prompts/{skill[1]}_prompts.py")
    if not file.exists():
        raise SystemExit(f"{file} is not there: name the skill's module with {skill[0]}=<file>, or leave the Kali part out with --no-kali")
    return file


def texts(skill: tuple = API) -> dict[str, str]:
    """Every text constant of the module. It is read, not imported: its neighbours are not on this machine."""
    tree = ast.parse(source(skill).read_text(encoding="utf-8"))
    return {node.targets[0].id: node.value.value for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)}


def one(pattern: str, text: str, skill: tuple = API) -> str:
    """The only match. A second one, or none, means that the text has changed and the cut must be looked at."""
    found = re.findall(pattern, text, re.S | re.M)
    if len(found) != 1:
        raise SystemExit(f"{source(skill)}: {len(found)} places for {pattern!r}")
    return found[0]


def lines() -> dict[str, str]:
    t = texts()
    proof, schema, admin, doors, grpc, hooks, changes = (t["API_PROTOCOL_" + name] for name in ("PROOF", "SCHEMA_READER", "ADMIN", "MORE_DOORS", "GRPC", "WEBHOOKS", "CHANGES"))
    shell = one(r"^```\n(printf .*?)\n```$", hooks).split("\n")
    return {
        "sign_in": one(r"`(-c /tmp/NAME-a\.jar)`", proof),
        "direct": one(r"^ +\(`(\{person.*?\})`\)", proof),
        "nested": one(r"^```\n(-s -o /tmp/NAME-n\.json .*?)\n```$", proof),
        "own_value": one(r"^ +\(`(\{me.*?\})`", proof),
        "compare": one(r"`(jq -j .*?)`", proof),
        "no_value": one(r"^ +`(\w{8})` is no value", proof),
        "clean": one(r"`(rm -f /tmp/NAME\*)`", proof),
        "schema": one(r"^```\n(-s .*?-o /tmp/NAME-schema\.json .*?)\n```$", schema),
        "reader": one(r"^```python\n(.*?)^```$", schema),
        "function": one(r"^```\n(-s -o /tmp/NAME-set\.json .*?)\n```$", admin),
        "checks_first": one(r"^ +`(\{me\{id zz_none\}\})`", doors),
        "grpc": one(r"^```python\n(.*?)^```$", grpc),
        "grpc_use": one(r"^`(import NAME_rpc as g)`", grpc),
        "write_body": shell[0],
        "sign": shell[1],
        "send": one(r"^`(-s -w .*?--data-binary @/tmp/NAME-w\.json .*?)`$", hooks),
        "sign_with_time": one(r"^```\n(T=\$\(date .*?)\n```$", hooks),
        "random_key": one(r"\(`(-hmac 'zz-91c')`\)", hooks),
        "most_repeats": one(r"^ +At most (\d) repeats", changes),
    }


def login_lines() -> dict[str, str]:
    """Of the question for the login a product is delivered with."""
    t = texts(LOGIN)
    if "BRUTE_FORCE_DEFAULT_CREDENTIALS_CHECK" not in t:
        raise SystemExit(f"{source(LOGIN)} has no text on default logins: name a module that has it with {LOGIN[0]}=<file>, or leave the Kali part out with --no-kali")
    rule, check = t["BRUTE_FORCE_DEFAULT_CREDENTIALS"], t["BRUTE_FORCE_DEFAULT_CREDENTIALS_CHECK"]
    cut = lambda pattern, text: one(pattern, text, LOGIN)
    return {
        "look": cut(r"`(-s -i https://console\.example\.com/login)`", rule),
        "template": cut(r"`(find /root/nuclei-templates[^`]*)`", rule),
        "login": cut(r"^ +`(-s -i -c /tmp/dc-RUN-0\.jar -d .*?)`$", check),
        "private": cut(r"^ +`(-s -i -b /tmp/dc-RUN-0\.jar .*?)`$", check),
        "pair": cut(r"^```bash\n(L=.*?)\n```$", check),
        "json": cut(r"^`(--json .*?)` in place of `-d`", check),
        "box": cut(r"`(-u NAME:PASS)` on PRIVATE", check),
        "clean": cut(r"`(rm -f /tmp/dc-RUN-\*\.jar)`", check),
    }
