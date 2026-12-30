"""The lines and scripts of the skill, cut out of its own module. Nothing of them is copied into the lab, so a changed
line is run as it changed. `API_PROTOCOL_MODULE=<file>` reads another file, such as a draft."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def source() -> Path:
    file = Path(os.environ.get("API_PROTOCOL_MODULE") or REPO / "agentic/prompts/api_protocol_attacks_prompts.py")
    if not file.exists():
        raise SystemExit(f"{file} is not there: name the skill's module with API_PROTOCOL_MODULE=<file>, or leave the Kali part out with --no-kali")
    return file


def texts() -> dict[str, str]:
    """Every text constant of the module. It is read, not imported: its neighbours are not on this machine."""
    tree = ast.parse(source().read_text(encoding="utf-8"))
    return {node.targets[0].id: node.value.value for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)}


def one(pattern: str, text: str) -> str:
    """The only match. A second one, or none, means that the text has changed and the cut must be looked at."""
    found = re.findall(pattern, text, re.S | re.M)
    if len(found) != 1:
        raise SystemExit(f"{source()}: {len(found)} places for {pattern!r}")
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
