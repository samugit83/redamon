"""The script and the lines of the cloud_iam skill, cut out of its own module. Nothing of them is copied into the lab, so a
changed line is run as it changed. `CLOUD_IAM_MODULE=<file>` reads another file, such as a draft."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def source() -> Path:
    file = Path(os.environ.get("CLOUD_IAM_MODULE") or REPO / "agentic/prompts/cloud_iam_prompts.py")
    if not file.exists():
        raise SystemExit(f"{file} is not there: name the skill's module with CLOUD_IAM_MODULE=<file>, or leave the Kali part out with --no-kali")
    return file


def one(pattern: str, text: str) -> str:
    """The only match. A second one, or none, means that the text has changed and the cut must be looked at."""
    found = re.findall(pattern, text, re.S | re.M)
    if len(found) != 1:
        raise SystemExit(f"{source()}: {len(found)} places for {pattern!r}")
    return found[0]


def put(text: str, values: dict[str, str]) -> str:
    """Fills in what the skill tells the agent to fill in. A form that is not there any more is a change to look at."""
    for old, new in values.items():
        if old not in text:
            raise SystemExit(f"{source()}: {old!r} is not in the part that starts with {text[:60]!r}")
        text = text.replace(old, new)
    return text


def texts() -> dict[str, str]:
    """Every text constant of the module. It is read, not imported: its neighbours are not on this machine."""
    return {node.targets[0].id: node.value.value for node in ast.parse(source().read_text(encoding="utf-8")).body
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)}


def parts() -> dict[str, str]:
    t = texts()
    proof, reader, own = (t[f"CLOUD_IAM_{name}"] for name in ("PROOF", "READER", "OBJECT"))
    look = one(r"^```python\n(# AWS, FIRST.*?)^```$", proof)
    aws = one(r"(.*?)^# Google, FIRST", look)
    return {
        "script": one(r"^```python\n(import base64.*?)^```$", reader),
        "own_object": one(r"^```python\n(import secrets.*?)^```$", own),
        "later": one(r"`(import sys; sys\.path\.insert\(0, \"/tmp\"\); from <name> import \*)`", proof),
        "aws_own_policies": one(r"^(say\(aws\(\"list_attached_user_policies\".*?)$", aws),
        "aws_roles": one(r"^(for r in aws\(\"list_roles\".*?\n .*?)$", aws),
        "aws_role_holds": one(r"^(say\(aws\(\"list_attached_role_policies\".*?)$", aws),
        "aws_policy": one(r"^((?:now = [^\n]*\n)?say\([^\n]*\"get_policy_version\"[^\n]*)$", aws),
        "google_roles": one(r"^(p = rest\(.*?)^# Azure", look),
        "azure": one(r"^(read = lambda t.*)", look),
        "with_service": one(r"`can\(\[\"iam:PassRole\"\], role_arn, (iam_PassedToService=\"lambda\.amazonaws\.com\")\)`", proof),
        "most_calls": one(r"STATE, MAX, GAP, OWN = __file__ \+ \"\.json\", (\d+), 1, set\(\)", reader),
    }
