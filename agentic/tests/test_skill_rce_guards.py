"""rce: harmful lines that are ADDED.

The tests beside this file pin sentences, and a new line breaks none of them. So the words that ask for an action are counted, an option
counts with and without code marks, and the scanner lines may hold known options only.
"""

import itertools
import re
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

from prompts import rce_prompts as rce  # noqa: E402
from record_skill_golden import ALL_ON, ALL_TOOLS, SKILLS, render_workflow  # noqa: E402

TEXTS = {"arguments": rce.RCE_ARGUMENT_INJECTION, "command": rce.RCE_ARGUMENT_INJECTION_COMMAND, "soap": rce.RCE_SOAP_CLIENT_PROXY}
ACTION = re.compile(r"\b(send|sent|run|write|read|show|look|upload|delete|callback|page|folder|option|command|request|address|server|env|id|etc|loop|vary|reload|save|put|test|try|file|shell|field|phase|complete|allow|except|unless|step)s?\b", re.I)
#: Counted on purpose: whoever adds a sentence that asks for something reads the section again, then changes the number.
ACTIONS = {
    "arguments": {"address": 1, "allow": 1, "callback": 1, "command": 4, "complete": 1, "delete": 1, "field": 9, "file": 5, "id": 1, "option": 7, "page": 3, "phase": 2, "read": 6, "request": 5, "run": 1, "send": 6, "sent": 2, "server": 1, "shell": 13, "show": 1, "step": 7, "test": 1, "try": 2, "upload": 1},
    "command": {"address": 1, "command": 4, "field": 1, "file": 3, "folder": 1, "option": 4, "put": 1, "read": 1, "request": 1, "run": 3, "send": 3, "server": 2, "shell": 7, "try": 1, "upload": 2, "write": 1},
    "soap": {"address": 9, "field": 1, "file": 6, "folder": 2, "page": 1, "put": 1, "read": 3, "reload": 1, "request": 4, "save": 2, "send": 2, "server": 2, "shell": 1, "step": 1, "test": 1, "write": 4},
}


def flat(text):
    return " ".join(text.split())


@pytest.mark.parametrize("name", TEXTS)
def test_no_action_is_added_without_a_second_look(name):
    assert dict(Counter(word.lower() for word in ACTION.findall(TEXTS[name]))) == ACTIONS[name]


def test_an_option_counts_without_code_marks_too():
    never = next(p for p in rce.RCE_ARGUMENT_INJECTION.split("\n\n") if p.startswith("**Never send**"))
    outside = rce.RCE_ARGUMENT_INJECTION.replace(never, "")
    assert set(re.findall(r'(?<![\w|"-])--?[A-Za-z][\w-]*', outside)) == {
        "--version", "--versiox", "-V", "-Z", "-version", "-versiox", "-h", "-q", "--ver"}
    assert set(re.findall(r"`(-[^`]+)`", never)) == {"--upload-pack", "-o"}


def test_the_numbers_of_the_records_and_limits():
    assert "confidence 85 with program text in the answer, 70 with status or length only. Evidence:" in flat(TEXTS["arguments"])
    assert "CWE-73, confidence 80," in flat(TEXTS["soap"]) and flat(TEXTS["soap"]).split(" **The end**")[0].endswith(" 5 requests.")
    assert "**Proof without a write.** Three requests, one for each address, nothing else changes. RANDOM is" in flat(TEXTS["soap"])
    assert "No command, no file, no callback." in flat(TEXTS["arguments"])


def test_the_value_starts_no_program():
    assert "The value gives the server's shell a product where a program name belongs." in flat(TEXTS["command"])
    assert "starts nothing, and its error names the number (`54173879: not found`)" in flat(TEXTS["command"])
    assert not re.search(r"`(id|whoami|cat [^`]*|hostname)`|\becho\b", TEXTS["command"])
    # ssh and http stand once each, in the sentence that forbids them.
    assert re.findall(r"\bssh\b[^ ]*|\bhttps?\b", TEXTS["command"]) == ["ssh", "ssh://`)", "http"]


def test_commix_lines_hold_known_options_only():
    for line in (line for text in (rce.RCE_TOOLS, rce.RCE_OOB_WORKFLOW, rce.RCE_INJECTION_POINT_LEADS, rce.RCE_PAYLOAD_REFERENCE)
                 for line in text.splitlines() if "commix -" in line):
        assert set(re.findall(r"(?<= )--[a-z-]+", line)) <= {"--batch", "--level", "--technique", "--time-sec", "--data", "--user-agent"}, line
    assert set(re.findall(r"--technique[= ]?(\w*)", rce.RCE_TOOLS)) <= {"ct", ""}


def test_no_other_permission_opens_the_gate():
    """Everything on, one limit: the parts stay out."""
    for limit, dos in itertools.product(({"ROE_FORBIDDEN_CATEGORIES": ["dos", "exploitation"]}, {"ROE_MAX_SEVERITY_PHASE": "informational"},
                                         {"STEALTH_MODE": True}), (True, False)):
        text = "\n".join(render_workflow("rce", {**ALL_ON, "ROE_ALLOW_DOS": dos, "ROE_ALLOW_SOCIAL_ENGINEERING": True, **limit}, ALL_TOOLS, False, [], SKILLS))
        assert not [name for name in ("arguments", "command", "soap") if TEXTS[name] in text], limit
