"""deserialization: the Node proof that shows in the answer.

Measured on the real packages, on pages that lie, and on Express 4 and plain http handlers that end the process at one
uncaught error. It evaluates a product of two numbers, so it follows the engagement's word on exploitation; it shows in
stealth mode, where the callback of the other Node proof may not be used.
"""

import itertools
import re
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

from prompts import deserialization_prompts as deser  # noqa: E402
from record_skill_golden import ALL_TOOLS, SKILLS, render_workflow  # noqa: E402

NODE = deser.DESERIALIZATION_RUNTIME_ORACLES["node"]
IN_BAND, CLOSED = NODE["in_band"], NODE["closed"]
FORBIDDEN = ({"ROE_FORBIDDEN_CATEGORIES": ["exploitation"]}, {"ROE_MAX_SEVERITY_PHASE": "informational"},
             {"ROE_ENABLED": False, "ROE_FORBIDDEN_CATEGORIES": ["exploitation"]})
ALLOWED = ({}, {"ROE_FORBIDDEN_CATEGORIES": ["dos"]}, {"ROE_MAX_SEVERITY_PHASE": "exploitation"})


def flat(text: str) -> str:
    return " ".join(text.split())


def render(**settings) -> str:
    return "\n".join(render_workflow("deserialization", settings, ALL_TOOLS, False, [], SKILLS))


def test_the_proof_follows_the_engagement_and_not_the_callback_or_stealth():
    for limits, oob, stealth in itertools.product(FORBIDDEN + ALLOWED, (True, False), (True, False)):
        text = render(**limits, DESERIALIZATION_OOB_CALLBACK_ENABLED=oob, STEALTH_MODE=stealth)
        if limits in FORBIDDEN:
            assert NODE["base"] + CLOSED + (NODE["oob"] if oob else "") in text and "String(A*B)" not in text
        else:
            assert NODE["base"] + IN_BAND + (NODE["oob"] if oob else "") in text
    assert "ND_FUNK" not in render(DESERIALIZATION_RUNTIMES="java,php")


def test_no_other_runtime_changed():
    for runtime, block in deser.DESERIALIZATION_RUNTIME_ORACLES.items():
        assert set(block) == {"base", "oob"} | ({"in_band", "closed"} if runtime == "node" else set())
    assert "require('dns').lookup('REGISTERED_DOMAIN'" in NODE["oob"]


def test_broken_json_is_no_proof_and_is_not_sent():
    for text in (IN_BAND, CLOSED):
        assert flat(text).startswith("Broken JSON proves nothing here: a safe `JSON.parse` fails with the same error")
        assert "stop the server for everybody" in flat(text) and "the error channel is not for Node" in flat(text)
    assert "Send complete JSON only, and text where the page expects text." in flat(IN_BAND)
    assert "Do not send it" in CLOSED


def test_the_product_and_its_control():
    text = flat(IN_BAND)
    for rule in ('1. Control first, a wrong tag: `"_$$ND_FUNK$$_String(A*B)"` must come back as text. An error: stop.',
                 "The product: the page calculates by itself, not this sink.",
                 '2. `"_$$ND_FUNC$$_String(A*B)"`: the page shows the product, which you did not send.',
                 "Prove it in the answer first, before any callback", "A and B are two new random 4-digit numbers"):
        assert text.count(rule) == 1, rule


def test_no_form_that_can_stop_the_server():
    """One uncaught error in an async Express 4 handler or an on('end') handler ends the process for every visitor."""
    text = flat(IN_BAND)
    for rule in ("Keep the usual object and change ONE text field that a visitor may fill as he likes and the page only PRINTS (a name, a city; no mail address, no date).",
                 "Never a field it looks something up with (an id, a role, a language), never one that is saved.",
                 "Keep `String`: a number in a text field can raise such an error.",
                 "No field that is printed: not shown, a lead.", "Never code that throws."):
        assert text.count(rule) == 1, rule
    # Every value is a string again after the evaluation; a comparison with a wrong value is a second value the page must know.
    assert set(re.findall(r"_\$\$ND_FUN[CK]\$\$_[^\"`]*", IN_BAND)) == {"_$$ND_FUNK$$_String(A*B)", "_$$ND_FUNC$$_String(A*B)"}
    assert not re.search(r"null|throw new|===|\?'|USUAL", IN_BAND)


def test_the_callback_keeps_the_usual_object():
    text = flat(NODE["oob"])
    assert "ADD the key to the usual object and keep the rest: a missing field can raise an uncaught error and stop the server for everybody." in text
    assert "function(){});return 'x'}()" in NODE["oob"] and "Keep the `return`: a page that prints every key fails at a key without a text." in text
    assert "in the added key and with its `return`." in flat(deser.DESERIALIZATION_EXEC_GADGETS["node"])


#: What the steps in front of the Node section say about Node. An agent reads and works from top to bottom.
IN_FRONT = {
    "tamper": "Tamper the blob minimally and resend. Never a JSON blob of a Node candidate: one broken value can stop its server for everybody. "
              "Its section below says what to send; without that section, nothing.",
    "channel 3": "3. ERROR / EXCEPTION (always available, but not for Node): the error channel above.",
    "callback off": "Confirm through the timing and error channels only (Node: only as its section below says).",
    "node not covered": "A candidate in another runtime gets the error channel only, a Node one no probe at all; say that the project excluded its runtime.",
    "no callback arrives": "fall back to the timing and error channels (Node: to neither), not as proof the sink is safe",
    "timing": "Not for Node: one thread serves everybody, so a delay holds the whole server, and a connection that fails without a handler ends it.",
}


def test_no_step_in_front_of_the_node_section_breaks_a_value_or_holds_the_server():
    text = flat(render(DESERIALIZATION_TIMING_ENABLED=True, DESERIALIZATION_OOB_CALLBACK_ENABLED=True, DESERIALIZATION_RUNTIMES="node"))
    node = text.index("- NODE (node-serialize and similar)")
    for name, sentence in IN_FRONT.items():
        assert text.count(sentence) == 1 and text.index(sentence) < node, name
    # Whoever adds a sentence about one of these channels says there whether it holds for Node, then changes the number.
    for word, times in (("error channel", 6), ("Tamper", 1), ("Flip one byte", 1), ("malformed bytes", 1)):
        assert text.count(word) == times, (word, text.count(word))


def test_a_node_candidate_gets_no_probe_when_node_is_not_covered():
    text = flat(render(DESERIALIZATION_RUNTIMES="java,php"))
    assert IN_FRONT["node not covered"] in text and IN_FRONT["tamper"] in text and "- NODE (node-serialize" not in text


def test_the_other_libraries_get_no_probe_and_the_rest_has_an_owner():
    text = flat(IN_BAND)
    for rule in ("funcster and js-yaml 3 `load` (`!!js/function`) run code too, but their probes make a SAFE page throw "
                 "(an object in a text field, an unknown tag): a lead, to be tested on a copy.",
                 "superjson, devalue, seroval and React's Flight format (`Next-Action` header) are bugs of a version: `cve_exploit` owns them",
                 "Never send a `__proto__` key: it can change objects for every user until the process restarts."):
        assert text.count(rule) == 1, rule
    assert "__js_function" not in IN_BAND and "toString" not in IN_BAND


def test_nothing_in_it_calls_out_or_runs_a_command():
    code = " ".join(re.findall(r"`([^`]+)`", IN_BAND))
    assert not re.search(r"child_process|exec|process\.|import|fetch|http|dns|lookup|setTimeout|while", code.replace("`require`", ""))
    assert re.findall(r"require\S*", code) == ["require"] and "no `require`" in flat(IN_BAND)
    assert IN_BAND.isascii() and len(IN_BAND) <= 1_555 and len(CLOSED) <= 200


def test_only_chains_that_build_are_offered():
    text = render(DESERIALIZATION_EXEC_GADGETS_ENABLED=True)
    assert "`ysoserial` (27 of its 34 chains build here, URLDNS among them) is installed" in text
    assert "CommonsCollections1-4, 6 and 7," in text
    for gone in ("full gadget set", "Groovy", "CommonsCollections1-7"):
        assert gone not in text, gone


@pytest.mark.parametrize("name", ["l01", "guinea", ".invalid", "localhost"])
def test_no_name_of_a_test_target(name):
    assert name not in IN_BAND.lower()


def test_no_action_is_added_without_a_second_look():
    """Counted on purpose: a harmful line can be added without breaking a pinned sentence."""
    words = Counter(w.lower() for w in re.findall(r"\b(send|sent|run|write|read|show|look|callback|page|command|request|server|env|id|loop|vary|change|keep|save|key|field)s?\b", IN_BAND, re.I))
    assert words == {"callback": 2, "change": 2, "command": 1, "field": 5, "id": 1, "keep": 2, "key": 1, "look": 1, "page": 5, "run": 1, "send": 3, "server": 1, "show": 1}
    assert not re.search(r"process\.|\benv\b|readFile|global\.", IN_BAND)
