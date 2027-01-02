"""The focused skills stay on what the user names (prompts.base.FOCUSED_SKILLS).

Live runs of account_takeover and federated_identity found the right bugs and broke the request
budget: the informational guidance told them to sweep every port and to do "normal web recon", and
Deep Think, which runs at each phase transition, asked for ALL attack vectors. For the focused
skills the host sweep is left out and one block says what they do instead: in every phase, in Deep
Think and for fireteam members. Every other path keeps its prompt byte for byte.

The prompts are read where the model gets them: from the real think_node and from the real builder
of a member's prompt. Only the model call is replaced.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import test_tradecraft_library_now_prompt as real  # noqa: E402
from prompts import FOCUSED_SKILLS, build_attack_path_behavior, build_focus_rules, build_informational_guidance  # noqa: E402
from prompts.tool_registry import TOOL_REGISTRY  # noqa: E402
from state import KNOWN_ATTACK_PATHS, format_chain_context  # noqa: E402
from test_tradecraft_hints import state  # noqa: E402

FOCUSED = {"federated_identity", "account_takeover", "business_logic", "race_condition", "llm_application_attack", "api_protocol_attacks", "web_cache_poisoning", "cloud_iam", "parser_differential", "client_side_dom", "cross_origin_attacks"}
PHASES = ("informational", "exploitation", "post_exploitation")
OTHERS = (*sorted(KNOWN_ATTACK_PATHS - FOCUSED), "web-unclassified", "account_takeover-unclassified", "user_skill:abc",
          "user_skill:account_takeover", "")
#: Not an id: a near miss of one must not get the block.
NO_ID = ("account_takeover ", " account_takeover", "Account_Takeover", "account_takeover\n", "account-takeover", "no_such_skill", None)

#: The informational guidance as every path had it before the focused skills existed.
OLD_GUIDANCE = (4662, "79db941305f81b7a9d59b650c80d566dd68e18b475ea8132603c1589301114f5")
HOST_CHECK = "### Host surface check (once, graph-gated)"
HEADING = "## Stay with what "

#: What each point of the block says, word for word: {who} names the work, {question} is what it asks.
POINTS = {
    "heading": "## Stay with what {who} names\n\n",
    "wins over": "These rules win over general advice to look wider or test more. ",
    "never weaker": "Stricter limits win over them: the Rules of Engagement, stealth mode, the skill's own.\n",
    "what": "- Work on the pages, accounts and objects {who} names (only a host: what its start page links to). ",
    "where from": "Graph first, then the links, forms and scripts of these pages. ",
    # A check that changes something reads the page before, after and once more when it is put back.
    "each page once": "Read page by page with curl or a script, each once, and again only to see a state you changed or "
                      "when a check needs its control. ",
    # By name: a run that read "no crawler" started katana all the same, 40 requests for a task about two pages.
    "no search": "No execute_katana, execute_httpx, execute_ffuf, execute_arjun, execute_gau, execute_naabu, execute_nmap "
                 "or other crawler, port sweep, path or parameter search or guessed address, unless {who} asks for it.\n",
    # A narrow question was answered after 490 s, then the skill's other checks ran for 500 s more.
    "only what answers": '- Run only the skill\'s checks that answer {question}; an open one ("test the sign-in") gets all. ',
    "no wider plan": "No plan, hypothesis or fireteam task adds more.\n",
    "one sign-in": "- One sign-in per account and state: the first script saves the session in a file, later scripts of any tool "
                   "load it. ",
    "sign in again": "Sign in again only when it is gone or a check needs a new one. ",
    "the file in a team": "{file}\n",
    "control": "- Every named thing gets its answer AND its control, ",
    "closed": "then it is closed: no second proof in any tool, except a repeat the skill asks for. ",
    "the rest": 'The rest is one line: "not asked, not tested".\n',
    "record": "- All answered? Record each flaw once, as the skill says, on the page that shows it, clean up, "
              'action="complete". ',
    "stop": 'No check "to be sure".\n',
    "off or forbidden": '- {Who} asks ONLY for something switched off or forbidden? Say so at once: its name, "not tested". '
                        "Open no page, complete.\n",
    "nothing private": "- No password, code, session or private value in a finding or the final answer.",
}
SOLO = {"who": "the user", "Who": "The user", "question": "the user's question", "file": "A fireteam task gets its path."}
MEMBER = {"who": "your mission", "Who": "Your mission", "question": "your mission",
          "file": "Keep a session file your mission names."}


def text_for(words) -> str:
    return "".join(POINTS.values()).format(**words)


def run_settings(**extra):
    """Every built-in skill on: the block may depend on the active path, never on what else is enabled."""
    out = real.settings(**extra)
    out["ATTACK_SKILL_CONFIG"]["builtIn"] = dict.fromkeys(out["ATTACK_SKILL_CONFIG"]["builtIn"], True)
    return out


def think(path, phase, **extra) -> str:
    """The system and the user message of one real think."""
    messages, _, _ = real.think(state(attack_path_type=path, current_phase=phase), cat=None, run_settings=run_settings(**extra))
    return real.all_text(messages)


def deep_think(path, phase) -> str:
    """The Deep Think prompt that a transition into ``phase`` sends."""
    calls = []
    real.run([state(attack_path_type=path, current_phase=phase, _just_transitioned_to=phase)], cat=None,
             run_settings=run_settings(), calls=calls)
    prompts = [text for text in map(real.all_text, calls) if "senior penetration testing strategist" in text]
    assert len(prompts) == 1, f"{len(prompts)} Deep Think calls"
    return prompts[0]


def member(path, phase, **over) -> str:
    """The prompt of a fireteam member that the parent deployed with ``path`` active."""
    node = importlib.import_module("orchestrator_helpers.nodes.fireteam_member_think_node")
    st = {"current_phase": phase, "task": "check the sign-in", "attack_path_type": path, "tools": [], "max_iterations": 5, **over}
    return real.think(state(), cat=None, run_settings=run_settings(), before=lambda: node._build_member_prompt(st))[2]


def between(text, start, end) -> str:
    assert text.count(start) == 1, f"{text.count(start)} times {start!r}"
    rest = text[text.index(start) + len(start):]
    return rest[:rest.index(end)]


def phase_slot(text, phase) -> str:
    """What stands between the current phase and the tools: the place of the guidance and the block."""
    return between(text, f"## Current Phase: {phase}\n\n", "\n\n## Available Tools")


class TheText(unittest.TestCase):
    def test_the_focused_skills(self):
        """A skill that must find its own target on the host stays out."""
        self.assertEqual(FOCUSED_SKILLS, FOCUSED)
        self.assertLessEqual(FOCUSED_SKILLS, KNOWN_ATTACK_PATHS)
        for skill in ("template_injection", "orm_nosql_injection", "supply_chain_cicd", "cve_exploit", "access_control"):
            self.assertNotIn(skill, FOCUSED_SKILLS)

    def test_the_block_says_exactly_this(self):
        """Word for word, so a lost point and an added exception both show."""
        for skill in sorted(FOCUSED):
            with self.subTest(skill):
                self.assertEqual(build_focus_rules(skill).strip(), text_for(SOLO))
                self.assertEqual(build_focus_rules(skill, member=True).strip(), text_for(MEMBER))

    def test_a_member_reads_of_its_mission_and_never_of_a_user_it_cannot_see(self):
        self.assertNotIn("the user", text_for(MEMBER).lower())
        self.assertNotIn("your mission", text_for(SOLO).lower())
        self.assertNotIn("ask_user", text_for(MEMBER) + text_for(SOLO))

    def test_it_stays_short(self):
        for words in (SOLO, MEMBER):
            self.assertLessEqual(len(text_for(words)), 1_600)

    def test_it_names_tools_that_exist(self):
        """The names are a prohibition, so a tool the project does not allow may stand there; a misspelt one forbids nothing."""
        named = {name for words in (SOLO, MEMBER) for name in re.findall(r"\bexecute_\w+", text_for(words))}
        self.assertEqual(named, {f"execute_{tool}" for tool in ("katana", "httpx", "ffuf", "arjun", "gau", "naabu", "nmap")})
        self.assertLessEqual(named, set(TOOL_REGISTRY))

    def test_it_stands_apart_from_the_text_around_it(self):
        for text in (build_focus_rules("account_takeover"), build_focus_rules("account_takeover", member=True)):
            self.assertTrue(text.startswith("\n\n## "))
            self.assertTrue(text.endswith(".\n"))


class TheGuidance(unittest.TestCase):
    def test_every_other_path_has_the_old_text(self):
        for path in (*OTHERS, *NO_ID):
            with self.subTest(path=path):
                text = build_informational_guidance("informational", path)
                self.assertEqual((len(text), hashlib.sha256(text.encode()).hexdigest()), OLD_GUIDANCE)
                self.assertEqual((build_focus_rules(path), build_focus_rules(path, member=True)), ("", ""))
        self.assertEqual(build_informational_guidance("informational"), build_informational_guidance("informational", "xss"))

    def test_a_focused_skill_loses_the_host_check_and_nothing_else(self):
        old = build_informational_guidance("informational")
        head, rest = old.split(HOST_CHECK)
        tail = rest[rest.index("### Encrypted-token"):]
        for skill in sorted(FOCUSED):
            with self.subTest(skill):
                self.assertEqual(build_informational_guidance("informational", skill), head + tail)
        for order in ("FULL range", "`execute_naabu -p -`", "the full set of services", "normal web recon"):
            self.assertIn(order, old)
            self.assertNotIn(order, head + tail)

    def test_the_other_phases_have_no_guidance(self):
        for path in ("account_takeover", "xss", None):
            for phase in PHASES[1:]:
                self.assertEqual(build_informational_guidance(phase, path), "")


class TheRealPrompts(unittest.TestCase):
    def test_a_focused_skill_has_the_block_once_in_every_phase(self):
        for skill in sorted(FOCUSED):
            for phase in PHASES:
                with self.subTest(skill=skill, phase=phase):
                    text = think(skill, phase)
                    self.assertEqual(phase_slot(text, phase), build_informational_guidance(phase, skill) + build_focus_rules(skill))
                    self.assertEqual((text.count(HEADING), text.count(text_for(SOLO)), text.count(HOST_CHECK)), (1, 1, 0))

    def test_every_other_path_keeps_its_place_as_it_was(self):
        for path in OTHERS:
            for phase in PHASES[:2]:
                with self.subTest(path=path, phase=phase):
                    text = think(path, phase)
                    slot = phase_slot(text, phase)
                    self.assertEqual((len(slot), hashlib.sha256(slot.encode()).hexdigest()),
                                     OLD_GUIDANCE if phase == "informational" else (0, hashlib.sha256(b"").hexdigest()))
                    self.assertNotIn(HEADING, text)

    def test_an_order_with_several_places_ends_with_the_last_answer(self):
        """A live run proved the first of two named areas and completed. A skill without the focus rules has only this sentence."""
        want = "is achieved, NOT the entire conversation. One that names several pages, areas or services is achieved when each has its own answer."
        for path in ("crypto_attack", "denial_of_service", "brute_force_credential_guess", "path_traversal", "account_takeover"):
            with self.subTest(path=path):
                self.assertEqual(think(path, "exploitation").count(want), 1)

    def test_stealth_and_the_rules_of_engagement_stay_beside_it(self):
        text = think("account_takeover", "exploitation", STEALTH_MODE=True, ROE_ENABLED=True, ROE_FORBIDDEN_CATEGORIES=["dos"])
        self.assertEqual(text.count(text_for(SOLO)), 1)
        self.assertIn("### account_takeover -- RESTRICTED", text)
        self.assertGreater(text.index("RULES OF ENGAGEMENT"), text.index(HEADING), "the rules have the last word")

    def test_deep_think_plans_inside_the_block(self):
        for phase in PHASES[:2]:
            for skill in sorted(FOCUSED):
                with self.subTest(skill=skill, phase=phase):
                    text = deep_think(skill, phase)
                    self.assertEqual(between(text, "## Attack Path Strategy\n", "\n\n## Known Target Information"),
                                     build_attack_path_behavior(skill) + build_focus_rules(skill))
                    self.assertEqual(text.count(HEADING), 1)
            for path in ("xss", "template_injection", "web-unclassified", "user_skill:gone"):
                with self.subTest(path=path, phase=phase):
                    text = deep_think(path, phase)
                    self.assertEqual(between(text, "## Attack Path Strategy\n", "\n\n## Known Target Information"),
                                     build_attack_path_behavior(path))
                    self.assertNotIn(HEADING, text)

    def test_a_fireteam_member_has_the_block_once_after_its_mission(self):
        peers = [{"name": "other-member", "task_summary": "the other page"}]
        for phase in PHASES[:2]:
            for skill in sorted(FOCUSED):
                for over in ({}, {"tools": ["execute_curl"]}, {"_peer_tasks": peers}):
                    with self.subTest(skill=skill, phase=phase, **over):
                        text = member(skill, phase, **over)
                        mission = between(text, "## Your mission\n", "\n## Constraints (hard-locked)")
                        self.assertTrue(mission.startswith("check the sign-in\n"))
                        self.assertTrue(mission.endswith(build_focus_rules(skill, member=True)))
                        self.assertEqual((text.count(HEADING), text.count(text_for(MEMBER))), (1, 1))
                        self.assertEqual("other-member" in mission, "_peer_tasks" in over)
            for path in ("xss", "web-unclassified", "user_skill:abc", ""):
                with self.subTest(path=path, phase=phase):
                    text = member(path, phase)
                    self.assertEqual(between(text, "## Your mission\n", "## Constraints (hard-locked)"), "check the sign-in\n\n")
                    self.assertNotIn(HEADING, text)


class NoGuessedDelete(unittest.TestCase):
    """A skill says what to undo, seldom how. A live run sent DELETE to /board/3 and /board/4 for a note it had posted itself."""

    RULE = ("**Cleaning up on the target: never guess a delete.** Whatever a skill says to delete, undo or put back: only what this run made or "
            "changed, by the exact name or id the target gave you for it, and only with a function that the target shows or documents. No guessed "
            "address, no number counted up, no DELETE or PURGE to see whether it works: it can hit other people's data. No such function: leave it, "
            "and name it and its place in {}. In a shell on the target: only the exact files you wrote, no wildcard, no folder.")
    HEAD = "Cleaning up on the target"

    def test_the_agent_reads_it_once_with_every_skill(self):
        """Also with a skill that a person imported: that text is a copy in the database, no update reaches it."""
        rule = self.RULE.format("the final answer")
        for path in (*sorted(FOCUSED), *OTHERS):
            for phase in PHASES if path in ("access_control", "user_skill:abc") else ("exploitation",):
                with self.subTest(path=path, phase=phase):
                    text = think(path, phase)
                    self.assertEqual((text.count(rule), text.count(self.HEAD)), (1, 1))
                    self.assertIn("trust it and complete.\n\n" + rule + "\n\n**On failure, VALIDATE", text, "nothing beside it")

    def test_a_member_reads_it_once_and_names_what_is_left_where_the_agent_sees_it(self):
        """A member writes no final answer. What stands in its completion_reason is in the agent's next prompt."""
        rule = self.RULE.format("your `completion_reason`")
        for path in ("access_control", "account_takeover", "user_skill:abc", ""):
            for over in ({}, {"tools": ["execute_curl"]}):
                with self.subTest(path=path, **over):
                    text = member(path, "exploitation", **over)
                    self.assertEqual((text.count(rule), text.count(self.HEAD)), (1, 1))
                    self.assertTrue(between(text, "## Constraints (hard-locked)\n", "\n\n## Target context").endswith("\n- " + rule), "nothing beside it")
        wave = [{"wave_id": "w1", "members": [{"name": "m", "status": "success", "completion_reason": "left: note k3v9 on /board"}]}]
        self.assertIn("left: note k3v9 on /board", format_chain_context([], [], [], [], chain_waves=wave))

    def test_it_stands_in_the_part_of_the_prompt_that_never_changes(self):
        out, _ = real.run([state(attack_path_type="access_control")], cat=None, run_settings=run_settings(), llm=real.ChatAnthropic())
        tiers = [block["text"] for block in out[0][0][0].content]
        self.assertFalse(self.HEAD in tiers[-1])
        self.assertEqual(sum(self.HEAD in tier for tier in tiers), 1)


class TheCacheAndASwitch(unittest.TestCase):
    @staticmethod
    def tiers(messages):
        return [block["text"] for block in messages[0].content]

    def test_the_block_stays_the_same_from_think_to_think(self):
        """It stands in the tier of the phase and the skill, which changes with them alone."""
        def again(st):
            return {**st, "current_iteration": 7, "todo_list": [real.todo("Look at the reset page", "in_progress")]}

        out, _ = real.run([state(attack_path_type="account_takeover"), again], cat=None, run_settings=run_settings(),
                          llm=real.ChatAnthropic())
        first, second = (self.tiers(messages) for messages, _ in out)
        self.assertEqual(len(first), 4)
        self.assertEqual(first[:3], second[:3])
        self.assertNotEqual(first[3], second[3], "the second think is another one")
        self.assertEqual([HEADING in tier for tier in first], [False, False, True, False])

    def test_a_switch_of_the_skill_takes_the_block_and_the_host_check_along(self):
        """The router's or the agent's switch rebinds the path in the state: the next think reads it."""
        nodes = importlib.import_module("orchestrator_helpers.nodes.think_node")
        for before, after in (("account_takeover", "sql_injection"), ("sql_injection", "account_takeover"),
                              ("account_takeover", "federated_identity")):
            switch = {"thought": "Another class.", "reasoning": "The page shows it.", "action": "switch_skill",
                      "skill_switch": {"to_skill": after, "reason": "The page shows it."}, "updated_todo_list": []}
            with patch.object(nodes.chain_graph, "fire_update_chain_attack_path"):
                out, _ = real.run([state(attack_path_type=before, current_phase="informational"), lambda st: st], cat=None,
                                  run_settings=run_settings(), llm=real.ChatAnthropic(), answer=json.dumps(switch))
            with self.subTest(before=before, after=after):
                self.assertEqual(out[0][1]["attack_path_type"], after)
                for (messages, _), path in zip(out, (before, after)):
                    text = real.all_text(messages)
                    self.assertEqual((text.count(text_for(SOLO)), text.count(HOST_CHECK)), (1, 0) if path in FOCUSED else (0, 1))
                first, second = (self.tiers(messages) for messages, _ in out)
                self.assertEqual(first[:2], second[:2], "the two tiers above stay cached")


if __name__ == "__main__":
    unittest.main()
