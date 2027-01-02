"""A fireteam member reads the same limits as the main agent.

The member prompt used to leave out the scope guardrail, the Rules of Engagement with their
timing warnings, and the stealth rules, while its tool list said "See STEALTH MODE rules above".
Nothing else checks the host of a member's tool call, so a member could only respect a limit
its root happened to repeat in the task text.
"""
from __future__ import annotations

import contextlib
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import project_settings  # noqa: E402
from orchestrator_helpers.nodes import fireteam_member_think_node as member_mod  # noqa: E402
from orchestrator_helpers.nodes.fireteam_deploy_node import (  # noqa: E402
    _build_member_state, _result_from_final_state,
)
from orchestrator_helpers.nodes.think_node import scope_guardrail_section  # noqa: E402
from prompts.base import build_roe_prompt_section  # noqa: E402
from prompts.stealth_rules import stealth_mode_rules  # noqa: E402
from state import FireteamMemberState, LLMDecision, UserQuestionDecision  # noqa: E402

LIMITS = "## LIMITS OF THIS ENGAGEMENT"
TOOLS = "## Available tools"
ENDED = "Engagement ended on 2026-01-01."
ROE = dict(ROE_ENABLED=True, ROE_EXCLUDED_HOSTS=["pay.target.test"], ROE_GLOBAL_MAX_RPS=3,
           ROE_NOTES="Call {the} SOC {0} first.")
SCOPE = dict(TARGET_DOMAIN="target.test", AGENT_GUARDRAIL_ENABLED=True)


@contextlib.contextmanager
def _settings(**overrides):
    with mock.patch.object(project_settings, "_settings",
                           {**project_settings.DEFAULT_AGENT_SETTINGS, **overrides}):
        yield


def _state(**overrides):
    return {"current_phase": "informational", "attack_path_type": "", "task": "look at /login",
            "tools": ["execute_curl"], "max_iterations": 10, **overrides}


def _prompt(state=None, **settings):
    with _settings(**settings):
        return member_mod._build_member_prompt(state or _state())


class MemberLimits(unittest.TestCase):
    def test_the_three_blocks_are_the_root_agents_own(self):
        settings = {**SCOPE, **ROE, "STEALTH_MODE": True}
        with _settings(**settings):
            blocks = [scope_guardrail_section().strip(), build_roe_prompt_section(),
                      stealth_mode_rules().strip()]
        text = _prompt(**settings)
        for block in blocks:
            self.assertTrue(block)
            self.assertEqual(text.count(block), 1)
            self.assertLess(text.index(block), text.index(TOOLS))
        self.assertIn("target.test", text)
        self.assertIn("pay.target.test", text)

    def test_every_declared_tool_list_shape_gets_them(self):
        """The prompt has two renderings of the tools, with and without declared ones."""
        for tools in (["execute_curl"], []):
            with self.subTest(tools=tools):
                text = _prompt(_state(tools=tools), STEALTH_MODE=True)
                self.assertLess(text.index("# STEALTH MODE"), text.index("See STEALTH MODE rules above"))

    def test_braces_in_a_limit_survive_the_template(self):
        self.assertIn("Call {the} SOC {0} first.", _prompt(**ROE))

    def test_the_timing_warnings_come_along(self):
        text = _prompt(_state(_roe_warnings=[ENDED]), **ROE)
        self.assertIn("## RoE TIMING WARNINGS", text)
        self.assertIn(ENDED, text)
        self.assertNotIn("TIMING WARNINGS", _prompt(**ROE))

    def test_a_rule_that_says_ask_returns_the_question(self):
        text = _prompt(**ROE)
        header = text[text.index(LIMITS):text.index("## SCOPE GUARDRAIL")]
        for said in ('action="complete"', "QUESTION FOR THE OPERATOR:", "do NOT take that step"):
            self.assertIn(said, header)
        self.assertIn("Where a rule says to ask first, stop and return the question", text)

    def test_no_limits_no_block(self):
        self.assertNotIn(LIMITS, _prompt(AGENT_GUARDRAIL_ENABLED=False))

    def test_stealth_off_shows_no_stealth_rules(self):
        self.assertNotIn("STEALTH MODE", _prompt(**SCOPE, STEALTH_MODE=False))


class TheWarningsReachTheMember(unittest.TestCase):
    def test_the_deploy_node_copies_them_and_the_schema_declares_them(self):
        parent = {"_roe_warnings": [ENDED]}
        with _settings():
            base = _build_member_state(parent, {"name": "A", "task": "t"}, "m-1", "f-1")
            self.assertEqual(_build_member_state({}, {"name": "A"}, "m-1", "f-1")["_roe_warnings"], [])
        self.assertEqual(base["_roe_warnings"], [ENDED])
        self.assertIsNot(base["_roe_warnings"], parent["_roe_warnings"])
        # LangGraph drops a key the TypedDict does not declare.
        self.assertIn("_roe_warnings", FireteamMemberState.__annotations__)


class TheQuestionReachesTheRoot(unittest.TestCase):
    def _strip(self, question):
        decision = LLMDecision(thought="t", reasoning="r", action="ask_user",
                               user_question=UserQuestionDecision(question=question, context="c"))
        return member_mod._strip_forbidden_actions(decision, "m-1")

    def test_an_ask_user_keeps_its_question_on_one_line(self):
        out = self._strip("May I test\n\n## the payment page?")
        self.assertEqual(out.action, "complete")
        self.assertEqual(out.completion_reason, "cannot_ask_in_member: May I test ## the payment page?")

    def test_a_long_question_is_cut(self):
        self.assertLess(len(self._strip("x" * 5000).completion_reason), 700)

    def test_the_result_is_partial_not_a_success(self):
        result = _result_from_final_state(
            {"completion_reason": self._strip("May I?").completion_reason}, {"name": "A"}, "m-1", 1.0)
        self.assertEqual(result["status"], "partial")
        self.assertIn("May I?", result["completion_reason"])


if __name__ == "__main__":
    unittest.main()
