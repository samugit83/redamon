"""One agent limit alone switches the agent's Rules of Engagement on.

ROE_ENABLED used to follow the scan rule only (a rate ceiling, an excluded host, a time window).
A project whose only rule was a forbidden tool, a forbidden category or a phase ceiling had its
gate return early and its rules missing from the prompt.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import project_settings as ps  # noqa: E402
from orchestrator_helpers import roe_gate  # noqa: E402
from orchestrator_helpers.nodes.think_node import roe_sections  # noqa: E402
from prompts.classification import classifiable_builtin_skills  # noqa: E402

ALONE = {
    "tool": {"roeForbiddenTools": ["execute_nmap"]},
    "category": {"roeForbiddenCategories": ["exploitation"]},
    "ceiling": {"roeMaxSeverityPhase": "informational"},
}
ROE_SKILLS = {"denial_of_service", "brute_force_credential_guess", "phishing_social_engineering"}


def _fetched(**project) -> dict:
    """The settings the agent really runs with, from a project row."""
    response = mock.Mock()
    response.json.return_value = {"attackSkillConfig": {"builtIn": {s: True for s in ROE_SKILLS}}, **project}
    response.raise_for_status.return_value = None
    with mock.patch("requests.get", return_value=response):
        return ps.fetch_agent_settings("p1", "http://webapp")


def _with(settings):
    return mock.patch.object(ps, "_settings", settings)


class OneAgentLimitAlone(unittest.TestCase):
    def test_each_switches_the_rules_on_and_refuses_its_call(self):
        calls = {"tool": ("execute_nmap", "informational"), "category": ("metasploit_console", "exploitation"),
                 "ceiling": ("execute_curl", "exploitation")}
        for name, row in ALONE.items():
            with self.subTest(limit=name):
                settings = _fetched(**row)
                self.assertIs(settings["ROE_ENABLED"], True)
                with _with(settings):
                    tool, phase = calls[name]
                    self.assertIsNotNone(roe_gate.check_tool_call(tool, {}, phase, 1))
                    self.assertIsNone(roe_gate.check_tool_call("query_graph", {}, "informational", 1))
                    self.assertIn("RULES OF ENGAGEMENT (MANDATORY)", roe_sections({}))

    def test_the_allow_flags_apply_with_it(self):
        for name, row in ALONE.items():
            with self.subTest(limit=name), _with(_fetched(**row)):
                self.assertIsNotNone(roe_gate.check_tool_call("execute_hydra", {}, "informational", 1))
                self.assertEqual(classifiable_builtin_skills() & ROE_SKILLS, set())
        allowed = _fetched(**ALONE["tool"], roeAllowDos=True, roeAllowAccountLockout=True,
                           roeAllowSocialEngineering=True)
        with _with(allowed):
            self.assertIsNone(roe_gate.check_tool_call("execute_hydra", {}, "informational", 1))
            self.assertEqual(classifiable_builtin_skills() & ROE_SKILLS, ROE_SKILLS)

    def test_the_allow_flags_alone_limit_nothing(self):
        settings = _fetched(roeAllowDos=False, roeAllowAccountLockout=False, roeAllowSocialEngineering=False)
        self.assertIs(settings["ROE_ENABLED"], False)
        with _with(settings):
            self.assertIsNone(roe_gate.check_tool_call("execute_hydra", {}, "exploitation", 1))
            self.assertEqual(classifiable_builtin_skills() & ROE_SKILLS, ROE_SKILLS)
            self.assertEqual(roe_sections({}), "")


class ARecordAlone(unittest.TestCase):
    def test_it_reaches_the_prompt_without_rules_nobody_set(self):
        with _with(_fetched(roeClientName="Acme Ltd")):
            text = roe_sections({})
            self.assertIsNone(roe_gate.check_tool_call("execute_hydra", {}, "exploitation", 1))
        self.assertIn("Acme Ltd", text)
        self.assertNotIn("PROHIBITED", text)

    def test_with_a_limit_the_permissions_are_listed(self):
        with _with(_fetched(roeClientName="Acme Ltd", **ALONE["tool"])):
            self.assertIn("DoS: PROHIBITED", roe_sections({}))


if __name__ == "__main__":
    unittest.main()
