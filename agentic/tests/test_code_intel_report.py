"""The white-box report requirements reach the final answer of every session that used tools: the
full report AND the summary tier (a session that never reached exploitation, as every divergence
does, read the code too). A black-box session's report prompt is unchanged (review 2026-11-28).

And what every report prompt asks for as "discovered": never a password the operator gave."""
import importlib
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel import session as code_session  # noqa: E402
from code_intel_fakes import FLASK_APP, build_snapshot, tmp, workspace  # noqa: E402

report_mod = importlib.import_module("orchestrator_helpers.nodes.generate_response_node")


class CaptureLLM:
    def __init__(self):
        self.prompts = []

    async def ainvoke(self, messages):
        self.prompts.append(messages[-1].content)
        return SimpleNamespace(content="## Summary\nok", usage_metadata={})


SUMMARY_STATE = {   # informational only: the summary tier
    "execution_trace": [{"step_id": f"s{i}", "tool_name": "execute_curl", "success": True, "phase": "informational",
                         "iteration": i} for i in range(1, 4)],
    "original_objective": "read the admin token",
    "completion_reason": "objective could not be met: the edge refuses the payloads",
}
CONFIG = {"configurable": {"user_id": "u1", "project_id": "p1", "thread_id": "s1"}}


class ReportTiers(unittest.IsolatedAsyncioTestCase):
    async def _prompt(self, state, mode):
        llm = CaptureLLM()
        with mock.patch.object(report_mod.chain_graph, "fire_update_chain_status"):
            token = code_session.bind(mode)
            try:
                await report_mod.generate_response_node(dict(state), CONFIG, llm=llm, streaming_callbacks={},
                                                        neo4j_creds=("bolt://x", "u", "p"))
            finally:
                code_session.reset(token)
        return llm.prompts[-1]

    async def test_a_summary_tier_white_box_report_carries_the_requirements(self):
        self.assertEqual(report_mod.determine_response_tier(SUMMARY_STATE["execution_trace"], "cve_exploit", {}, []), "summary")
        with tmp() as d, workspace(d):
            snap = build_snapshot(d, FLASK_APP)
            white = await self._prompt(SUMMARY_STATE, code_session.ModeState("white_box", snap))
        self.assertIn("WHITE-BOX REPORT REQUIREMENTS", white)
        self.assertIn("Methodology", white)
        self.assertIn("Divergences", white)
        black = await self._prompt(SUMMARY_STATE, code_session.ModeState())
        self.assertNotIn("WHITE-BOX", black)

    async def test_a_password_the_operator_gave_is_not_a_discovered_credential(self):
        """The report listed the operator's own test accounts, passwords included, as discovered."""
        full = {**SUMMARY_STATE, "original_objective": "Test the lab shop as alice / lab-pass-1.",
                "execution_trace": [{**SUMMARY_STATE["execution_trace"][0], "step_id": f"e{i}",
                                     "phase": "exploitation"} for i in range(5)]}
        self.assertEqual(report_mod.determine_response_tier(full["execution_trace"], "cve_exploit", {}, []),
                         "full_report")
        prompt = await self._prompt(full, code_session.ModeState())
        [asked] = [line for line in prompt.splitlines() if "Discovered Credentials" in line]
        self.assertIn("Only valid credentials this session found", asked)
        self.assertIn("A password or token the operator gave, in the objective or in an answer, is not discovered: "
                      "name its account by username only and print it nowhere in the report.", asked)

    async def test_the_other_report_prompts_ask_for_no_credentials(self):
        """Asking for them there needs the same rule about the operator's own passwords."""
        for name in ("CONVERSATIONAL_RESPONSE_PROMPT", "SUMMARY_RESPONSE_PROMPT"):
            with self.subTest(prompt=name):
                self.assertNotRegex(getattr(report_mod, name).lower(), r"credential|password")
