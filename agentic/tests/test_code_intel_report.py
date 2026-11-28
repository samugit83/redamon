"""The white-box report requirements reach the final answer of every session that used tools: the
full report AND the summary tier (a session that never reached exploitation, as every divergence
does, read the code too). A black-box session's report prompt is unchanged (review 2026-11-28)."""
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
