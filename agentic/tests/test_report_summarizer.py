"""The report narratives see the RedAmon agent's own findings, and keep their status.

The webapp's `condenseForAgent` sends `agentVulnerabilities` and a `status` on
each of the agent's findings; `_condense_for_llm` copies a fixed set of keys
again before the prompt. A key missing from that second copy is silently
dropped, so these tests pin, through the real model call path with a scripted
model: the block and the statuses reach the prompt, nothing beyond the fixed
keys does, a malformed block reads as none, and the system prompt tells the
model to name the agent's findings apart from the scanners' without calling a
candidate demonstrated.
"""
from __future__ import annotations

import json
import re
import unittest

from langchain_core.messages import AIMessage

from orchestrator_helpers import report_summarizer
from orchestrator_helpers.report_summarizer import (
    AGENT_TOP_CAP,
    REPORT_SYSTEM_PROMPT,
    _condense_for_llm,
    generate_report_narratives,
)

ANSWER = json.dumps({
    "executiveSummary": "e", "scopeNarrative": "s", "riskNarrative": "r",
    "findingsNarrative": "f", "attackSurfaceNarrative": "a", "recommendationsNarrative": "n",
})


class _Capturing:
    """A chat model that records what it was sent and answers one JSON reply."""

    def __init__(self):
        self.calls = []

    async def ainvoke(self, messages):
        self.calls.append(messages)
        return AIMessage(content=ANSWER)


def _report_data():
    return {
        "project": {"name": "synthetic", "targetDomain": "example.test"},
        "metrics": {"riskScore": 40, "riskLabel": "Medium", "exploitableCount": 1,
                    "agentVulnerabilities": 2, "agentProven": 1},
        "vulnerabilities": {"findings": [
            {"name": "SQL injection in id", "severity": "high", "findingSource": "RedAmon agent",
             "target": "https://app.example.test/orders", "category": "sqli", "cvssScore": None,
             "status": "Demonstrated"},
            {"name": "Missing HSTS", "severity": "low", "findingSource": "Security Check",
             "target": "app.example.test", "category": "headers", "cvssScore": None},
        ]},
        "agentVulnerabilities": {
            "total": 2, "proven": 1, "personConfirmed": 0,
            "bySeverity": [{"severity": "high", "count": 1}, {"severity": "medium", "count": 1}],
            "top": [
                {"name": "SQL injection in id", "severity": "high", "status": "Demonstrated",
                 "target": "https://app.example.test/orders", "weakness": "sqli",
                 "evidence": "must never reach the prompt"},
                {"name": "Reflected XSS in q", "severity": "medium", "status": "Candidate",
                 "target": "https://app.example.test/search", "weakness": "xss"},
            ],
        },
        "remediations": [{"title": "Parameterise the orders query", "severity": "high",
                          "affectedAssets": ["app.example.test"], "affectedAssetCount": 7}],
    }


def _prompt_data(messages) -> dict:
    """The JSON the human message carries inside its untrusted-data wrapper."""
    human = messages[1].content
    start, end = human.index("{"), human.rindex("}")
    return json.loads(human[start:end + 1])


class AgentVulnerabilitiesReachThePromptTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_block_survives_the_copy_and_reaches_the_model(self):
        llm = _Capturing()
        result = await generate_report_narratives(llm, _report_data())
        self.assertNotIn("narratives_failed", result)
        self.assertEqual(len(llm.calls), 1)
        sent = _prompt_data(llm.calls[0])
        block = sent["agentVulnerabilities"]
        self.assertEqual(block["total"], 2)
        self.assertEqual(block["proven"], 1)
        self.assertEqual(block["bySeverity"], [{"severity": "high", "count": 1}, {"severity": "medium", "count": 1}])
        self.assertEqual([t["status"] for t in block["top"]], ["Demonstrated", "Candidate"])
        self.assertEqual(block["top"][0]["weakness"], "sqli")

    async def test_each_findings_status_survives_the_second_copy(self):
        llm = _Capturing()
        await generate_report_narratives(llm, _report_data())
        findings = _prompt_data(llm.calls[0])["allFindings"]
        agent = next(f for f in findings if f["source"] == "RedAmon agent")
        scanner = next(f for f in findings if f["source"] == "Security Check")
        self.assertEqual(agent["status"], "Demonstrated")
        self.assertIsNone(scanner["status"])

    async def test_a_remediations_host_count_reaches_the_model(self):
        llm = _Capturing()
        await generate_report_narratives(llm, _report_data())
        self.assertEqual(_prompt_data(llm.calls[0])["remediations"][0]["affectedAssetCount"], 7)

    async def test_the_system_prompt_names_the_agents_findings_apart_and_keeps_their_status(self):
        llm = _Capturing()
        await generate_report_narratives(llm, _report_data())
        system = llm.calls[0][0].content
        self.assertEqual(system, REPORT_SYSTEM_PROMPT)
        self.assertIn("REDAMON AGENT FINDINGS", system)
        self.assertIn("agentVulnerabilities.proven", system)
        self.assertRegex(system, r"agent-led testing")
        self.assertRegex(system, re.compile(r"Candidate.{0,120}never describe it as confirmed", re.S))


class CondenseCopyTests(unittest.TestCase):
    def test_only_the_fixed_keys_are_copied(self):
        block = _condense_for_llm(_report_data())["agentVulnerabilities"]
        self.assertEqual(set(block), {"total", "proven", "personConfirmed", "bySeverity", "top"})
        for entry in block["top"]:
            self.assertEqual(set(entry), {"name", "severity", "status", "target", "weakness"})
        self.assertNotIn("must never reach the prompt", json.dumps(block))

    def test_absent_or_malformed_input_reads_as_none(self):
        for raw in (None, "not a dict", {"total": "2", "proven": True, "top": "x", "bySeverity": None}):
            data = {**_report_data(), "agentVulnerabilities": raw}
            block = _condense_for_llm(data)["agentVulnerabilities"]
            self.assertEqual(block["total"], 0)
            self.assertEqual(block["proven"], 0)
            self.assertEqual(block["top"], [])
            self.assertEqual(block["bySeverity"], [])

    def test_the_named_findings_are_capped(self):
        many = [{"name": f"f{i}", "severity": "low", "status": "Candidate"} for i in range(AGENT_TOP_CAP + 10)]
        data = {**_report_data(), "agentVulnerabilities": {"total": len(many), "top": many}}
        block = _condense_for_llm(data)["agentVulnerabilities"]
        self.assertEqual(len(block["top"]), AGENT_TOP_CAP)
        self.assertEqual(block["total"], AGENT_TOP_CAP + 10)

    def test_a_report_without_agent_findings_still_condenses(self):
        data = _report_data()
        del data["agentVulnerabilities"]
        self.assertEqual(_condense_for_llm(data)["agentVulnerabilities"]["total"], 0)
        self.assertTrue(hasattr(report_summarizer, "_agent_vulnerabilities"))


if __name__ == "__main__":
    unittest.main()
