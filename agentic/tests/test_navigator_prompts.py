"""AI Navigator's specialist prompts: what the graph specialist is told about the
RedAmon agent's own findings. Without it the Navigator reports the agent's
earlier claim as independent evidence, the circular reasoning every model reader
of an agent finding is warned against."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from navigator import prompts  # noqa: E402


class GraphSpecialistPromptTests(unittest.TestCase):
    def setUp(self):
        self.text = " ".join(prompts.GRAPH.split())

    def test_an_agent_finding_is_named_as_the_agent_s_own_claim(self):
        self.assertIn('A finding with source "agent" (list_findings foundBy "agent") is the RedAmon '
                      "agent's own earlier finding, not independent evidence", self.text)

    def test_it_asks_whether_the_agent_demonstrated_it(self):
        self.assertIn("agent_proven true on the node", self.text)
        self.assertIn("demonstrated it", self.text)

    def test_the_prompt_still_formats(self):
        # The graph route formats GRAPH with these two fields; a stray brace in
        # the new text would raise here, at the first graph question.
        out = prompts.GRAPH.format(cypher_rules="RULES", labels="LABELS")
        self.assertIn("RULES", out)
        self.assertIn("LABELS", out)
        self.assertIn("not independent evidence", out)

    def test_only_the_graph_specialist_carries_it(self):
        for name in ("DOCS", "RECORDS", "WORKSPACE"):
            self.assertNotIn('source "agent"', getattr(prompts, name), name)


if __name__ == "__main__":
    unittest.main()
