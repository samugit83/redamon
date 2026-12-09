"""The agent's RoE window warning against the shared window vectors.

initialize_node._roe_timing_warnings tells the agent when it is outside the
testing window, and the workspace mirror refuses to run on any warning it
returns, so it must judge a time exactly as the three enforcing copies do
(recon/helpers/roe_scope.py, recon_orchestrator/api.py,
webapp/src/lib/roe/scanWindow.ts). All four run
recon/tests/fixtures/roe_time_window_vectors.json.
"""
import importlib
import json
import sys
import unittest
from datetime import datetime
from pathlib import Path

AGENTIC_DIR = Path(__file__).resolve().parents[1]
VECTORS = AGENTIC_DIR.parent / "recon" / "tests" / "fixtures" / "roe_time_window_vectors.json"

sys.path.insert(0, str(AGENTIC_DIR))


def _settings(v):
    return {
        "ROE_TIME_WINDOW_ENABLED": v.get("enabled", True),
        "ROE_TIME_WINDOW_TIMEZONE": v["timezone"],
        "ROE_TIME_WINDOW_DAYS": v["days"],
        "ROE_TIME_WINDOW_START_TIME": v["start"],
        "ROE_TIME_WINDOW_END_TIME": v["end"],
    }


class TestAgentRoeTimeWindowVectors(unittest.TestCase):
    def setUp(self):
        if not VECTORS.is_file():
            self.skipTest(f"recon fixtures not present ({VECTORS})")
        self.vectors = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
        self.warnings = importlib.import_module(
            "orchestrator_helpers.nodes.initialize_node")._roe_timing_warnings

    def test_the_table_is_a_real_set(self):
        self.assertGreaterEqual(len(self.vectors), 20)

    def test_vectors(self):
        for v in self.vectors:
            with self.subTest(v["name"]):
                got = self.warnings(datetime.fromisoformat(v["now"]), get=_settings(v).get)
                if v["result"] == "allowed":
                    self.assertEqual(got, [])
                elif v["result"] == "refused":
                    self.assertTrue(got)
                    self.assertFalse(any("timezone" in w for w in got), got)
                else:
                    self.assertTrue(any(v["timezone"] in w and "timezone" in w for w in got), got)


if __name__ == "__main__":
    unittest.main()
