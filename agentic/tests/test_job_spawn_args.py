"""job_spawn must not crash a background job when the model passes the inner
tool's `args` as a string (#282): a JSON-object string is parsed, a
command-line string or any non-object is refused before spawn with an
actionable error instead of dying silently in the runner's dict(a)."""
from __future__ import annotations

import os
import sys
import unittest

_AGENTIC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _AGENTIC_DIR)

from tools import _coerce_job_spawn_args  # noqa: E402


class CoerceJobSpawnArgs(unittest.TestCase):
    def test_dict_passes_through(self):
        args = {"target": "example.com", "ports": "1-1000"}
        coerced, error = _coerce_job_spawn_args(args)
        self.assertIsNone(error)
        self.assertEqual(coerced, args)

    def test_missing_args_become_empty_dict(self):
        for raw in (None, "", "   "):
            coerced, error = _coerce_job_spawn_args(raw)
            self.assertIsNone(error)
            self.assertEqual(coerced, {})

    def test_json_object_string_is_parsed(self):
        coerced, error = _coerce_job_spawn_args('{"target": "example.com"}')
        self.assertIsNone(error)
        self.assertEqual(coerced, {"target": "example.com"})

    def test_command_line_string_is_refused_not_crashed(self):
        # The exact shape from #282: dict(<this>) raised ValueError in the
        # runner and the job died with 0 bytes and no error for the agent.
        coerced, error = _coerce_job_spawn_args(
            "-l administrator -P /opt/wordlists/list.txt smb://TARGET -t 8 -f -V")
        self.assertIsNone(coerced)
        self.assertIn("must be a JSON object, not a command-line string", error)

    def test_non_object_is_refused_with_its_type(self):
        for raw, kind in ((["-sV"], "list"), (42, "int"), ('["-sV"]', "list")):
            coerced, error = _coerce_job_spawn_args(raw)
            self.assertIsNone(coerced)
            self.assertIn(f"must be an object, got {kind}", error)


if __name__ == "__main__":
    unittest.main()
