"""execute_code advertises only the Python libraries the sandbox really has.

The model imports what the description names, and an absent library costs it a failed
run. The Kali venv is installed from venv.lock, so the lock is the list of what exists.
"""
import re
import unittest
from pathlib import Path

from prompts.tool_registry import TOOL_REGISTRY

LOCK = Path(__file__).resolve().parents[2] / "mcp" / "kali-sandbox" / "venv.lock"


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _locked() -> set:
    return {_normalize(m) for m in
            re.findall(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?==", LOCK.read_text(encoding="utf-8"), re.M)}


def _names(listing: str) -> list:
    return [_normalize(n.strip()) for n in re.sub(r"\([^)]*\)", "", listing).split(",")]


class TestExecuteCodeLibraries(unittest.TestCase):
    def setUp(self):
        line = re.search(r"\*\*Python libs\*\* \(import directly\): (.+?)\. Not installed: (.+)",
                         TOOL_REGISTRY["execute_code"]["description"])
        self.assertIsNotNone(line, "the library line of execute_code changed shape")
        self.present, self.absent = _names(line.group(1)), _names(line.group(2))
        self.locked = _locked()

    def test_every_advertised_library_is_in_the_kali_lock(self):
        self.assertIn("requests", self.present)
        self.assertEqual([n for n in self.present if n not in self.locked], [])

    def test_no_library_called_absent_is_in_the_kali_lock(self):
        self.assertEqual([n for n in self.absent if n in self.locked], [])


if __name__ == "__main__":
    unittest.main()
