"""The orchestrator with no Core plugin, as RedAmon is published (tests/test_core_no_plugin.py)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

from core_no_plugin import NOTHING, status_of  # noqa: E402


def test_it_loads_nothing_and_asks_nothing(tmp_path):
    assert status_of("recon_orchestrator", """
import core_plugin_jobs as own
said = own.status()
assert own.job_kind("any", "any") is None and own.match_route("any", "GET", "x") is None
""", tmp_path) == NOTHING
