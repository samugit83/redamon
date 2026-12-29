"""The scan with no Core plugin, as RedAmon is published (tests/test_core_no_plugin.py)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

from core_no_plugin import NOTHING, status_of  # noqa: E402


def test_it_loads_nothing_and_asks_nothing(tmp_path):
    assert status_of("recon", """
from recon import core_plugin_stages as own
said = own.result().status()
assert own.finding_sources() == () and own.finding_sources_by_stage() == {}
assert own.writes_graph("nuclei") and own.partial_tool("Naabu") is None and own.access_refusal("Naabu", {}) is None
""", tmp_path) == NOTHING
