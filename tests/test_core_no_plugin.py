"""With no Core plugin, as RedAmon is published: the agent loads nothing, refuses nothing, asks the
webapp nothing, and the repository holds none. The scan's and the orchestrator's halves are
recon/tests/ and recon_orchestrator/tests/test_core_no_plugin.py, each in its own image."""
import subprocess
from pathlib import Path

from core_no_plugin import NOTHING, status_of

REPO = Path(__file__).resolve().parents[1]


def test_the_agent_loads_nothing_and_asks_nothing(tmp_path):
    assert status_of("agentic", """
import core_plugins, project_settings
from graph_db import core_plugin_mixins
from prompts.tool_registry import TOOL_REGISTRY
said = core_plugins.status()
assert core_plugins.result().plugins == core_plugin_mixins.result().plugins == ()
assert core_plugins.docs_folders() == []
assert set(TOOL_REGISTRY) >= {"query_graph", "kali_shell"}
""", tmp_path) == NOTHING


def test_no_feature_is_available(monkeypatch):
    from core_hooks import features
    monkeypatch.delenv("INTERNAL_API_KEY", raising=False)
    assert not features.core_feature_available("network_mode")
    assert not features.core_feature_available("network_mode", payload={})


def test_the_repository_holds_none():
    tracked = subprocess.run(["git", "-c", "safe.directory=*", "ls-files", "core-plugins", "webapp/src/core-plugins", "redamon-private-plugins"],
                             cwd=REPO, capture_output=True, text=True, check=True).stdout.split()
    assert tracked == ["core-plugins/README.md"]
    for name, empty in (("index", ("CORE_PLUGINS: readonly InstalledPlugin[] = []", "CORE_PLUGIN_ENTRIES: readonly WebappEntry[] = []")),
                        ("server", ("CORE_RECORD: CoreRecord | null = null", "CORE_PLUGIN_SERVER_ENTRIES: readonly ServerEntry[] = []"))):
        text = (REPO / f"webapp/src/lib/corePlugins/{name}.generated.ts").read_text()
        assert all(line in text for line in empty)
