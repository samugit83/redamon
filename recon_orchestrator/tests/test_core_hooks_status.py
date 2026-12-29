"""An orchestrator with no Core plugin, and one whose container has no `core_hooks` mount."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


@pytest.fixture(autouse=True)
def _fresh(monkeypatch, tmp_path):
    monkeypatch.setenv("REDAMON_CORE_PLUGINS_DIR", str(tmp_path))
    for name in [n for n in sys.modules if n.split(".")[0] in ("core_hooks", "core_plugin_jobs")]:
        monkeypatch.delitem(sys.modules, name)


def _manager():
    return SimpleNamespace(ledger=SimpleNamespace(set_envelope=None))


def test_nothing_is_added_without_a_plugin():
    from log_archive import archiver, layout
    groups, kinds = layout.GROUPS, dict(archiver.KIND_GROUPS)
    import core_plugin_jobs
    jobs = core_plugin_jobs.PluginJobs(_manager())
    assert core_plugin_jobs.status() == {"recordSha256": None, "plugins": {}, "refused": [], "recordError": None}
    assert jobs.active_keys() == set() and core_plugin_jobs.match_route("demo", "GET", "x") is None
    assert layout.GROUPS == groups and archiver.KIND_GROUPS == kinds


def test_a_container_without_the_mount_still_starts(monkeypatch):
    monkeypatch.setitem(sys.modules, "core_hooks", None)
    import core_plugin_jobs
    assert core_plugin_jobs.status()["recordError"] == "core_hooks_missing"
    assert core_plugin_jobs.PluginJobs(_manager()).active_projects() == set()
    assert core_plugin_jobs.job_kind("demo", "demo_job") is None
