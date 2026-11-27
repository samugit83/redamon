"""The lifespan starts the log sweeper beside the archive.

It starts right after the archive (adoption done, so the sweeper's in-memory
tracked set is already right) and before the reaper, and stops at shutdown.
When the archive stays off (no logs root, or more than one worker) it does not
start: two sweepers would race over the same files. Nothing else in the log
service runs at startup: the one-release move of the agent's old flat logs is
gone, and the orchestrator reads no folder outside the logs root.
"""
import asyncio
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import api
from log_archive import archiver as arch
from log_archive import layout, retention


class _Sandboxes:
    reservation_keys = staticmethod(lambda: set())
    attach_capture_proxy_everywhere = staticmethod(lambda: None)

    async def adopt(self):
        return {}

    async def run_idle_loop(self):
        await asyncio.Event().wait()

    async def join_background(self):
        return None


async def _forever(*a, **kw):
    await asyncio.Event().wait()


@pytest.fixture
def stack(monkeypatch, tmp_path):
    events, started = [], {}

    def reaper():
        events.append("reaper")
        return _forever()

    async def _run_blocking(fn, *a, **kw):
        return None

    async def cleanup():
        events.append("cleanup")

    class FakeArchiver:
        async def stop(self):
            events.append("archive_stop")

    async def archive_start(client, **kw):
        events.append("archive_start")
        return started.get("archiver", FakeArchiver())

    class FakeSweeper:
        async def stop(self):
            events.append("sweeper_stop")

    def sweeper_start(root, **kw):
        events.append("sweeper_start")
        started["sweeper_root"] = root
        return FakeSweeper()

    fake_cm = SimpleNamespace(client=MagicMock(), ledger=MagicMock(), supply_chain_osv_db_volume="osv",
                              _run_blocking=_run_blocking, sweep_trufflehog_stages=lambda: None,
                              cleanup=cleanup)
    monkeypatch.setattr(arch, "start", archive_start)
    monkeypatch.setattr(retention, "start", sweeper_start)
    monkeypatch.setattr(layout, "LOGS_ROOT", str(tmp_path))
    monkeypatch.setattr(api, "ContainerManager", lambda **kw: fake_cm)
    monkeypatch.setattr(api, "LocalLlmManager", lambda **kw: MagicMock())
    monkeypatch.setattr(api, "_ai_attack_reaper", reaper)
    monkeypatch.setattr(api, "_capture_config_reconcile", _forever)
    monkeypatch.setattr(api, "scan_scheduler_loop", _forever)
    monkeypatch.setattr(api, "job_dispatcher_loop", _forever)
    monkeypatch.setattr(api.sandbox_templates, "refresh_loop", _forever)
    monkeypatch.setattr(api, "_own_compose_project", lambda client: "redamon")
    monkeypatch.setattr(api, "_build_sandbox_manager", lambda cm, project: _Sandboxes())
    for name in ("container_manager", "local_llm_manager", "sandbox_manager", "_sandboxes_adopted"):
        monkeypatch.setattr(api, name, getattr(api, name))
    return SimpleNamespace(events=events, started=started, root=str(tmp_path))


def _run_lifespan():
    async def go():
        async with api.lifespan(api.app):
            pass
    asyncio.run(go())


def test_the_sweeper_starts_after_the_archive_and_stops_at_shutdown(stack):
    _run_lifespan()
    ev = stack.events
    assert ev.index("archive_start") < ev.index("sweeper_start") < ev.index("reaper")
    assert stack.started["sweeper_root"] == stack.root
    assert "sweeper_stop" in ev and ev.index("cleanup") < ev.index("sweeper_stop")


def test_the_sweeper_does_not_start_when_the_archive_stays_off(stack):
    stack.started["archiver"] = None
    _run_lifespan()
    assert "sweeper_start" not in stack.events
    assert "cleanup" in stack.events


def test_the_old_agent_log_migration_is_gone_for_good():
    """An install upgrading from 7.x keeps its old agentic/logs files where they
    are: the orchestrator neither mounts nor reads them, nor writes their marker."""
    assert importlib.util.find_spec("log_archive.migrate") is None
    source = Path(__file__).resolve().parents[1]
    forbidden = ("/app/" + "legacy-agent-logs", ".migrated-" + "agent-logs")
    named = [str(path.relative_to(source)) for path in source.rglob("*.py")
             if "tests" not in path.relative_to(source).parts
             and any(word in path.read_text(encoding="utf-8", errors="replace") for word in forbidden)]
    assert named == []
