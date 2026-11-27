"""The orchestrator's lifespan starts the log archive in the right place.

Adoption must finish before anything can remove a scan container that outlived
the restart: the reaper's first tick and the first request. The archive is
stopped after cleanup(), whose stops finalize the scans they end, so what is
left gets its last read and stays `running` for the next start. The logs root's
host path comes from the orchestrator's own /redamon-logs mount, and a missing
mount leaves the archive off without failing the start.
"""
import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import api
from log_archive import archiver as arch


class _Sandboxes:
    reservation_keys = staticmethod(lambda: set())
    attach_capture_proxy_everywhere = staticmethod(lambda: None)

    async def adopt(self):
        return {}

    async def run_idle_loop(self):
        await asyncio.Event().wait()

    async def join_background(self):
        return None


@pytest.fixture
def lifespan(monkeypatch):
    events = []
    started = {}

    async def forever(*a, **kw):
        await asyncio.Event().wait()

    def reaper():
        events.append("reaper")
        return forever()

    async def _run_blocking(fn, *a, **kw):
        return None

    async def cleanup():
        events.append("cleanup")

    fake_cm = SimpleNamespace(client=MagicMock(name="docker-client"), ledger=MagicMock(),
                              supply_chain_osv_db_volume="osv", _run_blocking=_run_blocking,
                              sweep_trufflehog_stages=lambda: None, cleanup=cleanup)

    class FakeArchiver:
        async def stop(self):
            events.append("archive_stop")

    async def start(client, **kw):
        events.append("archive_start")
        started.update(client=client, **kw)
        return FakeArchiver()

    monkeypatch.setattr(arch, "start", start)
    monkeypatch.setattr(api, "ContainerManager", lambda **kw: fake_cm)
    monkeypatch.setattr(api, "LocalLlmManager", lambda **kw: MagicMock())
    monkeypatch.setattr(api, "_ai_attack_reaper", reaper)
    monkeypatch.setattr(api, "_capture_config_reconcile", forever)
    monkeypatch.setattr(api, "scan_scheduler_loop", forever)
    monkeypatch.setattr(api, "job_dispatcher_loop", forever)
    monkeypatch.setattr(api.sandbox_templates, "refresh_loop", forever)
    monkeypatch.setattr(api, "_own_compose_project", lambda client: "redamon")
    monkeypatch.setattr(api, "_build_sandbox_manager", lambda cm, project: _Sandboxes())
    for name in ("container_manager", "local_llm_manager", "sandbox_manager", "_sandboxes_adopted"):
        monkeypatch.setattr(api, name, getattr(api, name))
    return SimpleNamespace(events=events, started=started, cm=fake_cm)


def _run_lifespan():
    async def go():
        async with api.lifespan(api.app):
            pass
    asyncio.run(go())


def test_the_archive_adopts_before_the_reaper_and_stops_after_cleanup(lifespan, monkeypatch):
    monkeypatch.setattr(api, "_host_mounts", {**api._host_mounts, "/redamon-logs": "/host/redamon/logs"})
    _run_lifespan()
    ev = lifespan.events
    assert ev.index("archive_start") < ev.index("reaper")
    assert ev.index("cleanup") < ev.index("archive_stop")
    assert lifespan.started["client"] is lifespan.cm.client
    assert lifespan.started["host_root"] == "/host/redamon/logs"


def test_no_logs_mount_still_starts_the_orchestrator(lifespan, monkeypatch):
    monkeypatch.setattr(api, "_host_mounts", {k: v for k, v in api._host_mounts.items()
                                              if k != "/redamon-logs"})
    monkeypatch.delenv("LOGS_PATH", raising=False)

    async def start(client, **kw):
        lifespan.events.append("archive_start")
        lifespan.started.update(kw)
        return None  # what start() answers when the root is not mounted
    monkeypatch.setattr(arch, "start", start)
    _run_lifespan()
    assert lifespan.started["host_root"] == ""
    assert "cleanup" in lifespan.events and "archive_stop" not in lifespan.events
