"""One Injection Point Scan per project at a time: a second run has its own rate
limiter and sends every form post again, so it is refused, by click and when two
starts arrive at the same instant. Every other tool keeps its parallel runs."""
import asyncio
import os
import types
from unittest import mock

import pytest

import container_manager as cm
from models import PartialReconState, PartialReconStatus, ReconStatus


@pytest.fixture
def manager():
    os.makedirs("/tmp/redamon", exist_ok=True)
    client = mock.MagicMock()
    client.containers.run.side_effect = lambda image, **kw: types.SimpleNamespace(id="cid")
    client.containers.get.return_value = types.SimpleNamespace(status="running", attrs={})
    with mock.patch.object(cm.docker, "from_env", return_value=client):
        mgr = cm.ContainerManager()
    mgr.graph_db_host_path = "/repo/graph_db"
    mgr.recon_settings_host_path = "/repo/recon_settings"
    mgr.get_status = mock.AsyncMock(return_value=types.SimpleNamespace(status=ReconStatus.IDLE))

    async def admit(*_a, **_k):
        await asyncio.sleep(0)   # both starts are past the first check here
    mgr._admit_scan = mock.AsyncMock(side_effect=admit)
    mgr.released = []
    mgr.ledger.release_nowait = mgr.released.append
    return mgr


def start(mgr, tool="InjectionPointScan", project="p1"):
    return mgr.start_partial_recon(project_id=project, tool_id=tool, config={"tool_id": tool, "user_id": "u1"},
                                   recon_path="/repo/recon")


def test_a_second_run_is_refused_before_it_reserves_memory(manager):
    async def go():
        await start(manager)
        with pytest.raises(ValueError, match="Injection Point Scan is already running"):
            await start(manager)
    asyncio.run(go())
    assert manager._admit_scan.await_count == 1 and manager.released == []


def test_two_starts_at_the_same_instant_give_one_run_and_release_the_other(manager):
    async def go():
        return await asyncio.gather(start(manager), start(manager), return_exceptions=True)
    results = asyncio.run(go())
    refused = [r for r in results if isinstance(r, ValueError)]
    [accepted] = [r for r in results if isinstance(r, PartialReconState)]
    assert len(refused) == 1 and accepted.status == PartialReconStatus.RUNNING
    assert manager._admit_scan.await_count == 2 and len(manager.released) == 1
    assert accepted.run_id not in manager.released[0]
    assert list(manager.partial_recon_states["p1"]) == [accepted.run_id]


@pytest.mark.parametrize("status, refused", [
    (PartialReconStatus.STARTING, True), (PartialReconStatus.STOPPING, True),
    (PartialReconStatus.COMPLETED, False), (PartialReconStatus.ERROR, False)])
def test_only_a_live_run_refuses(manager, status, refused):
    manager.partial_recon_states["p1"] = {"r1": PartialReconState(
        project_id="p1", run_id="r1", tool_id="InjectionPointScan", status=status)}
    if refused:
        with pytest.raises(ValueError):
            asyncio.run(start(manager))
    else:
        assert asyncio.run(start(manager)).status == PartialReconStatus.RUNNING


def test_a_run_that_ended_unnoticed_does_not_refuse(manager):
    manager.partial_recon_states["p1"] = {"r1": PartialReconState(
        project_id="p1", run_id="r1", tool_id="InjectionPointScan", status=PartialReconStatus.RUNNING,
        container_id="gone")}
    manager.client.containers.get.return_value = types.SimpleNamespace(
        status="exited", attrs={"State": {"ExitCode": 0}}, remove=lambda **k: None, id="gone", name="x")
    assert asyncio.run(start(manager)).status == PartialReconStatus.RUNNING


def test_other_tools_and_other_projects_are_untouched(manager):
    async def go():
        await start(manager)
        await start(manager, project="p2")
        await start(manager, tool="Nuclei")
        await start(manager, tool="Nuclei")
    asyncio.run(go())
    assert len(manager.partial_recon_states["p1"]) == 3 and manager.released == []
