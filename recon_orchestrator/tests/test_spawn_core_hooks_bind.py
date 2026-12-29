"""The /app/core_hooks bind of both recon spawns, through the real spawn paths with docker stubbed.

A scan runs the host's recon source, so it needs the same checkout's Core plugin contract. An unknown
host path binds nothing: a guess Docker can't resolve becomes an empty folder over the baked copy.
"""
import asyncio
import types
from unittest import mock

import pytest

import container_manager as cm
from models import ReconState, ReconStatus

HOOKS = "/repo/core_hooks"


def _full(mgr):
    return mgr.start_recon(project_id="p1", user_id="u1", webapp_api_url="http://webapp:3000",
                           recon_path="/repo/recon", scan_mode=None)


def _partial(mgr):
    return mgr.start_partial_recon(project_id="p1", tool_id="SubdomainDiscovery", recon_path="/repo/recon",
                                   config={"tool_id": "SubdomainDiscovery", "user_id": "u1"})


def _volumes(start, host_path) -> dict:
    client = mock.MagicMock()
    client.containers.get.side_effect = cm.NotFound("no such container")
    client.containers.run.return_value = types.SimpleNamespace(id="c1")
    with mock.patch.object(cm.docker, "from_env", return_value=client):
        mgr = cm.ContainerManager()
    if host_path is not None:
        mgr.core_hooks_host_path = host_path
    mgr.get_status = mock.AsyncMock(return_value=ReconState(project_id="p1", status=ReconStatus.IDLE))
    mgr._count_active_partial_recons = lambda pid: 0
    mgr._admit_scan = mock.AsyncMock(return_value=None)
    mgr.ensure_osv_db_fresh_async = mgr.ensure_sca_intel_fresh_async = mock.AsyncMock()
    state = asyncio.run(start(mgr))
    assert not state.error
    [call] = client.containers.run.call_args_list
    return call.kwargs["volumes"]


@pytest.mark.parametrize("start", [_full, _partial])
def test_the_contract_is_bound_read_only(start):
    assert _volumes(start, HOOKS)[HOOKS] == {"bind": "/app/core_hooks", "mode": "ro"}


@pytest.mark.parametrize("start", [_full, _partial])
@pytest.mark.parametrize("unknown", [None, "", "  "])
def test_an_unknown_host_path_binds_nothing(start, unknown):
    volumes = _volumes(start, unknown)
    assert "/repo/recon" in volumes
    assert all(v["bind"] != "/app/core_hooks" for v in volumes.values())
