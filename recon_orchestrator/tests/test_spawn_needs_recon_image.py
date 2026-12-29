"""A scan started with no recon image says so, instead of building one from recon/ alone.

That image would lack the graph client and the installed Core plugins (recon/Dockerfile takes the
repository root, which the orchestrator does not mount), and a scan would run with it.
"""
import asyncio
from unittest import mock

import pytest

import container_manager as cm
from models import ReconState, ReconStatus


def _full(mgr):
    return mgr.start_recon(project_id="p1", user_id="u1", webapp_api_url="http://webapp:3000",
                           recon_path="/repo/recon", scan_mode=None)


def _partial(mgr):
    return mgr.start_partial_recon(project_id="p1", tool_id="SubdomainDiscovery", recon_path="/repo/recon",
                                   config={"tool_id": "SubdomainDiscovery", "user_id": "u1"})


@pytest.mark.parametrize("start", [_full, _partial])
def test_a_missing_recon_image_is_named_and_never_built(start):
    client = mock.MagicMock()
    client.containers.get.side_effect = cm.NotFound("no such container")
    client.images.get.side_effect = cm.NotFound("no such image")
    with mock.patch.object(cm.docker, "from_env", return_value=client):
        mgr = cm.ContainerManager()
    mgr.get_status = mock.AsyncMock(return_value=ReconState(project_id="p1", status=ReconStatus.IDLE))
    mgr._count_active_partial_recons = lambda pid: 0
    mgr._admit_scan = mock.AsyncMock(return_value=None)
    mgr.ensure_osv_db_fresh_async = mgr.ensure_sca_intel_fresh_async = mock.AsyncMock()

    state = asyncio.run(start(mgr))

    assert state.status.value == "error"
    assert "is not built" in state.error and "./redamon.sh up" in state.error
    client.images.build.assert_not_called()
    client.containers.run.assert_not_called()
