"""Each of the seven scan spawns labels its container, pins a json-file log
driver, and hands the container to the log archive.

Driven through the ACTUAL start methods with a stubbed Docker client, asserting
the kwargs that reach `containers.run` and the `_archive` call, so a spawn site
that stops passing one of them fails here:

  * the run labels are how the archive adopts a running scan after a restart;
    the kinds with no run id of their own label it with a fresh log id, which is
    also the id the archive names the entry by;
  * the explicit json-file driver keeps every scan's log readable whatever the
    daemon's default driver is, and bounds Docker's own copy;
  * `_archive` gets the kind, the project, the run or log id and the ACTOR (the
    person who started the scan, not the project's owner).
"""
import asyncio
import os
import re
import types
import unittest
from unittest import mock

from docker.errors import NotFound
from docker.types import LogConfig

import container_manager as cm
from models import (GithubHuntState, GithubHuntStatus, GvmState, GvmStatus, ReconState,
                    ReconStatus, SupplyChainState, SupplyChainStatus, TrufflehogState,
                    TrufflehogStatus)

PID = "p1"
TENANT = "owner-1"
ACTOR = "collab-1"
JSON_FILE = LogConfig(type="json-file", config={"max-size": "50m", "max-file": "4"})
HEX32 = re.compile(r"^[0-9a-f]{32}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def _manager(captured: list):
    client = mock.MagicMock()
    client.containers.get.side_effect = NotFound("no such container")

    def _run(image, **kwargs):
        captured.append(kwargs)
        return types.SimpleNamespace(id=f"cid-{len(captured)}", name=kwargs.get("name"))

    client.containers.run.side_effect = _run
    with mock.patch.object(cm.docker, "from_env", return_value=client):
        m = cm.ContainerManager()
    m._admit_scan = mock.AsyncMock(return_value="reservation")
    m._warm_feeds_in_background = lambda: None
    m.ensure_osv_db_fresh_async = mock.AsyncMock(return_value=None)
    m.ensure_sca_intel_fresh_async = mock.AsyncMock(return_value=None)
    m.get_status = mock.AsyncMock(return_value=ReconState(project_id=PID, status=ReconStatus.IDLE))
    m.get_gvm_status = mock.AsyncMock(return_value=GvmState(project_id=PID, status=GvmStatus.IDLE))
    m.get_github_hunt_status = mock.AsyncMock(
        return_value=GithubHuntState(project_id=PID, status=GithubHuntStatus.IDLE))
    m.get_supply_chain_status = mock.AsyncMock(
        return_value=SupplyChainState(project_id=PID, status=SupplyChainStatus.IDLE))
    m.get_trufflehog_status = mock.AsyncMock(
        return_value=TrufflehogState(project_id=PID, status=TrufflehogStatus.IDLE))
    return m


COMMON = {"project_id": PID, "actor_user_id": ACTOR}
STARTS = {
    "start_recon": {"user_id": TENANT, "webapp_api_url": "http://webapp:3000",
                    "recon_path": "/host/recon"},
    "start_partial_recon": {"tool_id": "Naabu", "recon_path": "/host/recon",
                            "config": {"user_id": TENANT, "domains": ["example.com"]}},
    "start_ai_attack_surface": {"user_id": TENANT, "webapp_api_url": "http://webapp:3000",
                                "run_config": {"tool": "garak"}, "ai_attack_path": "/host/ai"},
    "start_gvm_scan": {"user_id": TENANT, "webapp_api_url": "http://webapp:3000",
                       "recon_path": "/host/recon", "gvm_scan_path": "/host/scanners/gvm_scan"},
    "start_github_hunt": {"user_id": TENANT, "webapp_api_url": "http://webapp:3000",
                          "github_hunt_path": "/host/scanners/github_secret_hunt"},
    "start_supply_chain": {"user_id": TENANT, "webapp_api_url": "http://webapp:3000",
                           "supply_chain_path": "/host/scanners/supply_chain_scan"},
    "start_trufflehog": {"user_id": TENANT, "trufflehog_path": "/host/scanners/trufflehog_scan",
                         "source": "docker", "config": {"images": ["nginx:1.25"]},
                         "common": {}, "secrets": {}},
}


def _spawn(start: str):
    """Run one start; the containers.run kwargs, the _archive call, and the state."""
    if start == "start_trufflehog" and cm.th_sources is None:
        raise unittest.SkipTest("the TruffleHog source registry is not mounted in this image")
    os.makedirs("/tmp/redamon", exist_ok=True)
    captured: list = []
    m = _manager(captured)
    archive = mock.MagicMock()
    with mock.patch.object(cm.ContainerManager, "_archive", archive), \
            mock.patch.object(cm, "classify_host", return_value=(True, "93.184.216.34", "ok")):
        state = asyncio.run(getattr(m, start)(**COMMON, **STARTS[start]))
    assert getattr(state, "error", None) in (None, ""), f"{start} failed: {state.error}"
    (kwargs,) = captured
    return kwargs, archive, state


class TestEverySpawn(unittest.TestCase):
    def check(self, start, kind, expect_id, tool=None):
        kwargs, archive, state = _spawn(start)
        labels = kwargs["labels"]
        ident = labels[cm.RUN_ID_LABEL]
        self.assertEqual(labels, cm.run_labels(PID, ident, kind))
        self.assertRegex(ident, expect_id)
        self.assertEqual(kwargs["log_config"], JSON_FILE)
        container = archive.call_args.args[0]
        self.assertEqual(container.id, state.container_id)
        expected = mock.call(container, kind, PID, ident, ACTOR, tool=tool) if tool is not None \
            else mock.call(container, kind, PID, ident, ACTOR)
        self.assertEqual(archive.call_args_list, [expected])
        return kwargs, ident, state

    def test_full_recon(self):
        kwargs, ident, _ = self.check("start_recon", "full_recon", UUID)
        self.assertEqual(ident, kwargs["environment"]["RECON_RUN_ID"])

    def test_partial_recon(self):
        _, ident, state = self.check("start_partial_recon", "partial_recon", UUID, tool="Naabu")
        self.assertEqual(ident, state.run_id)

    def test_ai_attack(self):
        _, ident, state = self.check("start_ai_attack_surface", "ai_attack", UUID, tool="garak")
        self.assertEqual(ident, state.run_id)

    def test_gvm(self):
        self.check("start_gvm_scan", "gvm", HEX32)

    def test_github_hunt(self):
        self.check("start_github_hunt", "github_hunt", HEX32)

    def test_supply_chain(self):
        self.check("start_supply_chain", "supply_chain", HEX32)

    def test_trufflehog(self):
        _, ident, state = self.check("start_trufflehog", "trufflehog", HEX32, tool="docker")
        self.assertNotEqual(ident, state.run_id, "the source repeats across runs; the log id does not")

    def test_each_run_gets_its_own_log_id(self):
        first = _spawn("start_gvm_scan")[0]["labels"][cm.RUN_ID_LABEL]
        second = _spawn("start_gvm_scan")[0]["labels"][cm.RUN_ID_LABEL]
        self.assertNotEqual(first, second)


class TestArchiveHelper(unittest.TestCase):
    def test_it_is_a_no_op_when_the_archive_is_off(self):
        with mock.patch.object(cm.log_archiver, "current", return_value=None):
            cm.ContainerManager._archive(object(), "gvm", PID, "a" * 32, ACTOR)

    def test_it_never_raises_into_a_spawn(self):
        archiver = mock.MagicMock()
        archiver.track.side_effect = RuntimeError("disk on fire")
        with mock.patch.object(cm.log_archiver, "current", return_value=archiver):
            cm.ContainerManager._archive(object(), "gvm", PID, "a" * 32, ACTOR)
        archiver.track.assert_called_once()

    def test_it_passes_the_tool(self):
        archiver = mock.MagicMock()
        c = object()
        with mock.patch.object(cm.log_archiver, "current", return_value=archiver):
            cm.ContainerManager._archive(c, "partial_recon", PID, "r1", ACTOR, tool="Naabu")
        archiver.track.assert_called_once_with(c, "partial_recon", PID, "r1", ACTOR, tool="Naabu")


if __name__ == "__main__":
    unittest.main()
