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
    person who started the scan, not the project's owner), and the entry plan
    the spawn made BEFORE `containers.run`;
  * at Verbose or Debug, with the logs root's host path known, the entry's detail
    folder exists before the spawn and is bound at /app/run-logs with the level
    and the caps in the environment; in every other case nothing is bound and
    the scan is told `normal`, so Docker never makes a root-owned empty folder.
"""
import asyncio
import os
import re
import shutil
import stat
import tempfile
import types
import unittest
from unittest import mock

from docker.errors import NotFound
from docker.types import LogConfig

import container_manager as cm
from log_archive import layout, policy
from log_archive.policy import GroupPolicy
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


def _skip_without_trufflehog(start: str) -> None:
    if start == "start_trufflehog" and cm.th_sources is None:
        raise unittest.SkipTest("the TruffleHog source registry is not mounted in this image")


def _spawn(start: str):
    """Run one start; the containers.run kwargs, the _archive call, and the state."""
    _skip_without_trufflehog(start)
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


def _detail_binds(kwargs) -> dict:
    return {src: spec for src, spec in kwargs["volumes"].items()
            if isinstance(spec, dict) and spec.get("bind") == layout.DETAIL_MOUNT}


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
        # The archive is off here: the plan names nothing, and the scan runs at normal.
        extra = {"plan": cm.log_archiver.NO_ENTRY}
        if tool is not None:
            extra["tool"] = tool
        self.assertEqual(archive.call_args_list, [mock.call(container, kind, PID, ident, ACTOR, **extra)])
        self.assertEqual(kwargs["environment"]["REDAMON_LOG_LEVEL"], "normal")
        self.assertNotIn("REDAMON_DETAIL_DIR", kwargs["environment"])
        self.assertEqual(_detail_binds(kwargs), {})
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

    def test_it_passes_the_tool_and_the_plan(self):
        archiver = mock.MagicMock()
        c, plan = object(), object()
        with mock.patch.object(cm.log_archiver, "current", return_value=archiver):
            cm.ContainerManager._archive(c, "partial_recon", PID, "r1", ACTOR, tool="Naabu", plan=plan)
        archiver.track.assert_called_once_with(c, "partial_recon", PID, "r1", ACTOR, tool="Naabu",
                                               plan=plan)

    def test_the_plan_is_normal_when_the_archive_is_off_or_fails(self):
        with mock.patch.object(cm.log_archiver, "current", return_value=None):
            self.assertIs(cm.ContainerManager._log_plan("gvm", PID, "a" * 32), cm.log_archiver.NO_ENTRY)
        archiver = mock.MagicMock()
        archiver.plan.side_effect = RuntimeError("disk on fire")
        with mock.patch.object(cm.log_archiver, "current", return_value=archiver):
            plan = cm.ContainerManager._log_plan("gvm", PID, "a" * 32)
        self.assertIs(plan, cm.log_archiver.NO_ENTRY)
        self.assertEqual((plan.environment, plan.volumes), ({"REDAMON_LOG_LEVEL": "normal"}, {}))


HOST_ROOT = "/srv/redamon/logs"
WINDOWS_HOST_ROOT = "C:\\Users\\someone\\redamon\\logs"
# start method: (run kind, log group, tool)
KINDS = {
    "start_recon": ("full_recon", "recon", None),
    "start_partial_recon": ("partial_recon", "partial_recon", "Naabu"),
    "start_ai_attack_surface": ("ai_attack", "ai_attack", "garak"),
    "start_gvm_scan": ("gvm", "gvm", None),
    "start_github_hunt": ("github_hunt", "github_hunt", None),
    "start_supply_chain": ("supply_chain", "supply_chain", None),
    "start_trufflehog": ("trufflehog", "trufflehog", "docker"),
}
NO_CAPS = {k: "" for k in ("LOGS_DETAIL_MAX_FILE_MB", "LOGS_DETAIL_MAX_RUN_MB")}


class TestDetailBind(unittest.TestCase):
    """The seven spawns through a real archive: the detail folder, its bind, the
    environment and the meta, decided by the group's level and the host path."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(policy.set_fetcher, None)
        self.addCleanup(cm.log_archiver.uninstall)
        os.makedirs("/tmp/redamon", exist_ok=True)

    def spawn(self, start, *, level="normal", enabled=True, host_root=HOST_ROOT):
        """One start with the group at `level`; (kwargs, tracked entry or None,
        whether the bound folder existed when containers.run was called)."""
        _skip_without_trufflehog(start)
        kind, group, _tool = KINDS[start]
        policy.set_fetcher(lambda ids: {p: {group: GroupPolicy(enabled=enabled, level=level)} for p in ids})
        archiver = cm.log_archiver.LogArchiver(mock.MagicMock(), self.root, host_root=host_root)
        self.addCleanup(archiver.executor.shutdown, False)
        cm.log_archiver.install(archiver)
        captured, existed = [], []
        m = _manager(captured)

        def run(image, **kwargs):
            captured.append(kwargs)
            for src in _detail_binds(kwargs):
                rel = src[len(host_root):].lstrip("/\\")
                existed.append(os.path.isdir(os.path.join(self.root, *re.split(r"[\\/]", rel))))
            return types.SimpleNamespace(id=f"cid-{len(captured)}", name=kwargs.get("name"))

        m.client.containers.run.side_effect = run
        with mock.patch.object(cm, "classify_host", return_value=(True, "93.184.216.34", "ok")):
            state = asyncio.run(getattr(m, start)(**COMMON, **STARTS[start]))
        self.assertIn(getattr(state, "error", None), (None, ""), f"{start} failed")
        (kwargs,) = captured
        tracked = list(archiver._tracked.values())
        self.assertLessEqual(len(tracked), 1)
        return kwargs, (tracked[0] if tracked else None), existed

    def detail_folders(self) -> list:
        out = []
        for top, dirs, _files in os.walk(self.root):
            out += [os.path.join(top, d) for d in dirs if d.endswith(layout.DETAIL_SUFFIX)]
        return out

    def test_verbose_and_debug_bind_the_entrys_detail_folder(self):
        for start, (kind, group, _tool) in KINDS.items():
            for level in ("verbose", "debug"):
                with self.subTest(start=start, level=level), mock.patch.dict(os.environ, NO_CAPS):
                    kwargs, t, existed = self.spawn(start, level=level)
                    self.assertIsNotNone(t)
                    self.assertEqual(t.kind, kind)
                    binds = _detail_binds(kwargs)
                    expected = cm.join_host_path(HOST_ROOT, "projects", PID, group, f"{t.stem}.detail")
                    self.assertEqual(binds, {expected: {"bind": "/app/run-logs", "mode": "rw"}})
                    self.assertEqual(existed, [True], "made before containers.run, never by Docker")
                    folder = os.path.join(self.root, "projects", PID, group, f"{t.stem}.detail")
                    self.assertEqual(stat.S_IMODE(os.lstat(folder).st_mode), 0o755)
                    env = kwargs["environment"]
                    self.assertEqual(env["REDAMON_LOG_LEVEL"], level)
                    self.assertEqual(env["REDAMON_DETAIL_DIR"], "/app/run-logs")
                    self.assertEqual((env["LOGS_DETAIL_MAX_FILE_MB"], env["LOGS_DETAIL_MAX_RUN_MB"]),
                                     ("32", "512"))
                    meta = t.writer.meta()
                    self.assertEqual((meta["level"], meta["detail"]), (level, "raw"))
                    self.assertTrue(t.detail)

    def test_the_orchestrators_caps_reach_the_scan(self):
        with mock.patch.dict(os.environ, {"LOGS_DETAIL_MAX_FILE_MB": "7", "LOGS_DETAIL_MAX_RUN_MB": "90"}):
            kwargs, _t, _e = self.spawn("start_gvm_scan", level="debug")
        env = kwargs["environment"]
        self.assertEqual((env["LOGS_DETAIL_MAX_FILE_MB"], env["LOGS_DETAIL_MAX_RUN_MB"]), ("7", "90"))

    def test_normal_binds_nothing_and_says_normal(self):
        for start in KINDS:
            with self.subTest(start=start):
                kwargs, t, existed = self.spawn(start, level="normal")
                self.assertEqual(_detail_binds(kwargs), {})
                self.assertEqual(existed, [])
                self.assertEqual(kwargs["environment"]["REDAMON_LOG_LEVEL"], "normal")
                for key in ("REDAMON_DETAIL_DIR", "LOGS_DETAIL_MAX_FILE_MB", "LOGS_DETAIL_MAX_RUN_MB"):
                    self.assertNotIn(key, kwargs["environment"])
                meta = t.writer.meta()
                self.assertEqual((meta["level"], meta["detail"]), ("normal", "none"))
        self.assertEqual(self.detail_folders(), [])

    def test_an_unknown_host_path_binds_nothing_and_forces_normal(self):
        for start in KINDS:
            with self.subTest(start=start):
                kwargs, t, _e = self.spawn(start, level="debug", host_root="")
                self.assertEqual(_detail_binds(kwargs), {})
                self.assertEqual(kwargs["environment"]["REDAMON_LOG_LEVEL"], "normal")
                self.assertNotIn("REDAMON_DETAIL_DIR", kwargs["environment"])
                meta = t.writer.meta()
                self.assertEqual((meta["level"], meta["detail"]), ("normal", "none"))
        self.assertEqual(self.detail_folders(), [], "no folder Docker could not be told about")

    def test_a_group_turned_off_binds_nothing_and_tracks_nothing(self):
        for start in KINDS:
            with self.subTest(start=start):
                kwargs, t, _e = self.spawn(start, level="debug", enabled=False)
                self.assertIsNone(t)
                self.assertEqual(_detail_binds(kwargs), {})
                self.assertEqual(kwargs["environment"]["REDAMON_LOG_LEVEL"], "normal")
        self.assertEqual(self.detail_folders(), [])

    def test_a_windows_host_root_is_joined_with_its_own_separator(self):
        kwargs, t, existed = self.spawn("start_gvm_scan", level="verbose", host_root=WINDOWS_HOST_ROOT)
        expected = f"{WINDOWS_HOST_ROOT}\\projects\\{PID}\\gvm\\{t.stem}.detail"
        self.assertEqual(list(_detail_binds(kwargs)), [expected])
        self.assertEqual(existed, [True])

    def test_trufflehogs_detail_folder_belongs_to_its_non_root_uid(self):
        chowned = []
        with mock.patch.object(layout.os, "fchown", lambda fd, uid, gid: chowned.append((uid, gid))):
            kwargs, t, existed = self.spawn("start_trufflehog", level="debug")
        self.assertEqual(existed, [True])
        self.assertIn((cm.TRUFFLEHOG_CONTAINER_UID, cm.TRUFFLEHOG_CONTAINER_UID), chowned)
        # Still no cap_drop change, no tmpfs added: only the bind and the env.
        self.assertEqual(kwargs["cap_drop"], ["ALL"])
        self.assertNotIn(layout.DETAIL_MOUNT, kwargs["tmpfs"])
        self.assertEqual(t.writer.meta()["detail"], "raw")

    def test_no_spawn_adds_a_hardening_flag(self):
        for start in KINDS:
            with self.subTest(start=start):
                kwargs, _t, _e = self.spawn(start, level="debug")
                self.assertNotIn("security_opt", kwargs)
                if start != "start_trufflehog":
                    self.assertNotIn("cap_drop", kwargs)
                    self.assertNotIn("tmpfs", kwargs)


if __name__ == "__main__":
    unittest.main()
