"""A stop from the UI saves every scan kind's log as `stopped`.

Full and partial recon stop through _end_run_container (tests/test_log_archive_removal.py).
The other five kinds stop with `container.stop()` then `_discard`, and their
scanners end in different ways on the SIGTERM: GVM turns it into a
KeyboardInterrupt and exits 130, GitHub hunt catches it and can exit 0, the rest
exit 143, or 137 when the grace runs out. Each stop marks the container as
stopping before the signal, so the saved status is `stopped` whatever the code.
Each test drives the real stop method against a fake container.
"""
import asyncio
import json
import os
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import container_manager as cm
from log_archive import archiver as arch
from models import (AiAttackSurfaceState, AiAttackSurfaceStatus, GithubHuntState, GithubHuntStatus,
                    GvmState, GvmStatus, SupplyChainState, SupplyChainStatus, TrufflehogState,
                    TrufflehogStatus)
from tests.log_archive_fakes import FakeLogClient, FakeLogContainer, marked_stopping_guard, stamp

PID = "p1"
RUN_ID = "11111111-aaaa-4000-8000-000000000001"
LOG_ID = "0123456789abcdef0123456789abcdef"


class _Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.client = FakeLogClient()
        self.archiver = arch.LogArchiver(self.client, self.root)
        self.addCleanup(self.archiver.executor.shutdown, False)
        arch.install(self.archiver)
        self.addCleanup(arch.uninstall)
        m = cm.ContainerManager.__new__(cm.ContainerManager)
        m.client = self.client
        m.local_llm_manager = None
        m.ai_attack_states, m.gvm_states, m.github_hunt_states = {}, {}, {}
        m.supply_chain_states, m.trufflehog_states = {}, {}
        m._docker_op_executor = ThreadPoolExecutor(max_workers=2)
        self.addCleanup(m._docker_op_executor.shutdown, False)
        self.m = m
        self.unmarked = []

    def container(self, cid, name, kind, ident, stop_exit, tool=None):
        c = self.client.containers.add(FakeLogContainer(cid, name, cm.run_labels(PID, ident, kind)))
        c.stop_exit = stop_exit
        c.signal_guard = marked_stopping_guard(self.archiver, self.unmarked)
        c.emit(stamp(0), f"[*] {kind} running")
        entry = self.archiver.track(c, kind, PID, ident, "u1", tool=tool)
        self.archiver.tick()
        return c, entry

    def assertStopped(self, c, entry, exit_code):
        self.assertEqual(self.unmarked, [], "the stop was marked only after the signal")
        group, stem = entry.split("/")
        with open(os.path.join(self.root, "projects", PID, group, f"{stem}.meta.json")) as f:
            meta = json.load(f)
        self.assertEqual((meta["status"], meta["exit_code"]), ("stopped", exit_code))
        self.assertEqual(c.verbs[c.verbs.index("stop"):], ["stop", "reload", ("remove", False, True)])
        self.assertEqual(self.archiver.tracked_ids(), set())


class TestEveryStopReadsStopped(_Base):
    def test_ai_attack(self):
        c, entry = self.container("c-ai", f"redamon-ai-attack-{PID}-11111111", "ai_attack",
                                  RUN_ID, 143, tool="garak")
        state = AiAttackSurfaceState(project_id=PID, run_id=RUN_ID, tool="garak",
                                     status=AiAttackSurfaceStatus.RUNNING, container_id="c-ai")
        self.m.ai_attack_states = {PID: {RUN_ID: state}}
        self.m.get_ai_attack_surface_status = mock.AsyncMock(return_value=state)
        with mock.patch.object(arch, "AI_ATTACK_OUTPUT_ROOT", self.root):
            asyncio.run(self.m.stop_ai_attack_surface(PID, RUN_ID))
        self.assertStopped(c, entry, 143)

    def test_gvm_exits_130_on_the_sigterm(self):
        c, entry = self.container("c-gvm", f"redamon-gvm-{PID}", "gvm", LOG_ID, 130)
        state = GvmState(project_id=PID, status=GvmStatus.RUNNING, container_id="c-gvm")
        self.m.gvm_states = {PID: state}
        self.m.get_gvm_status = mock.AsyncMock(return_value=state)
        asyncio.run(self.m.stop_gvm_scan(PID, timeout=1, ingest=False))
        self.assertStopped(c, entry, 130)

    def test_github_hunt_can_exit_0_on_the_sigterm(self):
        c, entry = self.container("c-gh", f"redamon-github-hunt-{PID}", "github_hunt", LOG_ID, 0)
        state = GithubHuntState(project_id=PID, status=GithubHuntStatus.RUNNING, container_id="c-gh")
        self.m.github_hunt_states = {PID: state}
        self.m.get_github_hunt_status = mock.AsyncMock(return_value=state)
        asyncio.run(self.m.stop_github_hunt(PID, timeout=1, ingest=False))
        self.assertStopped(c, entry, 0)

    def test_supply_chain(self):
        c, entry = self.container("c-sc", f"redamon-supply-chain-{PID}", "supply_chain", LOG_ID, 143)
        state = SupplyChainState(project_id=PID, status=SupplyChainStatus.RUNNING, container_id="c-sc")
        self.m.supply_chain_states = {PID: state}
        self.m.get_supply_chain_status = mock.AsyncMock(return_value=state)
        asyncio.run(self.m.stop_supply_chain(PID, timeout=1))
        self.assertStopped(c, entry, 143)

    def test_trufflehog_killed_at_the_end_of_its_grace(self):
        c, entry = self.container("c-th", f"redamon-trufflehog-{PID}-git", "trufflehog", LOG_ID, 137,
                                  tool="git")
        state = TrufflehogState(project_id=PID, status=TrufflehogStatus.RUNNING, user_id="u1",
                                source="git", run_id="git", container_id="c-th")
        self.m.trufflehog_states = {PID: {"git": state}}
        self.m.get_trufflehog_status = mock.AsyncMock(return_value=state)
        self.m._ingest_trufflehog = lambda s: None
        asyncio.run(self.m.stop_trufflehog(PID, "git", timeout=1))
        self.assertStopped(c, entry, 137)

    def test_without_the_mark_the_same_exit_reads_failed(self):
        c, entry = self.container("c-gvm", f"redamon-gvm-{PID}", "gvm", LOG_ID, 130)
        c.signal_guard = None
        c.stop()  # the scanner died with 130 on its own: no stop asked for it
        cm._discard(c)
        group, stem = entry.split("/")
        with open(os.path.join(self.root, "projects", PID, group, f"{stem}.meta.json")) as f:
            self.assertEqual(json.load(f)["status"], "failed")


if __name__ == "__main__":
    unittest.main()
