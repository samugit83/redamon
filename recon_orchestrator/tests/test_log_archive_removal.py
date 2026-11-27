"""Every removal of a scan container finalizes its saved log first.

A removed container's Docker log is gone for good, so `_discard` hands the
container to the archiver before it removes it. The two paths that end most
scans: a stop from the UI (`_end_run_container`, which marks the container as
stopping before its SIGTERM so the 143 reads `stopped`) and the status sync that
removes a finished container (`completed`). The static guard that every removal
goes through `_discard` is tests/test_scan_containers_leave_no_volumes.py.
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
from models import ReconState, ReconStatus
from tests.log_archive_fakes import FakeLogClient, FakeLogContainer, marked_stopping_guard, stamp

PID = "p1"
RUN = "11111111-aaaa-4000-8000-000000000001"


class _Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.recon = FakeLogContainer("c-recon", f"redamon-recon-{PID}",
                                      cm.run_labels(PID, RUN, "full_recon"))
        self.client = FakeLogClient([self.recon])
        self.archiver = arch.LogArchiver(self.client, self.root)
        self.addCleanup(self.archiver.executor.shutdown, False)
        arch.install(self.archiver)
        self.addCleanup(arch.uninstall)
        self.entry = self.archiver.track(self.recon, "full_recon", PID, RUN, "u1")
        self.unmarked = []
        self.recon.signal_guard = marked_stopping_guard(self.archiver, self.unmarked)
        m = cm.ContainerManager.__new__(cm.ContainerManager)
        m.client = self.client
        m.running_states = {}
        m.partial_recon_states = {}
        m._docker_op_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="docker-op")
        self.addCleanup(m._docker_op_executor.shutdown, False)
        self.m = m

    def meta(self):
        group, stem = self.entry.split("/")
        with open(os.path.join(self.root, "projects", PID, group, f"{stem}.meta.json")) as f:
            return json.load(f)

    def lines(self):
        group, stem = self.entry.split("/")
        with open(os.path.join(self.root, "projects", PID, group, f"{stem}.log")) as f:
            return f.read().splitlines()


class TestRemovalFinalizes(_Base):
    def test_a_stop_from_the_ui_saves_the_log_as_stopped(self):
        self.recon.emit(stamp(0), "[*] scanning")
        self.archiver.tick()
        self.recon.emit(stamp(1), "[!] SIGTERM: draining")

        with mock.patch.object(cm, "STOP_TOOL_SWEEP_INTERVAL_S", 0.01):
            code = asyncio.run(self.m._end_run_container(
                ("full_recon", PID), "c-recon", RUN, "recon", graceful=True, grace=2.0))

        self.assertEqual(code, 143)
        self.assertEqual(self.unmarked, [], "the stop was marked only after the SIGTERM")
        self.assertEqual(self.recon.verbs.count("kill:SIGTERM"), 1)
        self.assertEqual(self.recon.verbs[-1], ("remove", True, True))
        m = self.meta()
        self.assertEqual((m["status"], m["exit_code"]), ("stopped", 143))
        self.assertEqual(self.lines(), [f"{stamp(0)} [*] scanning", f"{stamp(1)} [!] SIGTERM: draining"])
        self.assertEqual(self.archiver.tracked_ids(), set())

    def test_a_hard_stop_saves_the_sigkill_as_stopped(self):
        with mock.patch.object(cm, "STOP_TOOL_SWEEP_INTERVAL_S", 0.01):
            code = asyncio.run(self.m._end_run_container(
                ("full_recon", PID), "c-recon", RUN, "recon", graceful=False, grace=2.0))
        self.assertEqual(code, 137)
        self.assertEqual(self.unmarked, [], "the stop was marked only after the SIGKILL")
        self.assertEqual((self.meta()["status"], self.meta()["exit_code"]), ("stopped", 137))

    def test_a_status_sync_removal_saves_the_log_as_completed(self):
        self.m.running_states[PID] = ReconState(project_id=PID, status=ReconStatus.RUNNING,
                                                container_id="c-recon")
        self.recon.emit(stamp(0), "[+] done")
        self.recon.exit(0)
        state = self.m._get_status_sync(PID)
        self.assertEqual(state.status, ReconStatus.COMPLETED)
        self.assertEqual(self.recon.verbs[-1], ("remove", False, True))
        m = self.meta()
        self.assertEqual((m["status"], m["exit_code"]), ("completed", 0))
        self.assertEqual(self.lines(), [f"{stamp(0)} [+] done"])

    def test_discard_still_removes_when_the_archive_is_off(self):
        arch.uninstall()
        c = FakeLogContainer("c-tool", "naabu")
        cm._discard(c, force=True)
        self.assertEqual(c.verbs, [("remove", True, True)])
        self.assertEqual(c.log_calls, [])


if __name__ == "__main__":
    unittest.main()
