"""Raw detail is never served while its scan can still write it.

A scan writes its detail raw; the sweeper redacts the folder once the scan has
ended and only then marks it `redacted`, the one state the file service serves.
If the sweeper took a scan for ended while its container still ran, every line
the scan wrote afterwards (recon reopens tools.jsonl to append and makes a new
.out per tool run) would sit raw in a folder whose meta says `redacted`. Three
layers stop it, driven here end to end through the real archiver, sweeper and
file service over a fake Docker:

  * adoption after a restart takes back a live container whose entry exists,
    whatever the group's switch says now (the switch decides new entries only);
  * the sweeper never redacts the folder of a run Docker still lists as live,
    and redacts nothing in a round where Docker cannot be asked;
  * the file service never serves the detail of an entry the archive tracks.

The scan's writes below do what recon's tool_log does (an O_APPEND reopen of
tools.jsonl, one new .out per tool run). The secrets are made-up placeholders.
"""
import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from unittest import mock

import container_manager as cm
from log_archive import archiver as arch
from log_archive import layout, policy, retention, service
from log_archive.policy import GroupPolicy
from tests.log_archive_fakes import FakeLogClient, FakeLogContainer, stamp

PID = "p1"
RUN_ID = "11111111-aaaa-4000-8000-000000000001"


def scan_records(detail: str, seq: int, secret: str) -> None:
    """One tool run recorded the way recon's tool_log records it at Debug."""
    fd = os.open(os.path.join(detail, "tools.jsonl"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        line = {"seq": seq, "tool": "curl", "rc": 0, "stderr_tail": f"Set-Cookie: sid={secret}"}
        os.write(fd, json.dumps(line).encode() + b"\n")
    finally:
        os.close(fd)
    with open(os.path.join(detail, f"{seq:04d}_curl.out"), "wb") as f:
        f.write(f"HTTP/1.1 200 OK\r\nCookie: sid={secret}\r\n".encode())


class _Stack(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, self.root, True)
        for patcher in (mock.patch.object(layout, "LOGS_ROOT", self.root),
                        mock.patch.dict(os.environ, {"LOGS_QUOTA_GB": "0"}),
                        mock.patch.dict(layout._deleted, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(policy.set_fetcher, None)
        self.addCleanup(arch.uninstall)
        self.client = FakeLogClient()

    def at(self, enabled=True, level="debug"):
        policy.set_fetcher(lambda ids: {p: {"recon": GroupPolicy(enabled=enabled, level=level)} for p in ids})

    def archiver(self):
        a = arch.LogArchiver(self.client, self.root, host_root="/srv/redamon/logs")
        self.addCleanup(a.executor.shutdown, False)
        return a

    def sweeper(self):
        s = retention.Sweeper(self.root, lookup=lambda **kw: None)
        self.addCleanup(s.executor.shutdown, wait=False)
        return s

    def start_debug_scan(self):
        """A Debug recon scan planned, spawned and tracked; (archiver, container, stem, detail)."""
        self.at(enabled=True)
        a = self.archiver()
        arch.install(a)
        plan = a.plan("full_recon", PID, RUN_ID)
        self.assertEqual(plan.detail, "raw")
        c = self.client.containers.add(FakeLogContainer(
            "c-recon", f"redamon-recon-{PID}", cm.run_labels(PID, RUN_ID, "full_recon")))
        a.track(c, "full_recon", PID, RUN_ID, "u1", plan=plan)
        c.emit(stamp(0), "banner")
        a.tick()
        detail = os.path.join(self.root, "projects", PID, "recon", f"{plan.stem}.detail")
        return a, c, plan.stem, detail

    def restart(self, old):
        """Orchestrator shutdown (entries stay `running`), then a new archive adopts."""
        old.flush_all()
        arch.uninstall(old)
        new = self.archiver()
        new.adopt()
        arch.install(new)
        return new

    def served(self, stem) -> dict:
        data = b"".join(service.stream_zip(PID, service.plan_zip(PID, [f"recon/{stem}"])))
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return {name: zf.read(name) for name in zf.namelist()}

    def meta(self, stem) -> dict:
        with open(os.path.join(self.root, "projects", PID, "recon", f"{stem}.meta.json")) as f:
            return json.load(f)

    def assert_no_secret_served(self, stem, *secrets):
        everything = b"".join(self.served(stem).values())
        for secret in secrets:
            self.assertNotIn(secret.encode(), everything, f"{secret} was served raw")


class TestRawDetailIsNeverServed(_Stack):
    def test_a_restart_with_the_group_switched_off_serves_no_raw_line(self):
        a1, c, stem, detail = self.start_debug_scan()
        scan_records(detail, 1, "BEFORE_SECRET_1")
        # The person turns the recon group off; the orchestrator restarts.
        self.at(enabled=False)
        a2 = self.restart(a1)
        self.sweeper().sweep()
        scan_records(detail, 2, "AFTER_SECRET_2")
        self.assert_no_secret_served(stem, "BEFORE_SECRET_1", "AFTER_SECRET_2")
        self.assertEqual(a2.tracked_ids(), {f"recon/{stem}"}, "a live scan with an entry is adopted")
        self.assertEqual(self.meta(stem)["detail"], "raw")
        # The scan ends: its entry is finalized, then redacted, then served.
        c.exit(0)
        a2.tick()
        self.assertEqual(self.sweeper().redact_details()["detail_redacted"], 1)
        members = self.served(stem)
        self.assertIn(f"recon/{stem}.detail/tools.jsonl", members)
        for line in members[f"recon/{stem}.detail/tools.jsonl"].splitlines():
            json.loads(line)
        self.assert_no_secret_served(stem, "BEFORE_SECRET_1", "AFTER_SECRET_2")

    def test_an_unavailable_entry_whose_scan_still_runs_serves_no_raw_line(self):
        a1, c, stem, detail = self.start_debug_scan()
        scan_records(detail, 1, "BEFORE_SECRET_1")
        (t,) = a1._tracked.values()
        t.writer.mark_unavailable("a transient disk error")  # the scan goes on
        a2 = self.restart(a1)
        self.assertEqual(a2.tracked_ids(), set(), "an unavailable entry is not resumed")
        summary = self.sweeper().redact_details()
        self.assertEqual((summary["detail_redacted"], summary["detail_waiting"]), (0, 1))
        scan_records(detail, 2, "AFTER_SECRET_2")
        self.assert_no_secret_served(stem, "BEFORE_SECRET_1", "AFTER_SECRET_2")
        self.assertEqual(self.meta(stem)["detail"], "raw")
        # Once Docker no longer lists the run as live, the folder is redacted.
        c.exit(1)
        self.assertEqual(self.sweeper().redact_details()["detail_redacted"], 1)
        self.assertIn(f"recon/{stem}.detail/0002_curl.out", self.served(stem))
        self.assert_no_secret_served(stem, "BEFORE_SECRET_1", "AFTER_SECRET_2")

    def test_a_round_where_docker_cannot_be_asked_redacts_nothing(self):
        a1, c, stem, detail = self.start_debug_scan()
        scan_records(detail, 1, "SECRET_1")
        c.exit(0)
        a1.tick()
        self.assertEqual(self.meta(stem)["status"], "completed")
        self.client.containers.list_error = RuntimeError("daemon not answering")
        s = self.sweeper()
        with self.assertLogs(arch.logger, "WARNING"):
            summary = s.redact_details()
        self.assertEqual((summary["detail_redacted"], summary["detail_waiting"]), (0, 1))
        self.assertEqual(self.meta(stem)["detail"], "raw")
        self.assertTrue(s.detail_due(), "tried again a minute later")
        self.client.containers.list_error = None
        self.assertEqual(s.redact_details()["detail_redacted"], 1)
        self.assert_no_secret_served(stem, "SECRET_1")


class TestAdoptionAndTheSwitch(_Stack):
    def test_the_switch_decides_new_entries_only(self):
        a1, c, stem, _detail = self.start_debug_scan()
        newcomer = self.client.containers.add(FakeLogContainer(
            "c-gvm", f"redamon-gvm-{PID}", cm.run_labels(PID, "0" * 32, "gvm")))
        newcomer.emit(stamp(0), "started before the upgrade")
        policy.set_fetcher(lambda ids: {p: {"recon": GroupPolicy(enabled=False),
                                            "gvm": GroupPolicy(enabled=False)} for p in ids})
        a2 = self.restart(a1)
        self.assertEqual(a2.tracked_ids(), {f"recon/{stem}"})
        self.assertFalse(os.path.exists(os.path.join(self.root, "projects", PID, "gvm")),
                         "no entry is created for a group that is off")


if __name__ == "__main__":
    unittest.main()
