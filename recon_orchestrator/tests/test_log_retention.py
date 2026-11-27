"""The hourly sweeper (log_archive.retention): detail redaction, compression,
retention per group, gone projects, orphan chat logs, unassigned/ and the
instance quota.

It must never delete on missing information: no policies means no sweep, no
lookup answer means no gone-project or orphan step, and an entry the archiver
tracks is never touched whatever its meta says. Time is a fixed clock and every
file's mtime is set, so each test says exactly how old everything is.

The detail a scan wrote raw is rewritten through the redaction module once the
scan has ended, and only then marked `redacted`, the one state the file service
serves. The secrets below are made-up placeholders in real secret shapes.
"""
import gzip
import io
import json
import logging
import os
import shutil
import stat
import tempfile
import threading
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from log_archive import archiver as arch
from log_archive import layout, policy, retention

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc).timestamp()
DAY = 86400
PID = "cmprojectaaaaaaaaaaaaaaaaa"
OTHER = "cmprojectbbbbbbbbbbbbbbbbb"
THIRD = "cmprojectccccccccccccccccc"


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeArchiver:
    def __init__(self):
        self.tracked = set()
        self.writing_detail = False
        self.detail_ended = False
        # {project id: run ids} Docker lists as live; None when it cannot be asked.
        self.live = {}

    def is_tracked(self, project_id, group, stem):
        return (project_id, group, stem) in self.tracked

    def detail_running(self):
        return self.writing_detail

    def take_detail_ended(self):
        ended, self.detail_ended = self.detail_ended, False
        return ended

    def live_runs(self):
        return self.live

    def tracked_ids(self, project_id=None):
        return {f"{g}/{s}" for p, g, s in self.tracked if project_id is None or p == project_id}

    def untrack_project(self, project_id):
        self.tracked = {t for t in self.tracked if t[0] != project_id}
        return []


class _Root(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.arch = FakeArchiver()
        self.lookups = []
        self.answer = {"sessions": {}, "projects": {}}
        for target, name, value in ((layout, "LOGS_ROOT", self.root), (arch, "_current", self.arch)):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for patcher in (mock.patch.dict(os.environ, {"LOGS_QUOTA_GB": "0"}),
                        mock.patch.dict(layout._deleted, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        policy.set_fetcher(None)
        self.addCleanup(policy.set_fetcher, None)

    def lookup(self, session_ids=(), project_ids=()):
        self.lookups.append((sorted(session_ids), sorted(project_ids)))
        return self.answer

    def sweeper(self, **kw):
        s = retention.Sweeper(self.root, lookup=self.lookup, clock=lambda: NOW, **kw)
        self.addCleanup(s.executor.shutdown, wait=False)
        return s

    def sweep(self):
        return self.sweeper().sweep()

    @staticmethod
    def age(path, seconds):
        t = NOW - seconds
        os.utime(path, (t, t), follow_symlinks=False)

    def group_dir(self, group, pid=PID) -> Path:
        path = Path(self.root, "projects", pid, group)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def scan_entry(self, group, stem, *, finished_ago=None, size=100, meta=True, mtime_ago=0, pid=PID):
        d = self.group_dir(group, pid)
        log = d / f"{stem}.log"
        log.write_bytes(b"".join(b"%08d line\n" % i for i in range(size // 14 + 1))[:size])
        self.age(log, mtime_ago)
        if meta:
            m = {"schema": 1, "id": f"{group}/{stem}", "status": "completed", "compressed": False,
                 "finished_at": iso(NOW - finished_ago) if finished_ago is not None else None}
            (d / f"{stem}.meta.json").write_text(json.dumps(m))
            self.age(d / f"{stem}.meta.json", mtime_ago)
        return d

    def agent_folder(self, sid, *, mtime_ago, meta=None, pid=PID, root_parts=None):
        d = Path(self.root, *(root_parts or ("projects", pid, "agent")), sid)
        d.mkdir(parents=True)
        (d / "session.log").write_text("a line\n")
        (d / "events.jsonl").write_text("{}\n")
        if meta is not None:
            (d / "meta.json").write_text(json.dumps(meta))
        for p in d.iterdir():
            self.age(p, mtime_ago)
        self.age(d, mtime_ago)
        return d


class TestCompression(_Root):
    def test_a_finished_log_over_one_mb_is_gzipped_and_its_meta_says_so(self):
        d = self.scan_entry("recon", "20260101T000000Z_r1", finished_ago=3600, size=2 * 1024 * 1024)
        original = (d / "20260101T000000Z_r1.log").read_bytes()
        self.assertEqual(self.sweep()["compressed"], 1)
        self.assertFalse((d / "20260101T000000Z_r1.log").exists())
        self.assertEqual(gzip.decompress((d / "20260101T000000Z_r1.log.gz").read_bytes()), original)
        meta = json.loads((d / "20260101T000000Z_r1.meta.json").read_text())
        self.assertTrue(meta["compressed"])
        self.assertEqual(sorted(p.name for p in d.iterdir()),
                         ["20260101T000000Z_r1.log.gz", "20260101T000000Z_r1.meta.json"])

    def test_small_recent_tracked_and_agent_files_are_left_as_written(self):
        big = 2 * 1024 * 1024
        small = self.scan_entry("gvm", "20260101T000000Z_small", finished_ago=3600, size=1000)
        recent = self.scan_entry("gvm", "20260101T000000Z_recent", finished_ago=300, size=big)
        running = self.scan_entry("gvm", "20260101T000000Z_running", finished_ago=3600, size=big)
        self.arch.tracked.add((PID, "gvm", "20260101T000000Z_running"))
        triage = self.group_dir("triage")
        (triage / "20260101T000000Z_t1.log").write_bytes(b"t" * big)
        self.age(triage / "20260101T000000Z_t1.log", 3 * DAY)
        agent = self.agent_folder("session_1", mtime_ago=3 * DAY)
        (agent / "session.log").write_bytes(b"a" * big)
        self.age(agent / "session.log", 3 * DAY)
        self.assertEqual(self.sweep()["compressed"], 0)
        for d, stem in ((small, "20260101T000000Z_small"), (recent, "20260101T000000Z_recent"),
                        (running, "20260101T000000Z_running")):
            self.assertTrue((d / f"{stem}.log").exists(), stem)
            self.assertFalse((d / f"{stem}.log.gz").exists(), stem)
        self.assertTrue((triage / "20260101T000000Z_t1.log").exists())
        self.assertEqual([p.name for p in triage.iterdir()], ["20260101T000000Z_t1.log"])
        self.assertFalse((agent / "session.log.gz").exists())


class TestRetention(_Root):
    def fetch(self, groups):
        def fetcher(pids):
            return {pid: {g: policy.GroupPolicy(retention_days=d) for g, d in groups.items()} for pid in pids}
        policy.set_fetcher(fetcher)

    def test_each_group_keeps_its_own_days_and_zero_keeps_forever(self):
        self.fetch({"recon": 10, "gvm": 0})
        recon = self.scan_entry("recon", "20260101T000000Z_old", finished_ago=11 * DAY)
        self.scan_entry("recon", "20260101T000000Z_new", finished_ago=9 * DAY)
        detail = recon / "20260101T000000Z_old.detail"
        detail.mkdir()
        (detail / "tools.jsonl").write_text("{}")
        gvm = self.scan_entry("gvm", "20260101T000000Z_forever", finished_ago=900 * DAY)
        # The other groups keep the default, 30 days.
        hunt = self.scan_entry("github_hunt", "20260101T000000Z_h", finished_ago=31 * DAY)
        self.assertEqual(self.sweep()["expired"], 2)
        self.assertEqual(sorted(p.name for p in recon.iterdir()),
                         ["20260101T000000Z_new.log", "20260101T000000Z_new.meta.json"])
        self.assertTrue((gvm / "20260101T000000Z_forever.log").exists())
        self.assertEqual(list(hunt.iterdir()), [])

    def test_a_tracked_entry_is_never_deleted_whatever_its_meta_says(self):
        d = self.scan_entry("recon", "20260101T000000Z_live", finished_ago=400 * DAY, mtime_ago=400 * DAY)
        self.arch.tracked.add((PID, "recon", "20260101T000000Z_live"))
        with mock.patch.dict(os.environ, {"LOGS_QUOTA_GB": repr(100 / 1024 ** 3)}):
            summary = self.sweep()
        self.assertEqual((summary["expired"], summary["quota_deleted"]), (0, 0))
        self.assertTrue((d / "20260101T000000Z_live.log").exists())

    def test_an_entry_without_a_finish_time_ages_from_its_files(self):
        d = self.scan_entry("recon", "20260101T000000Z_nometa", meta=False, mtime_ago=31 * DAY)
        self.sweep()
        self.assertFalse((d / "20260101T000000Z_nometa.log").exists())

    def test_a_migrated_folder_with_old_mtimes_survives_its_first_sweep(self):
        kept = self.agent_folder("session_migrated", mtime_ago=200 * DAY, meta={
            "session_id": "session_migrated", "migrated": True, "migrated_at": iso(NOW - DAY)})
        gone = self.agent_folder("session_old", mtime_ago=200 * DAY, meta={"session_id": "session_old"})
        self.answer = {"sessions": {"session_migrated": PID, "session_old": PID}, "projects": {PID: True}}
        self.sweep()
        self.assertTrue(kept.exists())
        self.assertFalse(gone.exists())

    def test_triage_and_codefix_entries_age_from_their_newest_file(self):
        triage = self.group_dir("triage")
        for name, ago in (("20260101T000000Z_t1.log", 40 * DAY), ("20260101T000000Z_t1.log.1", 40 * DAY),
                          ("20260101T000000Z_t2.log", 40 * DAY), ("20260101T000000Z_t2.log.1", 2 * DAY)):
            (triage / name).write_text("x")
            self.age(triage / name, ago)
        self.sweep()
        self.assertEqual(sorted(p.name for p in triage.iterdir()),
                         ["20260101T000000Z_t2.log", "20260101T000000Z_t2.log.1"])


class TestPoliciesFromTheWebapp(_Root):
    """The sweep through the real fetch (policy.fetch_from_webapp), its answer in
    the policies route's own shape."""

    def setUp(self):
        super().setUp()
        patcher = mock.patch.dict(os.environ, {"WEBAPP_API_URL": "http://webapp.test:3000",
                                               "INTERNAL_API_KEY": "test-internal-key"})
        patcher.start()
        self.addCleanup(patcher.stop)
        policy.set_fetcher(policy.fetch_from_webapp)
        self.asked = []

    def route(self, projects):
        """request_json answering with {pid: columns} (each column not named at its
        default); a pid mapped to None is left out of the answer."""
        def request_json(url, key, method="GET", payload=None, timeout=15.0, tag="webapp"):
            ids = url.split("projectIds=", 1)[1].split("%2C")
            self.asked.append(ids)
            answer = {}
            for pid in ids:
                columns = projects.get(pid, {})
                if columns is None:
                    continue
                entry = {"exists": True}
                for stem in policy.COLUMN_STEMS.values():
                    entry.update({f"log{stem}Enabled": True, f"log{stem}Level": "normal",
                                  f"log{stem}RetentionDays": 30})
                entry.update(columns)
                answer[pid] = entry
            return {"projects": answer}
        return mock.patch.object(policy.webapp_client, "request_json", request_json)

    def test_each_project_and_group_keeps_its_own_days(self):
        recon = self.scan_entry("recon", "20260101T000000Z_r", finished_ago=11 * DAY)
        recon_kept = self.scan_entry("recon", "20260101T000000Z_r", finished_ago=11 * DAY, pid=OTHER)
        gvm = self.scan_entry("gvm", "20260101T000000Z_g", finished_ago=900 * DAY)
        hunt = self.scan_entry("github_hunt", "20260101T000000Z_h", finished_ago=31 * DAY)
        chat = self.agent_folder("session_week", mtime_ago=6 * DAY)
        self.answer = {"sessions": {"session_week": PID}, "projects": {PID: True, OTHER: True}}
        with self.route({PID: {"logReconRetentionDays": 10, "logGvmRetentionDays": 0,
                               "logAgentRetentionDays": 5},
                         OTHER: {"logReconRetentionDays": 0}}):
            summary = self.sweep()
        self.assertEqual(sorted(self.asked[0]), sorted([PID, OTHER]))
        self.assertEqual(summary["expired"], 3)
        self.assertEqual(list(recon.iterdir()), [])
        self.assertTrue((recon_kept / "20260101T000000Z_r.log").exists(), "0 keeps it forever")
        self.assertTrue((gvm / "20260101T000000Z_g.log").exists(), "0 keeps it forever")
        self.assertEqual(list(hunt.iterdir()), [], "the default, 30 days")
        self.assertFalse(chat.exists(), "the agent group's own 5 days")

    def test_an_outage_or_a_partial_answer_skips_the_whole_sweep(self):
        d = self.scan_entry("recon", "20260101T000000Z_r", finished_ago=400 * DAY, mtime_ago=400 * DAY)
        self.scan_entry("recon", "20260101T000000Z_o", finished_ago=400 * DAY, mtime_ago=400 * DAY, pid=OTHER)
        ua = self.agent_folder("s_old", mtime_ago=100 * DAY, root_parts=("unassigned", "agent"),
                               meta={"moved_at": iso(NOW - 100 * DAY)})
        outages = (mock.patch.object(policy.webapp_client, "request_json", lambda *a, **k: None),
                   self.route({PID: {}, OTHER: None}))
        for outage in outages:
            policy.invalidate()
            with self.subTest(outage=outage), outage, self.assertLogs(retention.logger, "WARNING"):
                summary = self.sweep()
            self.assertEqual(summary["skipped"], "policy")
            self.assertTrue((d / "20260101T000000Z_r.log").exists())
            self.assertTrue(ua.exists())
            self.assertEqual(self.lookups, [], "nor is the lookup asked")


class TestGoneProjectsAndOrphans(_Root):
    def test_a_gone_project_older_than_a_day_is_removed(self):
        for pid, ago in ((PID, 2 * DAY), (OTHER, 3600), (THIRD, 5 * DAY)):
            self.scan_entry("recon", "20260101T000000Z_r", finished_ago=ago, mtime_ago=ago, pid=pid)
        self.age(Path(self.root, "projects", PID), 2 * DAY)
        fourth = "cmprojectddddddddddddddddd"
        self.scan_entry("recon", "20260101T000000Z_r", finished_ago=5 * DAY, mtime_ago=5 * DAY, pid=fourth)
        self.answer = {"sessions": {}, "projects": {PID: False, OTHER: False, THIRD: True}}
        self.assertEqual(self.sweep()["gone_projects"], 1)
        self.assertFalse(Path(self.root, "projects", PID).exists())
        # Gone but written within the day; still there; missing from the answer.
        for pid in (OTHER, THIRD, fourth):
            self.assertTrue(Path(self.root, "projects", pid).exists(), pid)
        self.assertEqual(self.lookups[0][1], sorted([PID, OTHER, THIRD, fourth]))

    def test_an_orphan_folder_moves_to_unassigned_with_moved_at(self):
        orphan = self.agent_folder("session_orphan", mtime_ago=8 * DAY, meta={"session_id": "session_orphan"})
        owned = self.agent_folder("session_owned", mtime_ago=8 * DAY, meta={"session_id": "session_owned"})
        young = self.agent_folder("session_young", mtime_ago=6 * DAY)
        self.answer = {"sessions": {"session_owned": PID}, "projects": {PID: True}}
        self.assertEqual(self.sweep()["orphans_moved"], 1)
        self.assertFalse(orphan.exists())
        moved = Path(self.root, "unassigned", "agent", "session_orphan")
        self.assertEqual(sorted(p.name for p in moved.iterdir()), ["events.jsonl", "meta.json", "session.log"])
        meta = json.loads((moved / "meta.json").read_text())
        self.assertEqual(meta["moved_at"], iso(NOW))
        self.assertEqual(meta["session_id"], "session_orphan")
        self.assertTrue(owned.exists() and young.exists())
        self.assertEqual(self.lookups[0][0], ["session_orphan", "session_owned"])

    def test_a_meta_session_id_is_trusted_only_when_it_maps_to_its_folder(self):
        hashed = layout.route_key("chat.1/x")
        self.agent_folder(hashed, mtime_ago=8 * DAY, meta={"session_id": "chat.1/x"})
        # A meta claiming another session's id is display data, not an owner.
        self.agent_folder("session_plain", mtime_ago=8 * DAY, meta={"session_id": "session_victim"})
        forged = self.agent_folder(layout.route_key("not a safe id"), mtime_ago=8 * DAY,
                                   meta={"session_id": "session_victim"})
        self.answer = {"sessions": {"chat.1/x": PID, "session_plain": PID}, "projects": {PID: True}}
        self.assertEqual(self.sweep()["orphans_moved"], 0)
        self.assertEqual(self.lookups[0][0], ["chat.1/x", "session_plain"])
        self.assertTrue(Path(self.root, "projects", PID, "agent", hashed).exists())
        # A hashed folder whose id cannot be known is never asked about, never moved.
        self.assertTrue(forged.exists())

    def test_unassigned_is_emptied_thirty_days_after_moved_at(self):
        ua = ("unassigned", "agent")
        old = self.agent_folder("s_old", mtime_ago=10 * DAY, root_parts=ua,
                                meta={"moved_at": iso(NOW - 31 * DAY)})
        recent = self.agent_folder("s_recent", mtime_ago=100 * DAY, root_parts=ua,
                                   meta={"moved_at": iso(NOW - 29 * DAY)})
        no_meta = self.agent_folder("s_nometa", mtime_ago=31 * DAY, root_parts=ua)
        self.assertEqual(self.sweep()["unassigned_removed"], 2)
        self.assertFalse(old.exists())
        self.assertFalse(no_meta.exists())
        self.assertTrue(recent.exists())

    def test_a_lookup_outage_skips_the_lookup_steps_only(self):
        self.scan_entry("recon", "20260101T000000Z_r", finished_ago=40 * DAY, mtime_ago=40 * DAY)
        self.scan_entry("recon", "20260101T000000Z_keep", finished_ago=2 * DAY, mtime_ago=2 * DAY)
        orphan = self.agent_folder("session_orphan", mtime_ago=8 * DAY)
        self.age(Path(self.root, "projects", PID), 3 * DAY)
        self.answer = None
        with self.assertLogs(retention.logger, "WARNING") as logged:
            summary = self.sweep()
        self.assertEqual((summary["gone_projects"], summary["orphans_moved"], summary["expired"]), (0, 0, 1))
        self.assertTrue(orphan.exists())
        self.assertTrue(Path(self.root, "projects", PID, "recon", "20260101T000000Z_keep.log").exists())
        self.assertEqual(len([r for r in logged.records if "lookup" in r.getMessage()]), 1)


class TestOutagesAndTheQuota(_Root):
    def test_a_policy_outage_skips_the_whole_sweep(self):
        def down(pids):
            raise OSError("webapp down")
        policy.set_fetcher(down)
        d = self.scan_entry("recon", "20260101T000000Z_r", finished_ago=400 * DAY, mtime_ago=400 * DAY)
        ua = self.agent_folder("s_old", mtime_ago=100 * DAY, root_parts=("unassigned", "agent"),
                               meta={"moved_at": iso(NOW - 100 * DAY)})
        with self.assertLogs(retention.logger, "WARNING") as logged:
            summary = self.sweep()
        self.assertEqual(summary["skipped"], "policy")
        self.assertTrue((d / "20260101T000000Z_r.log").exists())
        self.assertTrue(ua.exists())
        self.assertEqual(self.lookups, [])
        self.assertEqual(len(logged.records), 1)

    def test_the_largest_project_loses_its_oldest_entry_first_until_under_ninety_percent(self):
        # The largest project holds the newest entries, so "the oldest entry
        # anywhere" would pick a different order.
        layout_of = {PID: ([300, 300, 300], 10), OTHER: ([400, 400], 40)}
        for pid, (items, hours) in layout_of.items():
            for i, size in enumerate(items):
                self.scan_entry("recon", f"20260101T00000{i}Z_r{i}", meta=False, size=size,
                                mtime_ago=(hours - i) * 3600, pid=pid)
        self.answer = {"sessions": {}, "projects": {PID: True, OTHER: True}}
        removed = []
        real = retention.Sweeper._delete

        def spy(sweeper, group_fd, pid, group, stem):
            freed = real(sweeper, group_fd, pid, group, stem)
            removed.append((pid, stem))
            return freed
        with mock.patch.dict(os.environ, {"LOGS_QUOTA_GB": repr(1000 / 1024 ** 3)}), \
                mock.patch.object(retention.Sweeper, "_delete", spy), \
                self.assertLogs(retention.logger, "WARNING") as logged:
            summary = self.sweep()
        # 1700 bytes over a 1000 quota: A(900) > B(800), then B(800) > A(600),
        # then A(600) > B(400), and 700 is under 900.
        self.assertEqual(removed, [(PID, "20260101T000000Z_r0"), (OTHER, "20260101T000000Z_r0"),
                                   (PID, "20260101T000001Z_r1")])
        self.assertEqual(summary["quota_deleted"], 3)
        self.assertEqual(len([r for r in logged.records if "quota" in r.getMessage()]), 1)

    def test_no_quota_and_a_quota_not_reached_delete_nothing(self):
        self.scan_entry("recon", "20260101T000000Z_r", meta=False, size=5000, mtime_ago=3600)
        for value in ("0", "20"):
            with self.subTest(quota=value), mock.patch.dict(os.environ, {"LOGS_QUOTA_GB": value}):
                self.assertEqual(self.sweep()["quota_deleted"], 0)

    def test_the_quota_setting(self):
        for raw, expected in (("", 20 * 1024 ** 3), ("0", 0), ("1.5", int(1.5 * 1024 ** 3)),
                              ("nope", 20 * 1024 ** 3), ("-3", 20 * 1024 ** 3), ("inf", 20 * 1024 ** 3)):
            with self.subTest(raw=raw), mock.patch.dict(os.environ, {"LOGS_QUOTA_GB": raw}):
                self.assertEqual(retention.quota_bytes(), expected)


class TestLocks(_Root):
    """The sweeper's deletes and gzips take the entry lock the poll and the file
    service take, and a project delete stops a gzip under way rather than
    removing the folder under it."""

    def _sweep_in_thread(self):
        out = []
        worker = threading.Thread(target=lambda: out.append(self.sweep()))
        worker.start()
        return worker, out

    def test_the_sweepers_delete_waits_for_the_entry_lock(self):
        d = self.scan_entry("recon", "20260101T000000Z_old", finished_ago=40 * DAY)
        with layout.entry_lock(PID, "recon", "20260101T000000Z_old"):
            worker, out = self._sweep_in_thread()
            worker.join(0.5)
            self.assertTrue(worker.is_alive(), "the sweeper deleted an entry whose lock was held")
            self.assertTrue((d / "20260101T000000Z_old.log").exists())
        worker.join(5)
        self.assertEqual(out[0]["expired"], 1)
        self.assertFalse((d / "20260101T000000Z_old.log").exists())

    def test_the_sweepers_gzip_waits_for_the_entry_lock(self):
        d = self.scan_entry("recon", "20260101T000000Z_big", finished_ago=3600, size=2 * 1024 * 1024)
        with layout.entry_lock(PID, "recon", "20260101T000000Z_big"):
            worker, out = self._sweep_in_thread()
            worker.join(0.5)
            self.assertTrue(worker.is_alive(), "the sweeper gzipped an entry whose lock was held")
            self.assertEqual(sorted(p.name for p in d.iterdir()),
                             ["20260101T000000Z_big.log", "20260101T000000Z_big.meta.json"])
        worker.join(5)
        self.assertEqual(out[0]["compressed"], 1)
        self.assertTrue((d / "20260101T000000Z_big.log.gz").exists())

    def test_a_project_delete_stops_a_running_gzip_and_then_removes_everything(self):
        from log_archive import service
        self.scan_entry("recon", "20260101T000000Z_big", finished_ago=3600, size=2 * 1024 * 1024)
        started, proceed = threading.Event(), threading.Event()

        class PausingGzip:
            """Stands in for gzip: pauses inside its first write, its temp file open."""

            def __init__(self, fileobj=None, **_kw):
                self.raw, self.writes = fileobj, 0

            def write(self, data):
                self.writes += 1
                if self.writes == 1:
                    started.set()
                    proceed.wait(5)
                self.raw.write(data)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        deleted = []
        with mock.patch.object(retention.gzip, "GzipFile", PausingGzip):
            sweeper, out = self._sweep_in_thread()
            self.assertTrue(started.wait(5))
            tmp = [p.name for p in self.group_dir("recon").iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(len(tmp), 1)
            deleter = threading.Thread(target=lambda: deleted.append(service.delete_project(PID)))
            deleter.start()
            deleter.join(0.5)
            self.assertTrue(deleter.is_alive(), "the project was removed under a running gzip")
            proceed.set()
            deleter.join(5)
            sweeper.join(5)
        self.assertFalse(deleter.is_alive() or sweeper.is_alive())
        self.assertEqual(deleted[0]["removed"], True)
        self.assertFalse(Path(self.root, "projects", PID).exists())
        self.assertEqual(out[0]["compressed"], 0)
        self.assertTrue(layout.project_gone(PID))


GH_TOKEN = "ghp_" + "A1b2C3d4E5" * 4
STEM = "20260101T000000Z_d1"


class _Detail(_Root):
    def detail_entry(self, group="recon", stem=STEM, *, status="completed", detail="raw",
                     files=None, log=True, meta=True):
        d = self.group_dir(group)
        if log:
            (d / f"{stem}.log").write_text("2026-01-01T00:00:00.000000000Z a line\n")
        if meta:
            (d / f"{stem}.meta.json").write_text(json.dumps({
                "schema": 1, "id": f"{group}/{stem}", "group": group, "status": status,
                "detail": detail, "finished_at": iso(NOW - 60), "level": "debug"}))
        folder = d / f"{stem}.detail"
        folder.mkdir()
        for name, data in (files or {}).items():
            (folder / name).write_bytes(data)
        return d, folder

    @staticmethod
    def meta(d, stem=STEM):
        return json.loads((d / f"{stem}.meta.json").read_text())

    def redact(self):
        return self.sweeper().redact_details()


class TestDetailRedaction(_Detail):
    def test_a_finished_entrys_raw_detail_is_redacted_and_the_json_stays_valid(self):
        out = (b"GET /index HTTP/1.1\r\nHost: target.invalid\r\n"
               b"Cookie: sessionid=fakevalue123; theme=dark\r\nAccept: */*\r\n")
        tools = (json.dumps({"seq": 1, "tool": "curl", "argv": ["curl", "-H", "Cookie: sid=fakevalue456"],
                             "stderr_tail": "HTTP/1.1 200 OK\r\nSet-Cookie: sid=fakevalue789"}) + "\n"
                 + json.dumps({"seq": 2, "tool": "httpx", "stderr_tail": f"using token={GH_TOKEN}",
                               "headers": {"Cookie": "a=fakevalue1", "Accept": "*/*"}}) + "\n"
                 + "not json, Cookie: sid=fakevalueX\n").encode()
        d, folder = self.detail_entry(files={"0001_curl.out": out, "tools.jsonl": tools})
        summary = self.redact()
        self.assertEqual((summary["detail_redacted"], summary["detail_waiting"]), (1, 0))
        text = (folder / "0001_curl.out").read_bytes()
        self.assertIn(b"Cookie: [REDACTED]\r\n", text)
        self.assertIn(b"Host: target.invalid\r\nCookie", text)
        self.assertIn(b"Accept: */*", text, "the next header survives")
        lines = (folder / "tools.jsonl").read_text().splitlines()
        first, second = json.loads(lines[0]), json.loads(lines[1])
        self.assertEqual(first["argv"], ["curl", "-H", "Cookie: [REDACTED]"])
        self.assertTrue(first["stderr_tail"].endswith("Set-Cookie: [REDACTED]"), first["stderr_tail"])
        self.assertEqual(second["headers"], {"Cookie": "[REDACTED]", "Accept": "*/*"})
        self.assertEqual((first["seq"], second["tool"]), (1, "httpx"))
        self.assertEqual(lines[2], "not json, Cookie: [REDACTED]")
        everything = b"".join(p.read_bytes() for p in folder.iterdir())
        for secret in (b"fakevalue", GH_TOKEN.encode()):
            self.assertNotIn(secret, everything)
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["0001_curl.out", "tools.jsonl"])
        m = self.meta(d)
        self.assertEqual((m["detail"], m["status"], m["level"]), ("redacted", "completed", "debug"))
        # Nothing waits any more, and a second pass changes nothing.
        before = {p.name: p.read_bytes() for p in folder.iterdir()}
        self.assertEqual(self.redact()["detail_redacted"], 0)
        self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, before)

    def test_a_running_entry_is_never_touched(self):
        raw = b"Cookie: sid=fakevalueLive\n"
        d, folder = self.detail_entry(status="running", files={"0001_x.out": raw})
        self.arch.tracked.add((PID, "recon", STEM))
        summary = self.redact()
        self.assertEqual((summary["detail_redacted"], summary["detail_waiting"]), (0, 1))
        self.assertEqual((folder / "0001_x.out").read_bytes(), raw)
        self.assertEqual(self.meta(d)["detail"], "raw")
        # A finished meta does not matter while the archive still tracks it.
        self.detail_entry(stem="20260101T000000Z_d2", files={"0001_x.out": raw})
        self.arch.tracked.add((PID, "recon", "20260101T000000Z_d2"))
        self.assertEqual(self.redact()["detail_waiting"], 2)
        self.assertEqual((self.group_dir("recon") / "20260101T000000Z_d2.detail" / "0001_x.out").read_bytes(), raw)

    def test_links_and_a_fifo_inside_are_removed_never_followed(self):
        outside = Path(tempfile.mkdtemp(prefix="logs-outside-"))
        self.addCleanup(shutil.rmtree, outside, True)
        (outside / "elsewhere.txt").write_bytes(b"Cookie: sid=fakevalueOutside\n")
        d, folder = self.detail_entry(files={"real.out": b"Cookie: sid=fakevalueReal\n"})
        os.symlink(outside / "elsewhere.txt", folder / "link.out")
        os.symlink(outside, folder / "dirlink")
        os.mkfifo(folder / "pipe.out")
        sub = folder / "sub"
        sub.mkdir()
        (sub / "n.out").write_bytes(b"Cookie: sid=fakevalueSub\n")
        os.symlink(outside / "elsewhere.txt", sub / "l.out")
        done = []
        worker = threading.Thread(target=lambda: done.append(self.redact()))
        worker.start()
        worker.join(10)
        self.assertFalse(worker.is_alive(), "the sweeper blocked on the FIFO")
        self.assertEqual(done[0]["detail_redacted"], 1)
        self.assertEqual(sorted(os.listdir(folder)), ["real.out", "sub"])
        self.assertEqual(os.listdir(sub), ["n.out"])
        self.assertEqual((sub / "n.out").read_bytes(), b"Cookie: [REDACTED]\n")
        self.assertEqual((outside / "elsewhere.txt").read_bytes(), b"Cookie: sid=fakevalueOutside\n")
        self.assertEqual(sorted(os.listdir(outside)), ["elsewhere.txt"])
        self.assertEqual(self.meta(d)["detail"], "redacted")

    def test_the_folders_are_given_back_0755_and_the_files_0644(self):
        d, folder = self.detail_entry(files={"scanner.log": b"plain\n"})
        os.chmod(folder, 0o777)
        os.chmod(folder / "scanner.log", 0o600)
        self.redact()
        self.assertEqual(stat.S_IMODE(os.lstat(folder).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.lstat(folder / "scanner.log").st_mode), 0o644)
        self.assertEqual((folder / "scanner.log").read_bytes(), b"plain\n")

    def test_long_lines_and_read_boundaries(self):
        payload = (b"x" * 150 + b"\n"                                   # spans three reads
                   + b"\xff\xfe raw bytes Cookie: sid=fakevalueA\n"     # not UTF-8, kept as is
                   + b"y" * 200 + b" Cookie: sid=fakevalueB")           # no newline, over the cap
        d, folder = self.detail_entry(files={"0002_t.out": payload})
        with mock.patch.object(retention, "REDACT_READ", 64), \
                mock.patch.object(retention, "MAX_REDACT_LINE", 128):
            self.redact()
        text = (folder / "0002_t.out").read_bytes()
        self.assertTrue(text.startswith(b"x" * 150 + b"\n\xff\xfe raw bytes Cookie: [REDACTED]\n"), text)
        self.assertNotIn(b"fakevalue", text)
        self.assertTrue(text.endswith(b"Cookie: [REDACTED]"), text)

    def test_a_json_document_is_redacted_value_by_value(self):
        doc = json.dumps({"headers": {"Cookie": "a=fakevalue2"},
                          "findings": [{"evidence": "Authorization: Bearer " + "f" * 24}]}, indent=2)
        d, folder = self.detail_entry(files={"osv.json": doc.encode() + b"\n"})
        self.redact()
        red = json.loads((folder / "osv.json").read_text())
        self.assertEqual(red["headers"]["Cookie"], "[REDACTED]")
        self.assertNotIn("f" * 24, json.dumps(red))

    def test_an_oversize_folder_is_marked_kept_whole_and_never_served(self):
        from log_archive import service
        big = b"Cookie: sid=fakevalueBig\n" + b"z" * (2 * 1024 * 1024)
        d, folder = self.detail_entry(files={"big.out": big})
        with mock.patch.dict(os.environ, {"LOGS_DETAIL_MAX_RUN_MB": "1"}), \
                mock.patch.object(layout, "DETAIL_OVERSIZE_MARGIN", 0), \
                self.assertLogs(retention.logger, "WARNING"):
            summary = self.redact()
            self.assertEqual((summary["detail_oversize"], summary["detail_redacted"]), (1, 0))
            self.assertEqual(self.meta(d)["detail"], "oversize")
            self.assertEqual((folder / "big.out").read_bytes(), big, "nothing is truncated")
            (entry,) = service.list_project(PID)["entries"]
            self.assertEqual(entry["detail"], "oversize")
            data = b"".join(service.stream_zip(PID, service.plan_zip(PID, [f"recon/{STEM}"])))
            members = zipfile.ZipFile(io.BytesIO(data)).namelist()
            self.assertNotIn(f"recon/{STEM}.detail/big.out", members)
            self.assertIn(f"recon/{STEM}.detail.txt", members)
            # The minute step does not ask again; nothing waits.
            self.assertEqual(self.redact()["detail_waiting"], 0)
        # The cap raised: the next hourly sweep redacts it.
        with mock.patch.dict(os.environ, {"LOGS_DETAIL_MAX_RUN_MB": "8"}):
            self.assertEqual(self.sweep()["detail_redacted"], 1)
        self.assertEqual(self.meta(d)["detail"], "redacted")
        self.assertNotIn(b"fakevalueBig", (folder / "big.out").read_bytes())

    def test_too_many_files_is_oversize_and_a_too_deep_folder_is_deleted(self):
        d, folder = self.detail_entry(files={f"{i}.out": b"x\n" for i in range(5)})
        with mock.patch.object(retention, "MAX_DETAIL_FILES", 4), \
                self.assertLogs(retention.logger, "WARNING"):
            self.redact()
        self.assertEqual(self.meta(d)["detail"], "oversize")
        d2, deep = self.detail_entry(stem="20260101T000000Z_d2", files={"top.out": b"x\n"})
        (deep / "a" / "b" / "c").mkdir(parents=True)
        (deep / "a" / "b" / "two.out").write_bytes(b"Cookie: sid=fakevalueDeep\n")
        (deep / "a" / "b" / "c" / "three.out").write_bytes(b"x\n")
        with mock.patch.object(layout, "DETAIL_MAX_DEPTH", 2):
            self.redact()
        self.assertEqual(self.meta(d2, "20260101T000000Z_d2")["detail"], "redacted")
        self.assertEqual((deep / "a" / "b" / "two.out").read_bytes(), b"Cookie: [REDACTED]\n")
        self.assertFalse((deep / "a" / "b" / "c").exists())

    def test_the_hourly_sweep_redacts_even_when_the_policies_are_unavailable(self):
        def down(pids):
            raise OSError("webapp down")
        policy.set_fetcher(down)
        d, folder = self.detail_entry(files={"a.out": b"Cookie: sid=fakevalueH\n"})
        with self.assertLogs(retention.logger, "WARNING"):
            summary = self.sweep()
        self.assertEqual((summary["skipped"], summary["detail_redacted"]), ("policy", 1))
        self.assertEqual(self.meta(d)["detail"], "redacted")

    def test_only_raw_finished_entries_are_redacted(self):
        raw = b"Cookie: sid=fakevalueKeep\n"
        for i, (status, detail) in enumerate((("completed", "none"), ("completed", "redacted"),
                                              ("running", "raw"))):
            self.detail_entry(stem=f"20260101T000000Z_k{i}", status=status, detail=detail,
                              files={"a.out": raw})
        self.detail_entry(stem="20260101T000000Z_nometa", meta=False, files={"a.out": raw})
        summary = self.redact()
        self.assertEqual(summary["detail_redacted"], 0)
        for p in self.group_dir("recon").glob("*.detail/a.out"):
            self.assertEqual(p.read_bytes(), raw, p)

    def test_the_step_waits_for_the_entry_lock(self):
        d, folder = self.detail_entry(files={"a.out": b"Cookie: sid=fakevalueL\n"})
        out = []
        with layout.entry_lock(PID, "recon", STEM):
            worker = threading.Thread(target=lambda: out.append(self.redact()))
            worker.start()
            worker.join(0.5)
            self.assertTrue(worker.is_alive(), "the sweeper redacted an entry whose lock was held")
            self.assertEqual(self.meta(d)["detail"], "raw")
        worker.join(5)
        self.assertEqual(out[0]["detail_redacted"], 1)

    def test_a_failing_entry_waits_a_few_minutes_then_only_the_hourly_sweep(self):
        d, folder = self.detail_entry(files={"a.out": b"x\n"})
        s = self.sweeper()
        with mock.patch.object(retention.Sweeper, "_redact_tree", side_effect=OSError(28, "No space")), \
                self.assertLogs(retention.logger, "WARNING"):
            waits = [s.redact_details()["detail_waiting"] for _ in range(retention.MAX_DETAIL_ATTEMPTS)]
        self.assertEqual(waits, [1] * (retention.MAX_DETAIL_ATTEMPTS - 1) + [0])
        self.assertEqual(self.meta(d)["detail"], "raw")
        self.assertFalse(s.detail_due())
        self.assertEqual(s.redact_details()["detail_redacted"], 1, "it works once the disk does")

    def test_a_live_run_and_an_unanswered_listing_keep_the_folder_raw(self):
        raw = b"Cookie: sid=fakevalueLiveRun\n"
        d, folder = self.detail_entry(stem="20260101T000000Z_0f0e0d0c-0b0a-4908-8706-050403020100",
                                      files={"a.out": raw})
        stem = "20260101T000000Z_0f0e0d0c-0b0a-4908-8706-050403020100"
        for live in ({PID: {"0f0e0d0c-0b0a-4908-8706-050403020100"}}, None):
            with self.subTest(live=live):
                self.arch.live = live
                summary = self.redact()
                self.assertEqual((summary["detail_redacted"], summary["detail_waiting"]), (0, 1))
                self.assertEqual((folder / "a.out").read_bytes(), raw)
                self.assertEqual(self.meta(d, stem)["detail"], "raw")
        # Another project's live run of that id is not this entry's.
        self.arch.live = {OTHER: {"0f0e0d0c-0b0a-4908-8706-050403020100"}}
        self.assertEqual(self.redact()["detail_redacted"], 1)

    def test_a_name_outside_the_safe_characters_is_deleted_and_never_zipped(self):
        evil = "..\\..\\..\\AppData\\Roaming\\Startup\\x.bat"
        d, folder = self.detail_entry(files={"0001_ok.out": b"fine\n", evil: b"echo hi\r\n",
                                             "with space.out": b"x\n", ".hidden": b"x\n"})
        (folder / "bad dir").mkdir()
        (folder / "bad dir" / "inner.out").write_bytes(b"x\n")
        (folder / "good").mkdir()
        (folder / "good" / "k\\v.out").write_bytes(b"x\n")
        (folder / "good" / "kept.out").write_bytes(b"x\n")
        self.assertEqual(self.redact()["detail_redacted"], 1)
        self.assertEqual(sorted(os.listdir(folder)), ["0001_ok.out", "good"])
        self.assertEqual(os.listdir(folder / "good"), ["kept.out"])
        from log_archive import service
        data = b"".join(service.stream_zip(PID, service.plan_zip(PID, [f"recon/{STEM}"])))
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        self.assertEqual(sorted(n for n in names if ".detail/" in n),
                         [f"recon/{STEM}.detail/0001_ok.out", f"recon/{STEM}.detail/good/kept.out"])

    def test_an_oversize_or_failing_folder_is_still_given_back(self):
        given = []

        def record(target, root=None):
            if isinstance(target, int):
                given.append(os.fstat(target).st_ino)
        d, folder = self.detail_entry(files={"big.out": b"z" * 4096})
        (folder / "sub").mkdir()
        os.chmod(folder, 0o777)
        os.chmod(folder / "sub", 0o777)
        with mock.patch.object(retention, "MAX_DETAIL_FILES", 1), \
                mock.patch.object(layout, "chown_to_root_owner", record), \
                self.assertLogs(retention.logger, "WARNING"):
            self.redact()
        self.assertEqual(self.meta(d)["detail"], "oversize")
        for path in (folder, folder / "sub"):
            self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o755, path)
            self.assertIn(os.lstat(path).st_ino, given, path)
        d2, failing = self.detail_entry(stem="20260101T000000Z_d2", files={"a.out": b"x\n"})
        os.chmod(failing, 0o777)
        given.clear()
        with mock.patch.object(retention.Sweeper, "_redact_file", side_effect=OSError(28, "No space")), \
                mock.patch.object(layout, "chown_to_root_owner", record), \
                self.assertLogs(retention.logger, "WARNING"):
            self.redact()
        self.assertEqual(self.meta(d2, "20260101T000000Z_d2")["detail"], "raw")
        self.assertEqual(stat.S_IMODE(os.lstat(failing).st_mode), 0o755)
        self.assertIn(os.lstat(failing).st_ino, given)

    def test_a_short_scan_is_redacted_within_the_minute(self):
        s = self.sweeper()
        self.assertFalse(s.detail_due())
        # A scan started and ended between two of the sweeper's one-minute looks.
        self.arch.detail_ended = True
        self.assertTrue(s.detail_due())
        self.assertFalse(s.detail_due(), "read once")

    def test_a_stray_detail_folder_from_a_failed_spawn_is_removed_after_an_hour(self):
        d, old = self.detail_entry(stem="20260101T000000Z_old", log=False, meta=False)
        _, young = self.detail_entry(stem="20260101T000000Z_young", log=False, meta=False)
        _, live = self.detail_entry(stem="20260101T000000Z_live", log=False, meta=False)
        self.age(old, 2 * 3600)
        self.age(live, 2 * 3600)
        self.age(young, 600)
        self.arch.tracked.add((PID, "recon", "20260101T000000Z_live"))
        self.assertEqual(self.sweep()["stray_details"], 1)
        self.assertFalse(old.exists())
        self.assertTrue(young.exists() and live.exists())


class TestRedactionHelpers(unittest.TestCase):
    def test_a_value_under_a_secret_key_is_redacted_by_its_key(self):
        self.assertEqual(retention.redact_json_value({"Cookie": "a=1", "tool": "a=1"}),
                         {"Cookie": "[REDACTED]", "tool": "a=1"})
        self.assertEqual(retention.redact_json_value({"Authorization": "Basic dXNlcjpwYXNzd29yZA=="}),
                         {"Authorization": "Basic [REDACTED]"})

    def test_a_json_line_keeps_its_end_and_an_unchanged_line_its_bytes(self):
        line = b'{"a": "Cookie: x=1"}\r\n'
        self.assertEqual(retention.redact_json_line(line), b'{"a": "Cookie: [REDACTED]"}\r\n')
        same = b'{"b":1,  "c":"plain"}\n'
        self.assertIs(retention.redact_json_line(same), same)


class TestTheLoop(unittest.TestCase):
    def test_the_detail_step_runs_every_minute_while_something_waits(self):
        import asyncio
        self.assertEqual(retention.DETAIL_INTERVAL_S, 60.0)
        root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, root, True)
        s = retention.Sweeper(root, interval=3600, first_delay=0, detail_interval=0.01,
                              lookup=lambda **kw: None)
        self.assertEqual(retention.Sweeper(root).detail_interval, 60.0)
        calls = []
        s.sweep = lambda: calls.append(("sweep", threading.current_thread().name)) or {}

        def step():
            calls.append(("detail", threading.current_thread().name))
            s._detail_waiting -= 1
            return {"detail_redacted": 1, "detail_oversize": 0, "detail_waiting": s._detail_waiting}
        s.redact_details = step
        s._detail_waiting = 2

        async def go():
            s.start()
            while len(calls) < 3:
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.2)  # about twenty more minutes' worth of ticks
            await s.stop()
        asyncio.run(go())
        self.assertEqual([c[0] for c in calls], ["sweep", "detail", "detail"])
        self.assertTrue(all(name.startswith("log-sweeper") for _kind, name in calls), calls)

    def test_a_scan_that_ended_between_two_looks_gets_the_step_within_the_minute(self):
        import asyncio
        root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, root, True)
        s = retention.Sweeper(root, interval=3600, first_delay=0, detail_interval=0.01,
                              lookup=lambda **kw: None)
        fake = FakeArchiver()
        calls = []

        def sweep():
            calls.append("sweep")
            # Started and finished before the next look: never running, never waiting.
            fake.detail_ended = True
            return {}
        s.sweep = sweep
        s.redact_details = lambda: calls.append("detail") or {
            "detail_redacted": 1, "detail_oversize": 0, "detail_waiting": 0}

        async def go():
            s.start()
            while len(calls) < 2:
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.1)
            await s.stop()
        with mock.patch.object(arch, "_current", fake):
            asyncio.run(go())
        self.assertEqual(calls, ["sweep", "detail"])

    def test_a_scan_writing_detail_makes_the_step_due(self):
        root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, root, True)
        s = retention.Sweeper(root, lookup=lambda **kw: None)
        self.addCleanup(s.executor.shutdown, wait=False)
        fake = FakeArchiver()
        with mock.patch.object(arch, "_current", fake):
            self.assertFalse(s.detail_due())
            fake.writing_detail = True
            self.assertTrue(s.detail_due())

    def test_each_sweep_runs_on_the_sweepers_own_single_thread(self):
        import asyncio
        root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, root, True)
        threads = []
        s = retention.Sweeper(root, interval=0, first_delay=0, lookup=lambda **kw: None)
        s.sweep = lambda: threads.append(threading.current_thread().name) or {}

        async def go():
            s.start()
            while len(threads) < 2:
                await asyncio.sleep(0.01)
            await s.stop()
        asyncio.run(go())
        self.assertTrue(all(name.startswith("log-sweeper") for name in threads), threads)
        self.assertEqual(s.executor._max_workers, 1)

    def test_no_root_no_sweeper(self):
        self.assertIsNone(retention.start(None))


if __name__ == "__main__":
    logging.basicConfig()
    unittest.main()
