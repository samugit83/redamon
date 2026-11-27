"""log_archive.archiver: the poll, finalize, adoption and shutdown of scan logs.

Driven against a fake Docker (tests/log_archive_fakes.py) whose logs() acts like
the daemon's reader and fails the test on a non-streamed read. What these pin:

  * no line is lost or written twice across reads, although every read asks
    again for the last whole second: equal stamps across a tick boundary keep
    both lines, where a plain `<=` on the stamp would drop one;
  * every way a container ends is recorded (exit seen by the poll, finalize
    before removal, gone without notice, stopped on purpose);
  * after a restart a scan is adopted and its log resumed with no duplicate;
  * only real scan containers are ever adopted.
"""
import asyncio
import json
import logging
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

import container_manager as cm
from log_archive import archiver as arch, layout, policy
from log_archive.policy import GroupPolicy
from tests.log_archive_fakes import FakeLogClient, FakeLogContainer, driver_cannot_read, stamp

PID = "p1"
LOG_ID = "0123456789abcdef0123456789abcdef"
RUN_ID = "11111111-aaaa-4000-8000-000000000001"


def gvm_container(cid="c-gvm", log_id=LOG_ID, **kw):
    return FakeLogContainer(cid, f"redamon-gvm-{PID}",
                            cm.run_labels(PID, log_id, "gvm"), **kw)


class _Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.client = FakeLogClient()
        self.archiver = arch.LogArchiver(self.client, self.root)
        self.addCleanup(self.archiver.executor.shutdown, False)
        self.addCleanup(policy.set_fetcher, None)
        self.addCleanup(arch.uninstall)

    def add(self, container):
        return self.client.containers.add(container)

    def track_gvm(self, container=None, actor="u-actor"):
        c = container or self.add(gvm_container())
        entry = self.archiver.track(c, "gvm", PID, LOG_ID, actor)
        self.assertIsNotNone(entry)
        return c, entry

    def group_dir(self, group="gvm", pid=PID):
        return os.path.join(self.root, "projects", pid, group)

    def entry_files(self, entry_id, pid=PID):
        group, stem = entry_id.split("/")
        base = os.path.join(self.group_dir(group, pid), stem)
        return base + ".log", base + ".meta.json"

    def lines(self, entry_id):
        with open(self.entry_files(entry_id)[0], encoding="utf-8") as f:
            return f.read().splitlines()

    def meta(self, entry_id):
        with open(self.entry_files(entry_id)[1], encoding="utf-8") as f:
            return json.load(f)


class TestTrack(_Base):
    def test_track_touches_no_disk_and_the_poll_opens_the_entry(self):
        _c, entry = self.track_gvm()
        self.assertFalse(os.path.exists(os.path.join(self.root, "projects")))
        self.assertTrue(self.archiver.is_tracked(PID, *entry.split("/")))
        self.archiver.tick()
        m = self.meta(entry)
        self.assertEqual(m["status"], "running")
        self.assertEqual(m["id"], entry)
        self.assertEqual((m["kind"], m["log_id"], m["run_id"]), ("gvm", LOG_ID, None))
        self.assertEqual(m["container"], f"redamon-gvm-{PID}")
        self.assertEqual(m["actor_user_id"], "u-actor")
        self.assertEqual(m["level"], "normal")

    def test_the_stems_and_ids_of_every_kind(self):
        cases = [
            ("full_recon", RUN_ID, None, "recon", rf"^\d{{8}}T\d{{6}}Z_{RUN_ID}$", (RUN_ID, None)),
            ("partial_recon", RUN_ID, "Naabu", "partial_recon",
             rf"^\d{{8}}T\d{{6}}Z_Naabu_{RUN_ID}$", (RUN_ID, None)),
            ("ai_attack", RUN_ID, "garak", "ai_attack",
             rf"^\d{{8}}T\d{{6}}Z_garak_{RUN_ID}$", (RUN_ID, None)),
            ("trufflehog", LOG_ID, "github experimental", "trufflehog",
             rf"^\d{{8}}T\d{{6}}Z_github_experimental_{LOG_ID}$", ("github experimental", LOG_ID)),
            ("github_hunt", LOG_ID, None, "github_hunt", rf"^\d{{8}}T\d{{6}}Z_{LOG_ID}$", (None, LOG_ID)),
            ("supply_chain", LOG_ID, None, "supply_chain", rf"^\d{{8}}T\d{{6}}Z_{LOG_ID}$", (None, LOG_ID)),
        ]
        for i, (kind, ident, tool, group, pattern, (run_id, log_id)) in enumerate(cases):
            c = self.add(FakeLogContainer(f"c{i}", f"x{i}"))
            entry = self.archiver.track(c, kind, PID, ident, "u1", tool=tool)
            g, stem = entry.split("/")
            self.assertEqual(g, group, kind)
            self.assertRegex(stem, pattern)
            self.assertTrue(layout.valid_stem(stem))
            self.archiver.tick()
            m = self.meta(entry)
            self.assertEqual((m["run_id"], m["log_id"], m["kind"]), (run_id, log_id, kind), kind)

    def test_a_group_turned_off_tracks_nothing(self):
        policy.set_fetcher(lambda ids: {p: {"gvm": GroupPolicy(enabled=False)} for p in ids})
        c = self.add(gvm_container())
        c.emit(stamp(0), "hello")
        self.assertIsNone(self.archiver.track(c, "gvm", PID, LOG_ID, "u1"))
        self.archiver.tick()
        self.assertEqual(self.archiver.tracked_ids(), set())
        self.assertFalse(os.path.exists(os.path.join(self.root, "projects")))
        self.assertEqual(c.log_calls, [])

    def test_a_kind_project_or_id_it_cannot_name_is_not_tracked(self):
        c = self.add(gvm_container())
        self.assertIsNone(self.archiver.track(c, "codefix", PID, LOG_ID))
        self.assertIsNone(self.archiver.track(c, "gvm", "../etc", LOG_ID))
        self.assertIsNone(self.archiver.track(c, "gvm", PID, "../x"))
        self.assertEqual(self.archiver.tracked_ids(), set())

    def test_tracked_ids_and_untrack_project(self):
        _c, entry = self.track_gvm()
        other = self.add(FakeLogContainer("c-other", "redamon-gvm-p2", cm.run_labels("p2", LOG_ID, "gvm")))
        other_entry = self.archiver.track(other, "gvm", "p2", LOG_ID)
        self.assertEqual(self.archiver.tracked_ids(PID), {entry})
        self.assertEqual(self.archiver.tracked_ids(), {entry, other_entry})
        self.assertEqual(self.archiver.untrack_project(PID), [entry])
        self.assertEqual(self.archiver.tracked_ids(), {other_entry})


class TestThePoll(_Base):
    def test_equal_stamps_across_a_tick_boundary_keep_both_lines(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0, 100), "a")
        c.emit(stamp(1, 5), "b")
        self.archiver.tick()
        # Same nanosecond as b, printed after the first read ended.
        c.emit(stamp(1, 5), "c")
        c.emit(stamp(1, 7), "d")
        self.archiver.tick()
        self.assertEqual(self.lines(entry), [f"{stamp(0, 100)} a", f"{stamp(1, 5)} b",
                                             f"{stamp(1, 5)} c", f"{stamp(1, 7)} d"])

    def test_since_is_an_int_and_the_re_read_second_is_deduplicated(self):
        c, entry = self.track_gvm()
        c.emit(stamp(3, 1), "x")
        c.emit(stamp(3, 2), "y")
        self.archiver.tick()
        self.archiver.tick()
        self.archiver.tick()
        self.assertNotIn("since", c.log_calls[0], "the first read has no cursor yet")
        for call in c.log_calls[1:]:
            self.assertIs(type(call["since"]), int)
            self.assertEqual(call["since"], arch._since_seconds(cm._stamp_key(stamp(3, 2))))
        self.assertEqual(self.lines(entry), [f"{stamp(3, 1)} x", f"{stamp(3, 2)} y"])

    def test_every_read_streams_to_the_end_and_never_follows(self):
        c, _entry = self.track_gvm()
        c.emit(stamp(0), "a")
        self.archiver.tick()
        c.exit(0)
        self.archiver.tick()
        self.assertGreaterEqual(len(c.log_calls), 2)
        for call in c.log_calls:
            self.assertEqual((call["stream"], call["follow"], call["timestamps"]), (True, False, True))

    def test_a_non_streamed_read_would_fail(self):
        c = gvm_container()
        with self.assertRaises(AssertionError):
            c.logs(stream=False, follow=False, timestamps=True)

    def test_a_line_without_a_stamp_is_kept_as_it_is(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "before")
        c.emit_raw("no stamp here")
        c.emit(stamp(1), "after")
        self.archiver.tick()
        self.archiver.tick()
        self.assertEqual(self.lines(entry), [f"{stamp(0)} before", "no stamp here", f"{stamp(1)} after"])

    def test_lines_are_redacted_and_stripped_on_the_way(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "\x1b[32mAuthorization: Bearer abcdefghijklmnop\x1b[0m")
        self.archiver.tick()
        self.assertEqual(self.lines(entry), [f"{stamp(0)} Authorization: [REDACTED]"])

    def test_an_exit_seen_by_the_poll_finalizes_and_a_later_discard_is_a_no_op(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "working")
        self.archiver.tick()
        c.emit(stamp(2), "done")
        c.exit(0, finished_sec=2)
        self.archiver.tick()
        m = self.meta(entry)
        self.assertEqual((m["status"], m["exit_code"], m["oom_killed"]), ("completed", 0, False))
        self.assertEqual(m["finished_at"], stamp(2)[:19] + "Z")
        self.assertEqual(m["lines"], 2)
        self.assertEqual(self.lines(entry)[-1], f"{stamp(2)} done")
        self.assertFalse(self.archiver.is_tracked(PID, *entry.split("/")))
        reads = len(c.log_calls)
        arch.install(self.archiver)
        cm._discard(c)
        self.assertEqual(len(c.log_calls), reads, "the finalized entry is not read again")
        self.assertEqual(self.meta(entry), m)
        self.assertEqual(c.verbs[-1], ("remove", False, True))

    def test_a_vanished_container_is_interrupted(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        self.archiver.tick()
        c.gone = True  # docker rm -f from outside, redamon.sh down, a crash
        self.archiver.tick()
        m = self.meta(entry)
        self.assertEqual((m["status"], m["exit_code"]), ("interrupted", None))
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a"])
        self.assertEqual(self.archiver.tracked_ids(), set())

    def test_a_stop_on_purpose_reads_stopped_and_a_crash_failed(self):
        stopped, entry_s = self.track_gvm()
        crashed = self.add(FakeLogContainer("c-th", "redamon-trufflehog-p1-git",
                                            cm.run_labels(PID, "f" * 32, "trufflehog")))
        entry_c = self.archiver.track(crashed, "trufflehog", PID, "f" * 32, tool="git")
        self.archiver.mark_stopping(stopped)
        stopped.exit(143)
        crashed.exit(137)
        self.archiver.tick()
        self.assertEqual(self.meta(entry_s)["status"], "stopped")
        self.assertEqual((self.meta(entry_c)["status"], self.meta(entry_c)["exit_code"]), ("failed", 137))

    def test_the_meta_is_rewritten_while_running(self):
        c, entry = self.track_gvm()
        self.archiver.tick()
        c.emit(stamp(0), "a")
        t = next(iter(self.archiver._tracked.values()))
        t.writer._last_meta_write -= 31
        self.archiver.tick()
        self.assertEqual(self.meta(entry)["lines"], 1)

    def test_a_capped_entry_is_no_longer_read(self):
        c, entry = self.track_gvm()
        t = next(iter(self.archiver._tracked.values()))
        t.writer.max_bytes = 50
        c.emit(stamp(0), "x" * 60)
        self.archiver.tick()
        reads = len(c.log_calls)
        c.emit(stamp(1), "more")
        self.archiver.tick()
        self.assertEqual(len(c.log_calls), reads)
        self.assertTrue(self.meta(entry)["truncated"])

    def test_a_log_driver_that_cannot_be_read_turns_the_entry_unavailable(self):
        c, entry = self.track_gvm()
        c.logs_error = driver_cannot_read()
        self.archiver.tick()
        self.assertEqual(self.meta(entry)["status"], "unavailable")
        c.exit(1)
        self.archiver.tick()
        m = self.meta(entry)
        self.assertEqual((m["status"], m["exit_code"]), ("unavailable", 1))

    def test_ai_attack_artifacts_are_listed_at_finalize(self):
        out = tempfile.mkdtemp(prefix="ai-out-")
        self.addCleanup(shutil.rmtree, out, True)
        run_dir = os.path.join(out, RUN_ID, "garak")
        os.makedirs(run_dir)
        # A name outside the safe characters (a backslash path a Windows unzip would
        # follow, a space) is never listed, nor anything under such a folder.
        for name in ("x.report.jsonl", "x.hitlog.jsonl", "notes.txt", "..\\..\\x.report.jsonl",
                     "a b.hitlog.jsonl"):
            open(os.path.join(run_dir, name), "w").close()
        os.makedirs(os.path.join(out, RUN_ID, "bad dir"))
        open(os.path.join(out, RUN_ID, "bad dir", "y.report.jsonl"), "w").close()
        os.symlink("/etc/hostname", os.path.join(run_dir, "evil.report.jsonl"))
        elsewhere = tempfile.mkdtemp(prefix="elsewhere-")
        self.addCleanup(shutil.rmtree, elsewhere, True)
        open(os.path.join(elsewhere, "far.report.jsonl"), "w").close()
        os.symlink(elsewhere, os.path.join(out, RUN_ID, "linked-dir"))
        c = self.add(FakeLogContainer("c-ai", f"redamon-ai-attack-{PID}-11111111",
                                      cm.run_labels(PID, RUN_ID, "ai_attack")))
        entry = self.archiver.track(c, "ai_attack", PID, RUN_ID, tool="garak")
        c.exit(0)
        with mock.patch.object(arch, "AI_ATTACK_OUTPUT_ROOT", out):
            self.archiver.tick()
        self.assertEqual(self.meta(entry)["artifacts"],
                         [f"{RUN_ID}/garak/x.hitlog.jsonl", f"{RUN_ID}/garak/x.report.jsonl"])


class TestFinalizeSync(_Base):
    def test_it_reads_the_last_lines_and_records_exit_code_oom_and_status(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        self.archiver.tick()
        c.emit(stamp(1), "last words")
        c.exit(137, oom=True)
        self.archiver.finalize_sync(c)
        m = self.meta(entry)
        self.assertEqual((m["status"], m["exit_code"], m["oom_killed"]), ("failed", 137, True))
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a", f"{stamp(1)} last words"])
        self.assertEqual(self.archiver.tracked_ids(), set())

    def test_a_last_line_with_no_newline_is_kept_by_the_final_read(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        original = c.logs

        def without_final_newline(**kw):
            chunks = list(original(**kw))
            if chunks:
                chunks[-1] = chunks[-1].rstrip(b"\n")
            return iter(chunks)
        c.logs = without_final_newline
        self.archiver.tick()
        self.assertFalse(os.path.exists(self.entry_files(entry)[0]),
                         "a running container's unfinished line waits for the next read")
        c.exit(0)
        self.archiver.finalize_sync(c)
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a"])

    def test_untracked_containers_are_left_alone(self):
        tool = FakeLogContainer("c-tool", "naabu")
        self.archiver.finalize_sync(tool)
        self.assertEqual(tool.log_calls, [])

    def test_a_removed_container_is_interrupted(self):
        c, entry = self.track_gvm()
        c.gone = True
        self.archiver.finalize_sync(c)
        self.assertEqual(self.meta(entry)["status"], "interrupted")

    def test_a_force_removal_of_a_live_container_reads_stopped(self):
        c, entry = self.track_gvm()
        self.archiver.finalize_sync(c)
        self.assertEqual((self.meta(entry)["status"], self.meta(entry)["exit_code"]), ("stopped", None))

    def test_it_never_raises(self):
        c, _entry = self.track_gvm()
        c.reload = mock.MagicMock(side_effect=RuntimeError("daemon on fire"))
        self.archiver.finalize_sync(c)  # no exception
        self.archiver.finalize_sync(object())

    def test_the_poll_and_finalize_sync_in_two_threads_lose_and_repeat_nothing(self):
        c, entry = self.track_gvm()
        expected = []
        for i in range(60):
            st = stamp(i // 7, (i % 7 // 3) * 10)  # runs of equal stamps in every second
            c.emit(st, f"line {i}")
            expected.append(f"{st} line {i}")
        c.chunk_delay = 0.002
        mid_read = threading.Event()
        c.on_chunk = lambda index: mid_read.set() if index == 20 else None
        poll = threading.Thread(target=self.archiver.tick)
        poll.start()
        self.assertTrue(mid_read.wait(5))
        # While the poll is half way through its read, the container prints its
        # last lines (the first ones sharing the stamp the poll will end on),
        # exits and is handed to finalize_sync on another thread.
        for i in range(60, 75):
            st = stamp(8 + (i - 60) // 4, 10)
            c.emit(st, f"line {i}")
            expected.append(f"{st} line {i}")
        c.exit(0)
        final = threading.Thread(target=self.archiver.finalize_sync, args=(c,))
        final.start()
        poll.join(10)
        final.join(10)
        self.assertEqual(self.lines(entry), expected)
        self.assertEqual(self.meta(entry)["status"], "completed")
        self.assertEqual(self.meta(entry)["lines"], 75)


class TestAdoption(_Base):
    def restarted(self):
        """A new archiver over the same root and daemon, as after a restart."""
        again = arch.LogArchiver(self.client, self.root)
        self.addCleanup(again.executor.shutdown, False)
        return again

    def test_it_resumes_from_the_files_last_stamp_with_no_duplicate(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        c.emit(stamp(1, 5), "b")
        self.archiver.tick()  # then the orchestrator dies without a flush
        c.emit(stamp(1, 5), "c")  # the same stamp as the last saved line
        c.emit(stamp(2), "d")
        again = self.restarted()
        summary = again.adopt()
        self.assertEqual(summary["resumed"], 1)
        self.assertEqual(again.tracked_ids(), {entry})
        again.tick()
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a", f"{stamp(1, 5)} b",
                                             f"{stamp(1, 5)} c", f"{stamp(2)} d"])
        self.assertEqual(c.log_calls[-1]["since"], arch._since_seconds(cm._stamp_key(stamp(1, 5))))
        again.flush_all()
        m = self.meta(entry)
        self.assertEqual((m["status"], m["lines"], m["actor_user_id"]), ("running", 4, "u-actor"))

    def test_a_labelled_container_with_no_entry_gets_one_from_the_start_of_its_log(self):
        c = self.add(FakeLogContainer("c-recon", f"redamon-recon-{PID}",
                                      cm.run_labels(PID, RUN_ID, "full_recon"), started_sec=0))
        c.emit(stamp(0), "banner")
        c.emit(stamp(5), "phase 1")
        summary = self.archiver.adopt()
        self.assertEqual(summary["created"], 1)
        (entry,) = self.archiver.tracked_ids()
        self.assertEqual(entry, f"recon/{stamp(0)[:4]}{stamp(0)[5:7]}{stamp(0)[8:10]}T"
                                f"{stamp(0)[11:13]}{stamp(0)[14:16]}{stamp(0)[17:19]}Z_{RUN_ID}")
        self.archiver.tick()
        self.assertNotIn("since", c.log_calls[0])
        self.assertEqual(self.lines(entry), [f"{stamp(0)} banner", f"{stamp(5)} phase 1"])
        self.assertEqual(self.meta(entry)["run_id"], RUN_ID)

    def test_an_exited_container_whose_entry_was_deleted_gets_no_new_one(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        self.archiver.tick()
        c.exit(0)
        # The person deletes the log while the exited container waits for its
        # status poll; then the orchestrator restarts.
        for path in self.entry_files(entry):
            os.unlink(path)
        again = self.restarted()
        self.assertEqual(again.adopt()["created"], 0)
        again.tick()
        self.assertEqual(again.tracked_ids(), set())
        self.assertEqual(os.listdir(self.group_dir()), [])

    def test_only_a_running_container_with_no_entry_gets_one(self):
        self.add(FakeLogContainer("c-run", f"redamon-recon-{PID}",
                                  cm.run_labels(PID, RUN_ID, "full_recon")))
        exited = self.add(FakeLogContainer("c-done", f"redamon-gvm-{PID}",
                                           cm.run_labels(PID, LOG_ID, "gvm"), status="exited"))
        exited.emit(stamp(0), "old")
        summary = self.archiver.adopt()
        self.assertEqual((summary["created"], summary["skipped"]), (1, 1))
        (entry,) = self.archiver.tracked_ids()
        self.assertTrue(entry.startswith("recon/"))
        self.assertFalse(os.path.exists(self.group_dir("gvm")))
        self.assertEqual(exited.log_calls, [])

    def test_lines_sharing_the_last_saved_stamp_are_neither_lost_nor_repeated(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        c.emit(stamp(1, 5), "b")
        c.emit(stamp(1, 5), "c")  # two saved lines on the last stamp
        self.archiver.tick()
        c.emit(stamp(1, 5), "d")  # a third on it, printed after the save
        c.emit(stamp(2), "e")
        again = self.restarted()
        again.adopt()
        again.tick()
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a", f"{stamp(1, 5)} b", f"{stamp(1, 5)} c",
                                             f"{stamp(1, 5)} d", f"{stamp(2)} e"])

    def test_a_line_cut_by_a_crash_is_saved_once_after_adoption(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        self.archiver.tick()
        c.emit(stamp(1), "the whole line")
        with open(self.entry_files(entry)[0], "a", encoding="utf-8") as f:
            f.write(f"{stamp(1)} the who")  # the orchestrator died mid-write
        again = self.restarted()
        again.adopt()
        again.tick()
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a", f"{stamp(1)} the whole line"])

    def test_broker_owned_and_misnamed_containers_are_never_adopted(self):
        forged = cm.run_labels(PID, "e" * 32, "gvm")
        self.add(FakeLogContainer("c-broker", f"redamon-gvm-{PID}",
                                  {**forged, cm.BROKER_OWNED_LABEL: "1"}))
        self.add(FakeLogContainer("c-misnamed", "naabu-run-7", forged))
        self.add(FakeLogContainer("c-wrong-kind", f"redamon-recon-{PID}", forged))
        self.add(FakeLogContainer("c-unknown", "redamon-x", cm.run_labels(PID, "e" * 32, "codefix")))
        self.add(FakeLogContainer("c-bad-pid", "redamon-gvm-x", cm.run_labels("../x", "e" * 32, "gvm")))
        summary = self.archiver.adopt()
        self.assertEqual(summary["skipped"], 5)
        self.assertEqual(self.archiver.tracked_ids(), set())
        self.assertFalse(os.path.exists(os.path.join(self.root, "projects")))

    def test_a_running_meta_with_no_live_container_becomes_interrupted(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        self.archiver.tick()
        c.gone = True  # removed while the orchestrator was down
        summary = self.restarted().adopt()
        self.assertEqual(summary["interrupted"], 1)
        m = self.meta(entry)
        self.assertEqual(m["status"], "interrupted")
        self.assertIsNotNone(m["finished_at"])
        self.assertEqual(m["bytes"], os.path.getsize(self.entry_files(entry)[0]))

    def test_a_finished_entry_is_not_adopted_again(self):
        c, entry = self.track_gvm()
        c.exit(0)
        self.archiver.tick()  # finalized by the poll, the container stays until a status poll
        again = self.restarted()
        self.assertEqual(again.adopt()["skipped"], 1)
        self.assertEqual(again.tracked_ids(), set())
        self.assertEqual(self.meta(entry)["status"], "completed")

    def test_an_exited_container_found_at_adoption_is_finalized_by_the_first_tick(self):
        c, entry = self.track_gvm()
        c.emit(stamp(0), "a")
        self.archiver.tick()
        c.emit(stamp(1), "b")
        c.exit(2)
        again = self.restarted()
        again.adopt()
        again.tick()
        m = self.meta(entry)
        self.assertEqual((m["status"], m["exit_code"]), ("failed", 2))
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a", f"{stamp(1)} b"])

    def test_nothing_is_interrupted_when_the_containers_cannot_be_listed(self):
        c, entry = self.track_gvm()
        self.archiver.tick()
        self.client.containers.list_error = RuntimeError("daemon unreachable")
        self.restarted().adopt()
        self.assertEqual(self.meta(entry)["status"], "running")


class TestShutdown(_Base):
    def test_flush_all_reads_and_writes_the_meta_and_leaves_entries_running(self):
        c, entry = self.track_gvm()
        self.archiver.tick()
        c.emit(stamp(0), "a")
        c.emit(stamp(1), "b")
        self.archiver.flush_all()
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a", f"{stamp(1)} b"])
        m = self.meta(entry)
        self.assertEqual((m["status"], m["lines"]), ("running", 2))
        t = next(iter(self.archiver._tracked.values()))
        self.assertIsNone(t.writer._fd, "the file is closed for the process to exit")

    def test_start_adopts_before_it_returns_and_stop_flushes(self):
        c = self.add(gvm_container())
        c.emit(stamp(0), "a")

        async def go():
            started = await arch.start(self.client, root=self.root, reference=self.root)
            self.assertIs(arch.current(), started)
            ids = started.tracked_ids()
            await started.stop()
            return ids

        # start() installs the webapp's policy fetch; with no key it asks nothing and
        # adoption runs on the defaults.
        with mock.patch.dict(os.environ, {"WEB_CONCURRENCY": "1", "INTERNAL_API_KEY": ""}), \
                self.assertLogs(policy.logger, logging.WARNING):
            ids = asyncio.run(go())
        self.assertEqual(len(ids), 1, "a running scan is adopted before start() returns")
        self.assertIsNone(arch.current())
        (entry,) = ids
        self.assertEqual(self.lines(entry), [f"{stamp(0)} a"])
        self.assertEqual(self.meta(entry)["status"], "running", "left for the next start to adopt")

    def test_more_than_one_worker_keeps_the_archive_off(self):
        with mock.patch.dict(os.environ, {"WEB_CONCURRENCY": "2"}), \
                self.assertLogs(arch.logger, logging.ERROR):
            self.assertIsNone(asyncio.run(arch.start(self.client, root=self.root)))
        self.assertIsNone(arch.current())

    def test_no_logs_mount_keeps_the_archive_off(self):
        with mock.patch.dict(os.environ, {"WEB_CONCURRENCY": "1"}), \
                self.assertLogs(arch.logger, logging.WARNING):
            self.assertIsNone(asyncio.run(arch.start(self.client, root=None)))
        self.assertIsNone(arch.current())


class TestPlan(_Base):
    """The entry named before the spawn (plan), and track() keeping it."""

    HOST = "/srv/redamon/logs"

    def setUp(self):
        super().setUp()
        self.archiver.host_root = self.HOST

    def at(self, level, enabled=True):
        policy.set_fetcher(lambda ids: {p: {"gvm": GroupPolicy(enabled=enabled, level=level)} for p in ids})

    def test_debug_makes_the_detail_folder_and_track_keeps_the_plans_stem(self):
        self.at("debug")
        plan = self.archiver.plan("gvm", PID, LOG_ID)
        folder = os.path.join(self.group_dir(), f"{plan.stem}.detail")
        self.assertTrue(os.path.isdir(folder))
        self.assertEqual(os.stat(folder).st_mode & 0o777, 0o755)
        self.assertEqual(plan.detail_host_path, f"{self.HOST}/projects/{PID}/gvm/{plan.stem}.detail")
        self.assertEqual((plan.level, plan.detail, plan.enabled), ("debug", "raw", True))
        self.assertRegex(plan.stem, rf"^\d{{8}}T\d{{6}}Z_{LOG_ID}$")
        c = self.add(gvm_container())
        c.emit(stamp(0), "a")
        # A later second must not rename the entry: the folder is already bound.
        with mock.patch.object(arch, "make_stem", side_effect=AssertionError("named twice")):
            entry = self.archiver.track(c, "gvm", PID, LOG_ID, "u1", plan=plan)
        self.assertEqual(entry, f"gvm/{plan.stem}")
        self.archiver.tick()
        m = self.meta(entry)
        self.assertEqual((m["level"], m["detail"]), ("debug", "raw"))
        self.assertEqual(m["started_at"], layout.iso_utc(plan.started))
        self.assertTrue(self.archiver.detail_running())
        c.exit(0)
        self.archiver.tick()
        self.assertFalse(self.archiver.detail_running(), "its run ended: nothing writes detail")

    def test_normal_and_an_unknown_host_path_make_nothing(self):
        for level, host in (("normal", self.HOST), ("verbose", "")):
            with self.subTest(level=level, host=host):
                self.at(level)
                self.archiver.host_root = host
                plan = self.archiver.plan("gvm", PID, LOG_ID)
                self.assertEqual((plan.level, plan.detail, plan.volumes), ("normal", "none", {}))
                self.assertEqual(plan.environment, {"REDAMON_LOG_LEVEL": "normal"})
                self.assertTrue(plan.enabled and plan.stem)
        self.assertFalse(os.path.exists(os.path.join(self.root, "projects")))

    def test_a_group_turned_off_plans_nothing_and_track_follows_the_plan(self):
        self.at("debug", enabled=False)
        plan = self.archiver.plan("gvm", PID, LOG_ID)
        self.assertFalse(plan.enabled)
        self.assertEqual(plan.volumes, {})
        # The policy changing between the plan and the track does not undo the plan.
        self.at("debug", enabled=True)
        self.assertIsNone(self.archiver.track(self.add(gvm_container()), "gvm", PID, LOG_ID, plan=plan))
        self.assertEqual(self.archiver.tracked_ids(), set())
        self.assertFalse(os.path.exists(os.path.join(self.root, "projects")))

    def test_an_existing_folder_of_that_name_is_never_bound(self):
        self.at("debug")
        os.makedirs(self.group_dir())
        fixed = f"20260102T030405Z_{LOG_ID}"
        planted = os.path.join(self.group_dir(), f"{fixed}.detail")
        elsewhere = tempfile.mkdtemp(prefix="elsewhere-")
        self.addCleanup(shutil.rmtree, elsewhere, True)
        os.symlink(elsewhere, planted)
        with mock.patch.object(arch, "make_stem", return_value=fixed), \
                self.assertLogs(arch.logger, logging.WARNING):
            plan = self.archiver.plan("gvm", PID, LOG_ID)
        self.assertEqual((plan.level, plan.detail_host_path), ("normal", ""))
        self.assertTrue(os.path.islink(planted))

    def test_a_link_on_the_way_is_refused(self):
        self.at("debug")
        outside = tempfile.mkdtemp(prefix="logs-outside-")
        self.addCleanup(shutil.rmtree, outside, True)
        os.makedirs(os.path.join(self.root, "projects", PID))
        os.symlink(outside, self.group_dir())
        with self.assertLogs(arch.logger, logging.WARNING):
            plan = self.archiver.plan("gvm", PID, LOG_ID)
        self.assertEqual(plan.detail, "none")
        self.assertEqual(os.listdir(outside), [])

    def test_a_kind_project_or_id_it_cannot_name_plans_nothing(self):
        self.at("debug")
        for args in (("codefix", PID, LOG_ID), ("gvm", "../etc", LOG_ID), ("gvm", PID, "../x")):
            with self.subTest(args=args):
                self.assertIs(self.archiver.plan(*args), arch.NO_ENTRY)
        self.assertFalse(os.path.exists(os.path.join(self.root, "projects")))

    def test_the_end_of_a_detail_entry_is_announced_once(self):
        # The sweeper looks once a minute; a scan shorter than that would otherwise
        # be neither running nor waiting at its next look, and wait for the hourly sweep.
        self.at("debug")
        plan = self.archiver.plan("gvm", PID, LOG_ID)
        c = self.add(gvm_container())
        c.emit(stamp(0), "a")
        self.archiver.track(c, "gvm", PID, LOG_ID, plan=plan)
        self.archiver.tick()
        self.assertFalse(self.archiver.take_detail_ended())
        c.exit(0)
        self.archiver.tick()
        self.assertTrue(self.archiver.take_detail_ended())
        self.assertFalse(self.archiver.take_detail_ended(), "read once")
        self.at("normal")
        other = "e" * 32
        quiet = self.add(gvm_container("c-quiet", log_id=other))
        self.archiver.track(quiet, "gvm", PID, other, plan=self.archiver.plan("gvm", PID, other))
        quiet.exit(0)
        self.archiver.finalize_sync(quiet)
        self.assertFalse(self.archiver.take_detail_ended(), "an entry with no detail ends silently")

    def test_live_runs_lists_the_labelled_live_containers(self):
        self.add(gvm_container("c-live"))
        self.add(FakeLogContainer("c-paused", "redamon-recon-p2",
                                  cm.run_labels("p2", RUN_ID, "full_recon"), status="paused"))
        self.add(FakeLogContainer("c-done", "redamon-gvm-p3",
                                  cm.run_labels("p3", "d" * 32, "gvm"), status="exited"))
        self.add(FakeLogContainer("c-plain", "someone-else"))
        self.assertEqual(self.archiver.live_runs(), {PID: {LOG_ID}, "p2": {RUN_ID}})
        self.client.containers.list_error = RuntimeError("daemon not answering")
        with self.assertLogs(arch.logger, logging.WARNING):
            self.assertIsNone(self.archiver.live_runs())

    def test_a_plan_for_another_run_is_ignored_by_track(self):
        self.at("debug")
        plan = self.archiver.plan("gvm", PID, LOG_ID)
        other = "f" * 32
        entry = self.archiver.track(self.add(gvm_container(log_id=other)), "gvm", PID, other, plan=plan)
        self.assertNotEqual(entry, f"gvm/{plan.stem}")
        self.archiver.tick()
        self.assertEqual(self.meta(entry)["detail"], "none")


class TestKinds(unittest.TestCase):
    def test_the_name_prefixes_match_the_spawns_names(self):
        m = cm.ContainerManager.__new__(cm.ContainerManager)
        names = {
            "full_recon": m._get_container_name(PID),
            "partial_recon": m._get_partial_container_name(PID, RUN_ID),
            "ai_attack": m._get_ai_attack_container_name(PID, RUN_ID),
            "gvm": m._get_gvm_container_name(PID),
            "github_hunt": m._get_github_hunt_container_name(PID),
            "supply_chain": m._get_supply_chain_container_name(PID),
            "trufflehog": m._get_trufflehog_container_name(PID, "git"),
        }
        self.assertEqual(set(names), set(arch.KIND_PREFIXES))
        for kind, name in names.items():
            self.assertTrue(name.startswith(arch.KIND_PREFIXES[kind]), (kind, name))
            others = [k for k, p in arch.KIND_PREFIXES.items() if k != kind and name.startswith(p)]
            self.assertEqual(others, [], f"{name} also matches {others}")

    def test_every_kind_has_a_scan_group(self):
        self.assertEqual(set(arch.KIND_GROUPS.values()), set(layout.SCAN_GROUPS))

    def test_exit_status(self):
        # A deliberate stop is `stopped` whatever the scanner exits with: GitHub
        # hunt may exit 0, GVM 130, recon 143, the grace's SIGKILL 137.
        for code in (0, 1, 130, 137, 143, None):
            self.assertEqual(arch.exit_status(code, True), "stopped", code)
        self.assertEqual(arch.exit_status(0, False), "completed")
        for code in (1, 130, 137, 143, None):
            self.assertEqual(arch.exit_status(code, False), "failed", code)


if __name__ == "__main__":
    unittest.main()
