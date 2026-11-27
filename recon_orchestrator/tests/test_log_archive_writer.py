"""log_archive.writer: one scan entry on disk.

Every line reaches the file ANSI-stripped, redacted and stamped; the file is
capped with a marker; the meta is replaced atomically; everything belongs to the
logs root's owner; and a full, read-only or missing disk turns the entry
`unavailable` once, never into an exception in the scan.
"""
import errno
import json
import logging
import os
import shutil
import tempfile
import unittest
from unittest import mock

from log_archive import layout, writer as writer_mod
from log_archive.redaction import REDACTION_VERSION
from log_archive.writer import LogWriter

AS_ROOT = os.geteuid() == 0
ST = "2026-01-02T03:04:05.000000001Z"


class _Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, self.root, True)
        writer_mod._last_warning = float("-inf")
        layout._chown_refusal_logged = False

    def make(self, stem="20260102T030405Z_abc", **kw):
        meta = kw.pop("meta", {"kind": "gvm", "log_id": "abc", "container": "redamon-gvm-p1",
                               "actor_user_id": "u1", "started_at": "2026-01-02T03:04:05Z"})
        return LogWriter(self.root, "p1", "gvm", stem, meta=meta, **kw)

    def path(self, name):
        return os.path.join(self.root, "projects", "p1", "gvm", name)

    def text(self, w):
        with open(self.path(w.log_name), encoding="utf-8") as f:
            return f.read()

    def meta(self, w):
        with open(self.path(w.meta_name), encoding="utf-8") as f:
            return json.load(f)


class TestAppend(_Base):
    def test_opening_writes_the_meta_and_no_log_yet(self):
        w = self.make()
        self.assertTrue(w.open())
        m = self.meta(w)
        self.assertEqual(m["schema"], 1)
        self.assertEqual(m["id"], "gvm/20260102T030405Z_abc")
        self.assertEqual((m["project_id"], m["group"], m["kind"]), ("p1", "gvm", "gvm"))
        self.assertEqual(m["status"], "running")
        self.assertEqual(m["redaction"], REDACTION_VERSION)
        self.assertEqual(m["detail"], "none")
        for field in ("run_id", "log_id", "container", "actor_user_id", "level", "exit_code",
                      "oom_killed", "started_at", "finished_at", "bytes", "lines", "truncated",
                      "compressed", "artifacts"):
            self.assertIn(field, m)
        self.assertFalse(os.path.exists(self.path(w.log_name)))

    def test_lines_are_appended_with_their_stamp(self):
        w = self.make()
        self.assertEqual(w.append([(ST, "first"), (ST, "second")]), 2)
        self.assertEqual(w.append([(None, "no stamp"), (ST, "")]), 2)
        self.assertEqual(self.text(w), f"{ST} first\n{ST} second\nno stamp\n{ST}\n")
        self.assertEqual(w.lines, 4)
        self.assertEqual(w.bytes, os.path.getsize(self.path(w.log_name)))

    def test_ansi_codes_are_stripped(self):
        w = self.make()
        w.append([(ST, "\x1b[1;32m[+] found\x1b[0m done")])
        self.assertEqual(self.text(w), f"{ST} [+] found done\n")

    def test_every_line_is_redacted(self):
        w = self.make()
        w.append([
            (ST, "Authorization: Bearer abcdefghijklmnop0123"),
            (ST, "token ghp_" + "a" * 36),
            (ST, "clone https://user:hunter2pass@git.example.com/r.git"),
            (ST, "\x1b[31mapi_key=sk-" + "B" * 30 + "\x1b[0m"),
        ])
        text = self.text(w)
        for secret in ("abcdefghijklmnop0123", "a" * 36, "hunter2pass", "B" * 30):
            self.assertNotIn(secret, text)
        self.assertEqual(text.count("[REDACTED]"), 4)

    def test_the_cap_writes_the_marker_and_stops(self):
        w = self.make(max_mb=1)
        w.max_bytes = 100  # the cap in bytes, so the test stays small
        line = "x" * 40
        self.assertEqual(w.append([(None, line), (None, line), (None, line)]), 2)
        self.assertTrue(w.truncated)
        self.assertEqual(w.append([(None, "later")]), 0)
        self.assertEqual(self.text(w), f"{line}\n{line}\n[log truncated at 1 MB]\n")
        m = self.meta(w)
        self.assertTrue(m["truncated"])
        self.assertEqual(m["lines"], 2)

    def test_the_meta_is_rewritten_every_30_seconds_while_running(self):
        now = [1000.0]
        w = self.make(clock=lambda: now[0])
        w.open()
        w.append([(ST, "a")])
        w.write_meta()
        self.assertEqual(self.meta(w)["lines"], 0, "not due yet")
        now[0] += writer_mod.META_INTERVAL_S
        w.write_meta()
        self.assertEqual(self.meta(w)["lines"], 1)

    def test_the_meta_is_replaced_atomically(self):
        w = self.make()
        w.open()
        before = self.meta(w)
        w.append([(ST, "a")])
        with mock.patch.object(layout.os, "replace", side_effect=OSError(errno.EIO, "boom")):
            w.write_meta(force=True)
        # The old document stands whole, and no temp file is left beside it.
        self.assertEqual(self.meta(w), before)
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.path(w.meta_name)))),
                         sorted([w.meta_name, w.log_name]))

    def test_finalize_records_the_end_and_makes_an_empty_log(self):
        w = self.make()
        w.finalize("failed", exit_code=1, oom_killed=True)
        m = self.meta(w)
        self.assertEqual((m["status"], m["exit_code"], m["oom_killed"]), ("failed", 1, True))
        self.assertRegex(m["finished_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(self.text(w), "")

    def test_a_link_planted_for_the_group_folder_is_never_written_through(self):
        outside = tempfile.mkdtemp(prefix="outside-")
        self.addCleanup(shutil.rmtree, outside, True)
        os.makedirs(os.path.join(self.root, "projects", "p1"))
        os.symlink(outside, os.path.join(self.root, "projects", "p1", "gvm"))
        w = self.make()
        self.assertEqual(w.append([(ST, "a")]), 0)
        self.assertTrue(w.unavailable)
        self.assertEqual(os.listdir(outside), [])

    def test_a_link_planted_for_the_log_file_is_never_written_through(self):
        outside = os.path.join(tempfile.mkdtemp(prefix="outside-"), "victim")
        open(outside, "w").close()
        w = self.make()
        w.open()
        os.symlink(outside, self.path(w.log_name))
        self.assertEqual(w.append([(ST, "a")]), 0)
        self.assertEqual(os.path.getsize(outside), 0)


class TestOwnership(_Base):
    @unittest.skipUnless(AS_ROOT, "giving a file to another uid needs root")
    def test_everything_belongs_to_the_roots_owner(self):
        os.chown(self.root, 12345, 23456)
        w = self.make()
        w.append([(ST, "a")])
        w.finalize("completed", exit_code=0)
        for rel in ("projects", "projects/p1", "projects/p1/gvm",
                    f"projects/p1/gvm/{w.log_name}", f"projects/p1/gvm/{w.meta_name}"):
            st = os.stat(os.path.join(self.root, rel))
            self.assertEqual((st.st_uid, st.st_gid), (12345, 23456), rel)
            self.assertEqual(st.st_mode & 0o777, 0o755 if "." not in rel else 0o644, rel)

    def test_a_refused_chown_never_raises_and_is_logged_once(self):
        with mock.patch.object(layout.os, "fchown", side_effect=PermissionError(1, "refused")), \
                self.assertLogs(layout.logger, logging.WARNING) as logs:
            w = self.make()
            self.assertEqual(w.append([(ST, "a")]), 1)
            w.finalize("completed", exit_code=0)
        self.assertEqual(self.meta(w)["status"], "completed")
        self.assertEqual(len([r for r in logs.records if "owner" in r.getMessage()]), 1)


class TestUnavailable(_Base):
    def test_a_full_disk_gives_unavailable_once(self):
        w = self.make()
        w.open()
        with mock.patch.object(writer_mod, "_write_all",
                               side_effect=OSError(errno.ENOSPC, "No space left on device")), \
                self.assertLogs(writer_mod.logger, logging.WARNING) as logs:
            self.assertEqual(w.append([(ST, "a")]), 0)
            self.assertEqual(w.append([(ST, "b")]), 0)
            w.write_meta(force=True)
            w.finalize("completed", exit_code=0)
        self.assertEqual(len(logs.records), 1)
        m = self.meta(w)
        self.assertEqual((m["status"], m["error"]), ("unavailable", "ENOSPC"))
        self.assertEqual(m["exit_code"], 0, "how the run ended is still recorded")

    def test_a_read_only_disk_gives_unavailable_once_and_never_raises(self):
        erofs = OSError(errno.EROFS, "Read-only file system")
        with mock.patch.object(layout, "open_entry_dir", side_effect=erofs), \
                self.assertLogs(writer_mod.logger, logging.WARNING) as logs:
            w = self.make()
            self.assertFalse(w.open())
            self.assertEqual(w.append([(ST, "a")]), 0)
            w.finalize("completed", exit_code=0)
        self.assertEqual(len(logs.records), 1)
        self.assertEqual((w.status, w.meta()["error"]), ("unavailable", "EROFS"))

    def test_a_missing_root_never_raises(self):
        w = LogWriter(os.path.join(self.root, "gone"), "p1", "gvm", "s1")
        self.assertEqual(w.append([(ST, "a")]), 0)
        w.finalize("completed")
        self.assertTrue(w.unavailable)

    def test_the_warning_is_rate_limited_across_writers(self):
        with mock.patch.object(layout, "open_entry_dir", side_effect=OSError(errno.ENOSPC, "full")), \
                self.assertLogs(writer_mod.logger, logging.WARNING) as logs:
            for stem in ("s1", "s2", "s3"):
                self.make(stem=stem).open()
        self.assertEqual(len(logs.records), 1)

    def test_a_log_driver_that_cannot_be_read(self):
        w = self.make()
        w.open()
        w.mark_unavailable("the container's log driver cannot be read back")
        self.assertEqual(self.meta(w)["status"], "unavailable")
        self.assertIn("log driver", self.meta(w)["error"])


class TestResume(_Base):
    def test_resume_takes_size_and_lines_from_the_file_and_returns_its_tail(self):
        w = self.make()
        w.append([(ST, "a"), (ST, "b")])
        w.close()
        again = self.make(meta=self.meta(w))
        tail = again.resume()
        self.assertEqual(tail, [f"{ST} a", f"{ST} b"])
        self.assertEqual((again.lines, again.bytes), (2, os.path.getsize(self.path(w.log_name))))
        again.append([(ST, "c")])
        self.assertEqual(self.text(again), f"{ST} a\n{ST} b\n{ST} c\n")

    def test_a_line_cut_by_a_crash_is_truncated_away_so_it_is_saved_once(self):
        w = self.make()
        w.append([(ST, "whole")])
        w.close()
        with open(self.path(w.log_name), "a", encoding="utf-8") as f:
            f.write(f"{ST} cut sh")
        again = self.make(meta=self.meta(w))
        self.assertEqual(again.resume(), [f"{ST} whole"])
        self.assertEqual(self.text(again), f"{ST} whole\n")
        self.assertEqual((again.lines, again.bytes), (1, os.path.getsize(self.path(w.log_name))))
        # The next read writes the line again, whole: one copy, no fragment.
        again.append([(ST, "cut short"), (ST, "next")])
        self.assertEqual(self.text(again), f"{ST} whole\n{ST} cut short\n{ST} next\n")
        self.assertEqual(again.lines, 3)

    def test_a_file_that_is_one_cut_line_resumes_empty(self):
        w = self.make()
        w.open()
        with open(self.path(w.log_name), "w", encoding="utf-8") as f:
            f.write(f"{ST} " + "x" * 200_000)
        again = self.make(meta=self.meta(w))
        self.assertEqual(again.resume(), [])
        self.assertEqual((again.lines, again.bytes), (0, 0))
        self.assertEqual(self.text(again), "")

    def test_the_count_starts_from_the_meta_not_from_the_top_of_the_file(self):
        w = self.make()
        w.append([(ST, f"line {i}") for i in range(5)])
        w.write_meta(force=True)  # the last meta saved: 5 lines
        saved = self.meta(w)
        w.append([(ST, "after the meta 1"), (ST, "after the meta 2")])
        w.close()  # the orchestrator dies before the next meta write
        counted = []
        real = writer_mod._count_newlines

        def spy(fd, start, end):
            counted.append((start, end))
            return real(fd, start, end)
        again = self.make(meta=saved)
        with mock.patch.object(writer_mod, "_count_newlines", spy):
            again.resume()
        size = os.path.getsize(self.path(w.log_name))
        self.assertEqual(counted, [(saved["bytes"], size)], "only what the meta did not count is read")
        self.assertEqual((again.lines, again.bytes), (7, size))
        again.append([(ST, "after the restart")])
        self.assertEqual(again.lines, 8)

    def test_a_meta_with_no_usable_count_falls_back_to_counting_the_file(self):
        w = self.make()
        w.append([(ST, "a"), (ST, "b"), (ST, "c")])
        w.close()
        for meta in ({}, {"lines": "3", "bytes": 10}, {"lines": 1, "bytes": 10 ** 9}):
            again = self.make(meta=meta)
            again.resume()
            self.assertEqual(again.lines, 3, meta)

    def test_a_marker_the_meta_never_saw_still_caps_the_entry(self):
        w = self.make()
        w.append([(ST, "a")])
        w.write_meta(force=True)
        saved = self.meta(w)
        w.max_bytes = w.bytes + 5
        with mock.patch.object(w, "write_meta"):  # dies before the forced meta write
            w.append([(ST, "too long for the cap")])
        w.close()
        again = self.make(meta=saved)
        again.resume()
        self.assertTrue(again.truncated)
        self.assertEqual(again.lines, 1, "the marker is no line of the scan's")
        self.assertEqual(again.append([(ST, "more")]), 0)

    def test_a_truncated_entry_stays_truncated(self):
        w = self.make()
        w.max_bytes = 10
        w.append([(None, "x" * 20)])
        w.close()
        again = self.make(meta=self.meta(w))
        again.resume()
        self.assertTrue(again.truncated)
        self.assertEqual(again.lines, 0, "the marker is no line of the scan's")
        self.assertEqual(again.append([(ST, "more")]), 0)

    def test_an_entry_with_no_log_yet_resumes_empty(self):
        w = self.make()
        w.open()
        self.assertEqual(self.make(meta=self.meta(w)).resume(), [])


class TestMaxFileMb(unittest.TestCase):
    def test_the_env_knob(self):
        for raw, mb in (("", 256), ("512", 512), ("junk", 256), ("0", 256), ("-3", 256)):
            with mock.patch.dict(os.environ, {"LOGS_MAX_FILE_MB": raw}):
                self.assertEqual(writer_mod.max_file_mb(), mb, raw)


if __name__ == "__main__":
    unittest.main()
