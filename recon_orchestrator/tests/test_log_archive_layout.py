"""log_archive.layout: names, ownership, the descriptor walk, atomic JSON, entry locks.

The agent writes under the same logs root this root-run process walks, so a link
planted anywhere on a path must be refused, never followed, and every file the
archive makes must belong to the root's owner.
"""
import json
import logging
import os
import shutil
import stat
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from unittest import mock

from log_archive import layout

AS_ROOT = os.geteuid() == 0


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        layout._chown_refusal_logged = False

    def tearDown(self):
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)


class TestNames(unittest.TestCase):
    def test_the_ten_groups_and_the_seven_scan_groups(self):
        self.assertEqual(len(layout.GROUPS), 10)
        self.assertEqual(set(layout.SCAN_GROUPS),
                         {"recon", "partial_recon", "gvm", "github_hunt", "trufflehog",
                          "supply_chain", "ai_attack"})
        self.assertEqual(set(layout.GROUPS) - set(layout.SCAN_GROUPS), {"agent", "triage", "codefix"})

    def test_a_part_keeps_only_the_safe_characters(self):
        self.assertEqual(layout.safe_part("Sub Domain/../x.y"), "Sub_Domain____x_y")
        self.assertEqual(layout.safe_part("a" * 100), "a" * 64)
        self.assertEqual(layout.safe_part("ok-id_1"), "ok-id_1")

    def test_project_ids(self):
        self.assertTrue(layout.valid_pid("cm0000000000000000000000aa"))
        for bad in ("", "../x", "a/b", "a.b", "_lead", "-lead", "CON", "a" * 65, None, 7):
            self.assertFalse(layout.valid_pid(bad), bad)

    def test_stems_and_groups(self):
        self.assertTrue(layout.valid_stem("20260102T030405Z_nuclei_9f8e"))
        for bad in ("", "a.b", "../x", "a" * 161, None):
            self.assertFalse(layout.valid_stem(bad), bad)
        self.assertTrue(layout.valid_group("agent"))
        self.assertFalse(layout.valid_group("system"))

    def test_time_formats(self):
        at = datetime(2026, 1, 2, 3, 4, 5, 999, tzinfo=timezone.utc)
        self.assertEqual(layout.utc_stamp(at), "20260102T030405Z")
        self.assertEqual(layout.iso_utc(at), "2026-01-02T03:04:05Z")


class TestDescriptorWalk(_Tmp):
    def test_it_opens_and_makes_the_path(self):
        made = []
        fd = layout.open_dir_nofollow(self.root, ("projects", "p1", "recon"), create=True,
                                      on_create=lambda f: made.append(os.fstat(f).st_ino))
        try:
            self.assertTrue(stat.S_ISDIR(os.fstat(fd).st_mode))
        finally:
            os.close(fd)
        leaf = os.path.join(self.root, "projects", "p1", "recon")
        self.assertEqual(stat.S_IMODE(os.stat(leaf).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, "projects")).st_mode), 0o755)
        self.assertEqual(len(made), 3)
        # A second walk makes nothing.
        os.close(layout.open_dir_nofollow(self.root, ("projects", "p1", "recon"), create=True,
                                          on_create=lambda f: made.append(f)))
        self.assertEqual(len(made), 3)

    def test_a_link_at_the_leaf_is_refused(self):
        outside = tempfile.mkdtemp(prefix="outside-")
        os.makedirs(os.path.join(self.root, "projects", "p1"))
        os.symlink(outside, os.path.join(self.root, "projects", "p1", "recon"))
        with self.assertRaises(layout.UnsafePath):
            layout.open_dir_nofollow(self.root, ("projects", "p1", "recon"))
        with self.assertRaises(layout.UnsafePath):
            layout.open_dir_nofollow(self.root, ("projects", "p1", "recon"), create=True)
        self.assertEqual(os.listdir(outside), [])

    def test_a_link_at_an_intermediate_folder_is_refused(self):
        outside = tempfile.mkdtemp(prefix="outside-")
        os.makedirs(os.path.join(self.root, "projects"))
        os.symlink(outside, os.path.join(self.root, "projects", "p1"))
        with self.assertRaises(layout.UnsafePath):
            layout.open_dir_nofollow(self.root, ("projects", "p1", "recon"), create=True)
        self.assertEqual(os.listdir(outside), [], "nothing may be made through the link")

    def test_a_file_where_a_folder_belongs_is_refused(self):
        open(os.path.join(self.root, "projects"), "w").close()
        with self.assertRaises(OSError):
            layout.open_dir_nofollow(self.root, ("projects", "p1"), create=True)

    def test_the_refusal_is_an_oserror_and_takes_the_callers_class(self):
        os.symlink(self.root, os.path.join(self.root, "loop"))
        with self.assertRaises(OSError):
            layout.open_dir_nofollow(self.root, ("loop",))

        class Mine(Exception):
            pass
        with self.assertRaises(Mine):
            layout.open_dir_nofollow(self.root, ("loop",), error=Mine)

    def test_a_descriptor_base_is_not_consumed(self):
        base = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.close(layout.open_dir_nofollow(base, ("a",), create=True))
            os.fstat(base)  # still open
        finally:
            os.close(base)


class TestOwnership(_Tmp):
    @unittest.skipUnless(AS_ROOT, "giving a file to another uid needs root")
    def test_created_entries_belong_to_the_roots_owner(self):
        os.chown(self.root, 12345, 23456)
        fd = layout.open_entry_dir(self.root, "p1", "gvm", create=True)
        try:
            layout.write_json_atomic(fd, "x.meta.json", {"a": 1}, root=self.root)
        finally:
            os.close(fd)
        for path in ("projects", "projects/p1", "projects/p1/gvm", "projects/p1/gvm/x.meta.json"):
            st = os.stat(os.path.join(self.root, path))
            self.assertEqual((st.st_uid, st.st_gid), (12345, 23456), path)

    def test_a_refused_chown_is_logged_once_and_never_raises(self):
        target = os.path.join(self.root, "f")
        open(target, "w").close()
        with mock.patch.object(layout.os, "chown", side_effect=PermissionError(1, "refused")), \
                self.assertLogs(layout.logger, logging.WARNING) as logs:
            layout.chown_to_root_owner(target, root=self.root)
            layout.chown_to_root_owner(target, root=self.root)
        self.assertEqual(len(logs.records), 1)

    def test_a_link_is_never_followed(self):
        outside = os.path.join(tempfile.mkdtemp(prefix="outside-"), "victim")
        open(outside, "w").close()
        link = os.path.join(self.root, "link")
        os.symlink(outside, link)
        with mock.patch.object(layout.os, "chown") as chown:
            layout.chown_to_root_owner(link, root=self.root)
        self.assertEqual(chown.call_args.kwargs, {"follow_symlinks": False})

    def test_no_root_means_nothing_to_do(self):
        with mock.patch.object(layout, "LOGS_ROOT", None), \
                mock.patch.object(layout.os, "chown") as chown:
            layout.chown_to_root_owner("/anything")
        chown.assert_not_called()


class TestRootRepair(_Tmp):
    @unittest.skipUnless(AS_ROOT, "needs root to own and give away files")
    def test_a_root_owned_root_goes_to_the_checkouts_owner(self):
        reference = tempfile.mkdtemp(prefix="recon-")
        os.chown(reference, 12345, 23456)
        os.makedirs(os.path.join(self.root, "projects", "p1", "agent"))
        open(os.path.join(self.root, "projects", "p1", "agent", "session.log"), "w").close()
        os.chown(self.root, 0, 0)
        changed = layout.repair_root_owner(self.root, reference)
        self.assertGreaterEqual(changed, 5)
        for dirpath, dirs, files in os.walk(self.root):
            for name in [dirpath] + [os.path.join(dirpath, n) for n in dirs + files]:
                self.assertEqual(os.stat(name).st_uid, 12345, name)

    @unittest.skipUnless(AS_ROOT, "needs root to own and give away files")
    def test_the_repair_never_leaves_the_root_through_a_link(self):
        reference = tempfile.mkdtemp(prefix="recon-")
        os.chown(reference, 12345, 23456)
        outside = tempfile.mkdtemp(prefix="outside-")
        victim = os.path.join(outside, "victim")
        open(victim, "w").close()
        os.chown(outside, 0, 0)
        os.chown(victim, 0, 0)
        os.symlink(outside, os.path.join(self.root, "dir-link"))
        os.symlink(victim, os.path.join(self.root, "file-link"))
        os.chown(self.root, 0, 0)
        layout.repair_root_owner(self.root, reference)
        self.assertEqual(os.stat(outside).st_uid, 0)
        self.assertEqual(os.stat(victim).st_uid, 0)

    @unittest.skipUnless(AS_ROOT, "needs root to own files")
    def test_nothing_changes_when_the_root_has_an_owner_or_the_checkout_is_roots(self):
        reference = tempfile.mkdtemp(prefix="recon-")
        os.chown(self.root, 0, 0)
        os.chown(reference, 0, 0)
        self.assertEqual(layout.repair_root_owner(self.root, reference), 0)
        os.chown(self.root, 12345, 12345)
        os.chown(reference, 23456, 23456)
        self.assertEqual(layout.repair_root_owner(self.root, reference), 0)
        self.assertEqual(os.stat(self.root).st_uid, 12345)

    def test_a_missing_folder_is_no_error(self):
        self.assertEqual(layout.repair_root_owner(os.path.join(self.root, "nope"), self.root), 0)


class TestJson(_Tmp):
    def _dir(self):
        return layout.open_entry_dir(self.root, "p1", "recon", create=True)

    def test_round_trip_and_no_temp_left(self):
        fd = self._dir()
        try:
            layout.write_json_atomic(fd, "s.meta.json", {"status": "running"}, root=self.root)
            layout.write_json_atomic(fd, "s.meta.json", {"status": "completed"}, root=self.root)
            self.assertEqual(layout.read_json_nofollow(fd, "s.meta.json"), {"status": "completed"})
            self.assertEqual(os.listdir(fd), ["s.meta.json"])
            self.assertEqual(stat.S_IMODE(os.stat("s.meta.json", dir_fd=fd).st_mode), 0o644)
        finally:
            os.close(fd)

    def test_a_failed_rename_keeps_the_old_document_and_leaves_no_temp(self):
        fd = self._dir()
        try:
            layout.write_json_atomic(fd, "s.meta.json", {"v": 1}, root=self.root)
            with mock.patch.object(layout.os, "replace", side_effect=OSError(28, "full")):
                with self.assertRaises(OSError):
                    layout.write_json_atomic(fd, "s.meta.json", {"v": 2}, root=self.root)
            self.assertEqual(layout.read_json_nofollow(fd, "s.meta.json"), {"v": 1})
            self.assertEqual(os.listdir(fd), ["s.meta.json"])
        finally:
            os.close(fd)

    def test_a_bad_meta_reads_as_unknown(self):
        fd = self._dir()
        try:
            for name, body in (("corrupt.meta.json", b"{not json"), ("list.meta.json", b"[1]")):
                with open(os.open(name, os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd), "wb") as f:
                    f.write(body)
            self.assertIsNone(layout.read_json_nofollow(fd, "corrupt.meta.json"))
            self.assertIsNone(layout.read_json_nofollow(fd, "list.meta.json"))
            self.assertIsNone(layout.read_json_nofollow(fd, "missing.meta.json"))
            outside = os.path.join(tempfile.mkdtemp(prefix="outside-"), "x.json")
            with open(outside, "w") as f:
                json.dump({"secret": True}, f)
            os.symlink(outside, "link.meta.json", dir_fd=fd)
            self.assertIsNone(layout.read_json_nofollow(fd, "link.meta.json"))
        finally:
            os.close(fd)


class TestDetailFolder(_Tmp):
    def setUp(self):
        super().setUp()
        layout._detail_fallback_logged = False

    def folder(self, stem="20260102T030405Z_r1"):
        return os.path.join(self.root, "projects", "p1", "gvm", f"{stem}.detail")

    def test_the_caps_and_their_defaults(self):
        keys = ("LOGS_DETAIL_MAX_FILE_MB", "LOGS_DETAIL_MAX_RUN_MB")
        for raw, file_mb, run_mb in (("", 32, 512), ("7", 7, 7), ("0", 32, 512), ("-1", 32, 512),
                                     ("lots", 32, 512)):
            with self.subTest(raw=raw), mock.patch.dict(os.environ, {k: raw for k in keys}):
                self.assertEqual((layout.detail_max_file_mb(), layout.detail_max_run_mb()), (file_mb, run_mb))
        with mock.patch.dict(os.environ, {"LOGS_DETAIL_MAX_RUN_MB": "2"}):
            self.assertEqual(layout.detail_oversize_bytes(), 2 * 1024 * 1024 + layout.DETAIL_OVERSIZE_MARGIN)

    def test_it_makes_a_new_folder_0755_for_the_roots_owner(self):
        chowned = []
        with mock.patch.object(layout, "chown_to_root_owner",
                               lambda target, root=None: chowned.append(root)):
            layout.make_detail_dir(self.root, "p1", "gvm", "20260102T030405Z_r1")
        self.assertEqual(stat.S_IMODE(os.lstat(self.folder()).st_mode), 0o755)
        self.assertEqual(os.listdir(self.folder()), [])
        # The group's folders and the detail folder itself.
        self.assertEqual(chowned, [self.root] * 4)

    def test_owner_uid_takes_the_folder(self):
        calls = []
        with mock.patch.object(layout.os, "fchown", lambda fd, uid, gid: calls.append((uid, gid))):
            layout.make_detail_dir(self.root, "p1", "gvm", "20260102T030405Z_r1", owner_uid=10001)
        self.assertEqual(calls[-1], (10001, 10001))
        self.assertEqual(stat.S_IMODE(os.lstat(self.folder()).st_mode), 0o755)

    def test_a_refused_owner_uid_opens_the_folder_rather_than_lock_the_scan_out(self):
        def fchown(fd, uid, gid):
            if uid == 10001:
                raise PermissionError(1, "not permitted")
        with mock.patch.object(layout.os, "fchown", fchown), \
                self.assertLogs(layout.logger, logging.WARNING):
            layout.make_detail_dir(self.root, "p1", "gvm", "20260102T030405Z_r1", owner_uid=10001)
        self.assertEqual(stat.S_IMODE(os.lstat(self.folder()).st_mode), 0o777)

    def test_an_existing_name_is_refused(self):
        os.makedirs(self.folder())
        open(os.path.join(self.folder(), "planted.out"), "w").close()
        with self.assertRaises(FileExistsError):
            layout.make_detail_dir(self.root, "p1", "gvm", "20260102T030405Z_r1")
        outside = tempfile.mkdtemp(prefix="outside-")
        self.addCleanup(shutil.rmtree, outside, True)
        os.symlink(outside, self.folder("20260102T030405Z_r2"))
        with self.assertRaises(FileExistsError):
            layout.make_detail_dir(self.root, "p1", "gvm", "20260102T030405Z_r2")
        self.assertEqual(os.listdir(outside), [])


class TestEntryLock(unittest.TestCase):
    def test_one_lock_per_entry(self):
        a = layout.entry_lock("p1", "recon", "s1")
        self.assertIs(layout.entry_lock("p1", "recon", "s1"), a)
        self.assertIsNot(layout.entry_lock("p1", "recon", "s2"), a)
        self.assertIsNot(layout.entry_lock("p2", "recon", "s1"), a)

    def test_it_excludes_another_thread(self):
        lock = layout.entry_lock("p1", "gvm", "busy")
        got = []
        with lock:
            t = threading.Thread(target=lambda: got.append(
                layout.entry_lock("p1", "gvm", "busy").acquire(timeout=0.05)))
            t.start()
            t.join()
        self.assertEqual(got, [False])
        self.assertFalse(lock.locked())


if __name__ == "__main__":
    unittest.main()
