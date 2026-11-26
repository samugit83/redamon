"""A default workspace folder whose name is already taken by a file or a dangling link.

`wordlists/` joined the default folders after projects existed: a workspace that already holds a
file or a link of that name must keep working (every fs_* tool resolves the root first), and the
clean-all must still bring the folder back.

Run: ./agentic/run_tests.sh tests/test_workspace_default_subdirs.py
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

_AGENTIC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _AGENTIC_DIR)

import workspace_fs  # noqa: E402

PID = "proj-subdirs"


class TakenDefaultName(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="redamon-ws-subdirs-")
        self._orig = workspace_fs.WORKSPACE_ROOT
        workspace_fs.WORKSPACE_ROOT = Path(self.tmp)
        self.root = Path(self.tmp) / PID
        self.root.mkdir()

    def tearDown(self):
        workspace_fs.WORKSPACE_ROOT = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _assert_still_works(self):
        with self.assertLogs(workspace_fs.logger, level="WARNING"):
            root = workspace_fs._workspace_root_for(PID)
        self.assertEqual(root, self.root)
        with self.assertLogs(workspace_fs.logger, level="WARNING"):
            resolved = workspace_fs.resolve_for_project(PID, "notes")
        self.assertEqual(resolved, self.root.resolve() / "notes")
        for sub in ("notes", "tool-outputs", "jobs", "uploads"):
            self.assertTrue((self.root / sub).is_dir(), sub)

    def test_a_file_named_like_the_folder(self):
        (self.root / "wordlists").write_text("cewl output\n")
        self._assert_still_works()
        self.assertTrue((self.root / "wordlists").is_file(), "the file is left as it is")

    def test_a_dangling_link_named_like_the_folder(self):
        os.symlink("/usr/share/no-such-dir-anywhere", self.root / "wordlists")
        self._assert_still_works()

    def test_clean_all_replaces_the_file_with_the_folder(self):
        (self.root / "wordlists").write_text("cewl output\n")
        with self.assertLogs(workspace_fs.logger, level="WARNING"):
            summary = workspace_fs.reset_for_project(PID)
        self.assertTrue((self.root / "wordlists").is_dir())
        self.assertIn("wordlists", summary["default_subdirs"])


if __name__ == "__main__":
    unittest.main()
