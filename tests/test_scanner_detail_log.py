"""The scanners' shared Verbose / Debug writer (scanners/*/detail_log.py).

Each scan image copies only its own folder, so the module exists four times and
must stay identical. Its contract: records go to <detail>/scanner.log and nowhere
else, stdout and stderr are what a normal run prints (a console never prints more,
and Python's lastResort lines survive the new handler on root), the file stops at
its cap with a marker, and nothing about detail ever raises.
"""

import io
import logging
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scanners"))

from trufflehog_scan import detail_log  # noqa: E402

COPIES = ["gvm_scan", "github_secret_hunt", "trufflehog_scan", "ai_attack_surface_scan"]


class LoggingTestCase(unittest.TestCase):
    """Root has no handler, as in a scan container; every logger is put back."""

    LOGGERS = ("scanner_x", "scanner_x.sub", "lib_y", "pkg", "pkg.child")

    def setUp(self):
        root = logging.getLogger()
        saved_handlers, saved_level = list(root.handlers), root.level
        saved = {n: (logging.getLogger(n).level, list(logging.getLogger(n).handlers))
                 for n in self.LOGGERS}

        def restore():
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            for name, (lvl, handlers) in saved.items():
                logging.getLogger(name).setLevel(lvl)
                logging.getLogger(name).handlers[:] = handlers

        self.addCleanup(restore)
        root.handlers[:] = []
        root.setLevel(logging.WARNING)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = tmp.name

    def env(self, level, folder=None, **extra):
        values = {"REDAMON_LOG_LEVEL": level,
                  "REDAMON_DETAIL_DIR": self.folder if folder is None else folder}
        values.update(extra)
        return mock.patch.dict(os.environ, values)

    def log_file(self):
        path = Path(self.folder, detail_log.LOG_NAME)
        return path.read_text() if path.exists() else None

    def emit_all(self):
        logging.getLogger("scanner_x.sub").debug("scanner debug line")
        logging.getLogger("scanner_x").info("scanner info line")
        logging.getLogger("scanner_x").warning("scanner warning line")
        logging.getLogger("lib_y").debug("library debug line")
        logging.getLogger("lib_y").warning("library warning line")

    def run_level(self, level, folder=None, **extra):
        """(stdout, stderr) of one attach, emit, close cycle at `level`."""
        out, err = io.StringIO(), io.StringIO()
        with self.env(level, folder, **extra), redirect_stdout(out), redirect_stderr(err):
            detail = detail_log.attach(("scanner_x",))
            try:
                self.emit_all()
            finally:
                detail.close()
        return out.getvalue(), err.getvalue()


class TestTheCopiesAreOne(unittest.TestCase):
    def test_every_scanner_holds_the_same_bytes(self):
        reference = (REPO_ROOT / "scanners" / COPIES[0] / "detail_log.py").read_bytes()
        for name in COPIES[1:]:
            with self.subTest(scanner=name):
                self.assertEqual((REPO_ROOT / "scanners" / name / "detail_log.py").read_bytes(),
                                 reference, f"scanners/{name}/detail_log.py has drifted")


class TestLevel(unittest.TestCase):
    def test_unset_and_unknown_values_are_normal(self):
        for raw, expected in [(None, "normal"), ("", "normal"), ("trace", "normal"),
                              ("verbose", "verbose"), (" DEBUG ", "debug")]:
            env = {} if raw is None else {"REDAMON_LOG_LEVEL": raw}
            with self.subTest(raw=raw), mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(detail_log.level(), expected)


class TestWhatIsWritten(LoggingTestCase):
    def test_verbose_writes_the_scanners_debug_and_a_librarys_warning(self):
        out, err = self.run_level("verbose")
        text = self.log_file()
        self.assertIn("DEBUG scanner_x.sub: scanner debug line", text)
        self.assertIn("INFO scanner_x: scanner info line", text)
        self.assertIn("WARNING lib_y: library warning line", text)
        self.assertNotIn("library debug line", text,
                         "a library logger is raised only when named, and only at Debug")
        self.assertEqual(out, "", "detail must never reach stdout")

    def test_debug_raises_the_named_library_loggers_too(self):
        with self.env("debug"):
            detail = detail_log.attach(("scanner_x",), debug_loggers=("lib_y",))
            logging.getLogger("lib_y").debug("library debug line")
            detail.close()
        self.assertIn("library debug line", self.log_file())

    def test_verbose_leaves_the_debug_loggers_alone(self):
        with self.env("verbose"):
            detail = detail_log.attach(("scanner_x",), debug_loggers=("lib_y",))
            logging.getLogger("lib_y").debug("library debug line")
            detail.close()
        self.assertNotIn("library debug line", self.log_file())

    def test_normal_writes_nothing(self):
        out, err = self.run_level("normal")
        self.assertEqual(os.listdir(self.folder), [])
        self.assertEqual(out, "")

    def test_the_file_is_readable_by_the_logs_owner(self):
        self.run_level("verbose")
        mode = os.stat(Path(self.folder, detail_log.LOG_NAME)).st_mode & 0o777
        self.assertEqual(mode, 0o644)


class TestOutputIsUnchanged(LoggingTestCase):
    def test_lastresort_lines_survive_the_handler_on_root(self):
        """With no handler anywhere Python prints a WARNING through lastResort; a
        handler on root would swallow it unless detail_log prints it the same way."""
        normal = self.run_level("normal")
        self.assertIn("scanner warning line", normal[1])
        self.assertIn("library warning line", normal[1])
        self.assertNotIn("scanner info line", normal[1])
        for level in ("verbose", "debug"):
            with self.subTest(level=level):
                self.assertEqual(self.run_level(level), normal)

    def test_a_logger_with_its_own_handler_still_stays_off_lastresort(self):
        logging.getLogger("lib_y").addHandler(logging.NullHandler())
        normal = self.run_level("normal")
        self.assertNotIn("library warning line", normal[1])
        self.assertEqual(self.run_level("verbose"), normal)

    def test_a_console_handler_prints_no_more_when_a_logger_is_raised(self):
        """A basicConfig console on root, and a library's own stream handler (as
        PyGithub adds to "github"), both at NOTSET: lowering a logger to DEBUG must
        not make either print a line it did not print before."""
        root_console, lib_console = io.StringIO(), io.StringIO()
        logging.getLogger().setLevel(logging.INFO)
        logging.getLogger().addHandler(logging.StreamHandler(root_console))
        logging.getLogger("pkg").setLevel(logging.INFO)
        logging.getLogger("pkg").addHandler(logging.StreamHandler(lib_console))

        def cycle(level):
            with self.env(level):
                detail = detail_log.attach(("scanner_x",), debug_loggers=("pkg.child",))
                logging.getLogger("scanner_x").debug("scanner debug line")
                logging.getLogger("scanner_x").info("scanner info line")
                logging.getLogger("pkg.child").debug("library request line")
                logging.getLogger("pkg.child").info("library info line")
                detail.close()
            consoles = root_console.getvalue(), lib_console.getvalue()
            root_console.truncate(0), root_console.seek(0)
            lib_console.truncate(0), lib_console.seek(0)
            return consoles

        normal = cycle("normal")
        self.assertIn("scanner info line", normal[0])
        self.assertIn("library info line", normal[1])
        self.assertEqual(cycle("debug"), normal)
        self.assertIn("library request line", self.log_file())
        self.assertIn("scanner debug line", self.log_file())


class TestNeverRaises(LoggingTestCase):
    def test_a_missing_folder_means_no_detail(self):
        missing = os.path.join(self.folder, "absent")
        normal = self.run_level("normal")
        self.assertEqual(self.run_level("verbose", missing), normal)
        self.assertFalse(os.path.exists(missing))
        with self.env("verbose", missing):
            self.assertFalse(detail_log.attach(("scanner_x",)).active)

    def test_an_unwritable_folder_means_no_detail(self):
        with self.env("verbose"), \
                mock.patch.object(detail_log, "open", side_effect=PermissionError("ro"), create=True):
            detail = detail_log.attach(("scanner_x",))
        self.assertFalse(detail.active)
        self.assertEqual(logging.getLogger().handlers, [])
        self.assertEqual(logging.getLogger("scanner_x").level, logging.NOTSET)

    def test_a_disk_error_mid_run_ends_the_file_quietly(self):
        err = io.StringIO()
        with self.env("verbose"), redirect_stderr(err):
            detail = detail_log.attach(("scanner_x",))
            sink = next(h for h in logging.getLogger().handlers
                        if isinstance(h, detail_log._CappedHandler))._sink
            sink._fh.close()
            sink._fh = mock.Mock(**{"write.side_effect": OSError("disk full")})
            logging.getLogger("scanner_x").debug("lost line")
            logging.getLogger("scanner_x").debug("next line")
            detail.close()
        self.assertEqual(err.getvalue(), "", "a logging traceback on stderr is new output")


class TestCaps(LoggingTestCase):
    def test_the_file_cap_writes_a_marker_and_stops(self):
        with self.env("verbose", LOGS_DETAIL_MAX_FILE_MB="0.002"):
            detail = detail_log.attach(("scanner_x",))
            for i in range(500):
                logging.getLogger("scanner_x").debug("line %d %s", i, "x" * 40)
            detail.close()
        data = Path(self.folder, detail_log.LOG_NAME).read_bytes()
        limit = int(0.002 * 1024 * 1024)
        self.assertLessEqual(len(data), limit)
        self.assertTrue(data.endswith(detail_log.marker(limit)))
        self.assertIn(b"line 0 ", data)
        self.assertNotIn(b"line 499 ", data)

    def test_the_run_cap_counts_what_the_folder_already_holds(self):
        Path(self.folder, "tools.jsonl").write_bytes(b"x" * 3000)
        with self.env("verbose", LOGS_DETAIL_MAX_RUN_MB="0.004"):
            detail = detail_log.attach(("scanner_x",))
            for i in range(500):
                logging.getLogger("scanner_x").debug("line %d %s", i, "x" * 40)
            detail.close()
        size = os.path.getsize(Path(self.folder, detail_log.LOG_NAME))
        self.assertLessEqual(size + 3000, int(0.004 * 1024 * 1024))

    def test_no_room_left_means_no_file(self):
        Path(self.folder, "tools.jsonl").write_bytes(b"x" * 5000)
        with self.env("verbose", LOGS_DETAIL_MAX_RUN_MB="0.004"):
            detail = detail_log.attach(("scanner_x",))
        self.assertFalse(detail.active)
        self.assertFalse(Path(self.folder, detail_log.LOG_NAME).exists())

    def test_copy_keeps_a_small_file_whole_and_cuts_a_large_one(self):
        elsewhere = tempfile.TemporaryDirectory()
        self.addCleanup(elsewhere.cleanup)
        src = Path(elsewhere.name, "src.log")
        with self.env("debug", LOGS_DETAIL_MAX_FILE_MB="0.002"):
            detail = detail_log.Detail("debug", self.folder)
            src.write_bytes(b"small\n")
            detail.copy(str(src), "small.log")
            src.write_bytes(b"y" * 10000)
            detail.copy(str(src), "large.log")
        self.assertEqual(Path(self.folder, "small.log").read_bytes(), b"small\n")
        large = Path(self.folder, "large.log").read_bytes()
        limit = int(0.002 * 1024 * 1024)
        self.assertLessEqual(len(large), limit)
        self.assertTrue(large.endswith(detail_log.marker(limit)))

    def test_copy_does_nothing_when_inactive(self):
        detail = detail_log.Detail("normal")
        detail.copy(__file__, "copy.log")
        self.assertEqual(os.listdir(self.folder), [])


class TestCloseUndoesEverything(LoggingTestCase):
    def test_levels_handlers_and_filters_are_put_back(self):
        console = logging.StreamHandler(io.StringIO())
        logging.getLogger("pkg").addHandler(console)
        with self.env("debug"):
            detail = detail_log.attach(("scanner_x",), debug_loggers=("pkg.child",))
            calls = []
            detail.defer(lambda: calls.append("deferred"))
            self.assertEqual(logging.getLogger("scanner_x").level, logging.DEBUG)
            self.assertTrue(console.filters)
            detail.close()
        self.assertEqual(calls, ["deferred"])
        self.assertEqual(logging.getLogger().handlers, [])
        self.assertEqual(logging.getLogger("scanner_x").level, logging.NOTSET)
        self.assertEqual(logging.getLogger("pkg.child").level, logging.NOTSET)
        self.assertEqual(console.filters, [])


if __name__ == "__main__":
    unittest.main()
