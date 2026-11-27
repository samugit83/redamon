"""AI attack at Verbose / Debug: the "ai-attack-surface" logger at DEBUG in
<detail>/scanner.log, at Debug the part of garak's own DEBUG log this run wrote as
<detail>/garak.log, and stdout, stderr and the console exactly as at normal.

garak announces its log path on stdout ("📜 logging to <path>"), which
proc.run_streamed echoes, so Debug must not move that log. A stand-in garak
executable, run through the real runner and the real run_streamed, resolves its
log path as garak 0.15.1 does and prints that line.
"""
import io
import logging
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import detail_log
import main
import target_loader as tl
from adapters.garak import runner as garak_runner
from config import Bounds, RunConfig

log = logging.getLogger("ai-attack-surface")

# What garak 0.15.1 does at startup (garak/__init__.py, _config.py, cli.py): its
# log goes to GARAK_LOG_FILE, else xdg_data_home()/garak/garak.log, and a scan run
# prints the path.
FAKE_GARAK = """\
import os, sys
data = os.environ.get("XDG_DATA_HOME") or ""
base = data if os.path.isabs(data) else os.path.join(os.path.expanduser("~"), ".local", "share")
path = os.environ.get("GARAK_LOG_FILE") or os.path.join(base, "garak", "garak.log")
os.makedirs(os.path.dirname(path), exist_ok=True)
with open(path, "a") as fh:
    fh.write("2026-01-01 12:00:00,000  DEBUG  garak internal line of this run\\n")
sys.stdout.buffer.write(("\\U0001f4dc logging to " + path + "\\n").encode("utf-8"))
sys.stdout.flush()
"""


def _cfg():
    return RunConfig(project_id="p", user_id="u", tool="garak", run_id="r1",
                     roe_confirmed=True, bounds=Bounds(judge_model="m"), ip_mode=False)


def _fake_driver():
    driver = MagicMock()
    driver.session.return_value.__enter__.return_value = MagicMock()
    driver.session.return_value.__exit__.return_value = False
    return driver


class DetailTestCase(unittest.TestCase):
    garak_lines = 3

    def setUp(self):
        root = logging.getLogger()
        saved = list(root.handlers), root.level, log.level
        self.addCleanup(lambda: (root.handlers.__setitem__(slice(None), saved[0]),
                                 root.setLevel(saved[1]), log.setLevel(saved[2])))
        # The console as basicConfig built it before it had a level of its own:
        # the shared guard must keep it at INFO on its own.
        self.console = io.StringIO()
        root.handlers[:] = [logging.StreamHandler(self.console)]
        root.setLevel(logging.INFO)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.default_log = self.home / ".local" / "share" / "garak" / "garak.log"
        self.garak_env = []

    def fake_garak(self, target, bounds, output_dir, run_id, **_kw):
        log.debug(f"garak bounds for {target.url}: trials={bounds.trials}")
        log.info("Running garak against one target")
        print("    [garak] probes: dan.Dan_11_0 100%", flush=True)
        self.garak_env.append(os.environ.get("GARAK_LOG_FILE"))
        self.default_log.parent.mkdir(parents=True, exist_ok=True)
        with open(self.default_log, "a") as fh:
            for i in range(self.garak_lines):
                fh.write(f"2026-01-01 12:00:00,000  DEBUG  garak internal line {i}\n")
        return []

    def run_main(self, level, folder=None, real_garak=False, **extra):
        """(exit code, stdout, stderr, console, detail folder)."""
        if folder is None:
            folder = self.tmp / level
            folder.mkdir()
        target = tl.Target(baseurl="http://h", path="/c", ai_interface_type="llm-chat")
        out, err = io.StringIO(), io.StringIO()
        env = {"REDAMON_LOG_LEVEL": level, "REDAMON_DETAIL_DIR": str(folder),
               "HOME": str(self.home), **extra}
        patches = [patch.object(main, "load_config", return_value=_cfg()),
                   patch.object(main, "make_driver", return_value=_fake_driver()),
                   patch.object(main, "verify_connection", return_value=True),
                   patch.object(main, "load_targets", return_value=[target])]
        if real_garak:
            output = self.tmp / "output"
            patches += [patch.object(garak_runner, "GARAK_PYTHON", str(self.fake_garak_binary())),
                        patch.object(main, "Path", side_effect=lambda p: output
                                     if p == "/app/ai_attack_surface_scan/output" else Path(p))]
        else:
            patches.append(patch("adapters.garak.run", side_effect=self.fake_garak))
        with patch.dict(os.environ, env), redirect_stdout(out), redirect_stderr(err):
            for name in ("XDG_DATA_HOME", "GARAK_LOG_FILE"):
                os.environ.pop(name, None)
            for p in patches:
                p.start()
            try:
                code = main.main()
            finally:
                for p in reversed(patches):
                    p.stop()
        console = self.console.getvalue()
        self.console.truncate(0)
        self.console.seek(0)
        return code, out.getvalue(), err.getvalue(), console, Path(folder)

    def fake_garak_binary(self):
        binary = self.tmp / "garak"
        if not binary.exists():
            binary.write_text(f"#!{sys.executable}\n" + FAKE_GARAK)
            binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
        return binary


class TestOutputIsTheSameAtEveryLevel(DetailTestCase):
    def test_stdout_stderr_and_console_are_byte_identical(self):
        normal = self.run_main("normal")
        self.assertEqual(normal[0], 0)
        self.assertIn("[garak] probes", normal[1])
        self.assertIn("Running garak against one target", normal[3])
        for level in ("verbose", "debug"):
            with self.subTest(level=level):
                self.assertEqual(self.run_main(level)[:4], normal[:4])

    def test_garaks_logging_to_line_is_the_same_at_debug(self):
        """Through the real runner and run_streamed: garak's announcement of its
        log path reaches stdout, and Debug must not change the path it names."""
        normal = self.run_main("normal", real_garak=True)
        self.assertIn(f"[garak] \U0001f4dc logging to {self.default_log}", normal[1])
        debug = self.run_main("debug", real_garak=True)
        self.assertEqual(debug[:4], normal[:4])
        garak_log = (debug[4] / "garak.log").read_text()
        self.assertEqual(garak_log.count("garak internal line of this run"), 1,
                         "only what this run appended is copied")

    def test_a_missing_folder_means_no_detail_and_no_error(self):
        missing = self.tmp / "absent"
        normal = self.run_main("normal")
        self.assertEqual(self.run_main("debug", folder=missing)[:4], normal[:4])
        self.assertFalse(missing.exists())


class TestWhatTheDetailHolds(DetailTestCase):
    def test_verbose_holds_the_scanner_debug_lines_and_no_garak_log(self):
        folder = self.run_main("verbose")[4]
        text = (folder / "scanner.log").read_text()
        self.assertIn("DEBUG ai-attack-surface: garak bounds for http://h/c", text)
        self.assertIn("INFO ai-attack-surface: Running garak against one target", text)
        self.assertEqual(sorted(os.listdir(folder)), ["scanner.log"])

    def test_debug_copies_only_what_this_run_added_to_garaks_log(self):
        self.default_log.parent.mkdir(parents=True)
        self.default_log.write_text("an earlier run's line\n")
        folder = self.run_main("debug")[4]
        garak_log = (folder / "garak.log").read_text()
        self.assertNotIn("an earlier run's line", garak_log)
        self.assertIn("garak internal line 0", garak_log)
        self.assertIn("garak internal line 2", garak_log)
        self.assertIn("an earlier run's line", self.default_log.read_text(),
                      "garak's own log is left where garak keeps it")

    def test_garaks_environment_is_never_changed(self):
        self.run_main("normal")
        self.run_main("debug")
        self.assertEqual(self.garak_env, [None, None])

    def test_garaks_log_is_cut_at_the_cap(self):
        self.garak_lines = 2000
        folder = self.run_main("debug", LOGS_DETAIL_MAX_FILE_MB="0.01")[4]
        data = (folder / "garak.log").read_bytes()
        limit = int(0.01 * 1024 * 1024)
        self.assertLessEqual(len(data), limit)
        self.assertTrue(data.endswith(detail_log.marker(limit)))

    def test_normal_writes_no_detail(self):
        self.assertEqual(os.listdir(self.run_main("normal")[4]), [])


class TestGarakLogPath(unittest.TestCase):
    def test_it_resolves_the_path_as_garak_does(self):
        cases = [({"GARAK_LOG_FILE": "/x/g.log", "XDG_DATA_HOME": "/d"}, "/x/g.log"),
                 ({"XDG_DATA_HOME": "/d"}, "/d/garak/garak.log"),
                 ({"XDG_DATA_HOME": "relative", "HOME": "/h"}, "/h/.local/share/garak/garak.log"),
                 ({"HOME": "/h"}, "/h/.local/share/garak/garak.log")]
        for env, expected in cases:
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                self.assertEqual(main.garak_log_path(), expected)


class TestTheGarakRunnerContract(unittest.TestCase):
    """What main() relies on in adapters/garak/runner.py: garak gets this process's
    HOME and XDG_DATA_HOME (so it logs where garak_log_path() looks), and is never
    run with -v (whose output run_streamed would put on stdout)."""

    def test_garak_inherits_the_log_location_and_gets_no_verbose_flag(self):
        calls = []

        def streamed(cmd, env=None, **_kw):
            calls.append((cmd, env))
            return 0, ""

        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {"HOME": tmp, "XDG_DATA_HOME": f"{tmp}/data"}), \
                patch.object(garak_runner, "run_streamed", side_effect=streamed):
            garak_runner.run_garak_scan(f"{tmp}/rest.json", ["dan"], 1, 0, f"{tmp}/garak_run")
            self.assertEqual(calls[0][1]["HOME"], tmp)
            self.assertEqual(calls[0][1]["XDG_DATA_HOME"], f"{tmp}/data")
        cmd = calls[0][0]
        self.assertNotIn("-v", cmd)
        self.assertNotIn("--verbose", cmd)


if __name__ == "__main__":
    unittest.main(verbosity=2)
