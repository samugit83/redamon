"""TruffleHog at Verbose / Debug: its own debug / trace verbosity, its whole stderr
log in <detail>/scanner.log through reg.redact, and stdout exactly as at normal.

The findings file holds the secrets and is never copied. The runner drains stderr
on a thread while it parses stdout, at every level: a real subprocess that floods
stderr before its only finding proves neither runner can block.
"""

import io
import json
import logging
import os
import stat
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scanners"))

from trufflehog_scan import detail_log  # noqa: E402
from trufflehog_scan import main as th_main  # noqa: E402
from trufflehog_scan.job_config import JobConfig  # noqa: E402

TOKEN = "ghp_detailtesttoken0001"
RAW_SECRET = "AKIA" + "DETAILTEST" + "000001"


def finding_line():
    return json.dumps({
        "DetectorName": "AWS", "DetectorDescription": "desc", "Verified": False,
        "Raw": RAW_SECRET, "Redacted": "AKIA****",
        "SourceMetadata": {"Data": {"Github": {
            "repository": "acme/api", "file": "app.py", "line": 3, "commit": "c1"}}},
    })


def log_record(level, msg):
    return json.dumps({"level": level, "logger": "trufflehog", "msg": msg}) + "\n"


class _FakeProcess:
    """TruffleHog as the runner sees it: findings on stdout, its JSON log on
    stderr, plus the records only a raised --log-level writes."""

    def __init__(self, argv):
        raised = any(a.startswith("--log-level=") for a in argv)
        self.stdout = iter([finding_line() + "\n"])
        lines = [log_record("info-0", f"running source with {TOKEN}")]
        if raised:
            lines.append(log_record("info-2", f"cloning https://x:{TOKEN}@github.com/acme/api"))
        lines.append(log_record("info-0", "finished scanning"))
        self.stderr = io.StringIO("".join(lines))
        self.returncode = 0

    def wait(self):
        return 0


class _FixedClock:
    @staticmethod
    def now():
        return datetime(2026, 1, 1, 12, 0, 0)


class DetailTestCase(unittest.TestCase):
    def setUp(self):
        root = logging.getLogger()
        handlers, level = list(root.handlers), root.level
        self.addCleanup(lambda: (root.handlers.__setitem__(slice(None), handlers),
                                 root.setLevel(level)))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.job = JobConfig(project_id="p1", user_id="u1", source="github",
                             config={"orgs": ["acme"]}, run_dir=str(self.tmp / "run"),
                             output_file=str(self.tmp / "out" / "trufflehog_p1_github.json"))

    def run_main(self, level, detail_dir=None):
        """(exit code, stdout, stderr, argvs, detail folder) of one main()."""
        folder = Path(detail_dir) if detail_dir else self.tmp / f"detail-{level}"
        if detail_dir is None:
            folder.mkdir()
        argvs = []

        def popen(argv, **_kw):
            argvs.append(list(argv))
            return _FakeProcess(argv)

        out, err = io.StringIO(), io.StringIO()
        env = {"REDAMON_LOG_LEVEL": level, "REDAMON_DETAIL_DIR": str(folder),
               "GITHUB_TOKEN": TOKEN}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(logging.getLogger(), "handlers", []), \
                mock.patch.object(th_main, "load_job", return_value=self.job), \
                mock.patch.object(th_main, "datetime", _FixedClock), \
                mock.patch("subprocess.Popen", side_effect=popen), \
                redirect_stdout(out), redirect_stderr(err):
            code = th_main.main()
        return code, out.getvalue(), err.getvalue(), argvs, folder


class TestStdoutIsTheSameAtEveryLevel(DetailTestCase):
    def test_stdout_and_stderr_are_byte_identical(self):
        normal = self.run_main("normal")
        self.assertEqual(normal[0], 0)
        self.assertIn("[*] Running: trufflehog github", normal[1])
        self.assertIn("finished scanning", normal[1])
        for level in ("verbose", "debug"):
            with self.subTest(level=level):
                code, out, err, _argvs, _folder = self.run_main(level)
                self.assertEqual((code, out, err), normal[:3])

    def test_the_raised_verbosity_records_never_reach_stdout(self):
        _code, out, _err, _argvs, folder = self.run_main("verbose")
        self.assertNotIn("info-2", out)
        self.assertNotIn("--log-level", out)
        self.assertIn("info-2", (folder / "scanner.log").read_text())


class TestTheVerbosityFlag(DetailTestCase):
    def test_each_level_runs_trufflehog_at_its_verbosity(self):
        for level, flag in (("normal", None), ("verbose", "--log-level=2"),
                            ("debug", "--log-level=5")):
            with self.subTest(level=level):
                argvs = self.run_main(level)[3]
                self.assertEqual(len(argvs), 1)
                levels = [a for a in argvs[0] if a.startswith("--log-level")]
                self.assertEqual(levels, [flag] if flag else [])
                if flag:
                    self.assertEqual(argvs[0][-1], flag)
                self.assertEqual(argvs[0][:2], ["trufflehog", "github"])

    def test_no_detail_folder_means_the_normal_command(self):
        missing = str(self.tmp / "absent")
        code, out, err, argvs, _folder = self.run_main("verbose", detail_dir=missing)
        self.assertEqual(code, 0)
        self.assertFalse(any(a.startswith("--log-level") for a in argvs[0]))
        self.assertFalse(os.path.exists(missing))
        self.assertEqual(out, self.run_main("normal")[1])


class TestWhatTheDetailHolds(DetailTestCase):
    def test_scanner_log_holds_the_real_command_and_the_redacted_stderr_log(self):
        folder = self.run_main("verbose")[4]
        text = (folder / "scanner.log").read_text()
        self.assertIn("[*] Running: trufflehog github", text)
        self.assertIn("--log-level=2", text)
        self.assertIn('"level": "info-0"', text)
        self.assertIn("cloning https://***@github.com/acme/api", text)
        self.assertNotIn(TOKEN, text, "the stderr log goes through reg.redact first")

    def test_debug_asks_for_the_trace_verbosity(self):
        folder = self.run_main("debug")[4]
        self.assertIn("--log-level=5", (folder / "scanner.log").read_text())

    def test_the_findings_file_is_never_copied(self):
        folder = self.run_main("debug")[4]
        self.assertIn('"detector_types"', Path(self.job.output_file).read_text())
        self.assertEqual(sorted(os.listdir(folder)), ["scanner.log"])
        text = (folder / "scanner.log").read_text()
        self.assertNotIn('"detector_types"', text)
        self.assertNotIn(RAW_SECRET, text, "TruffleHog's stdout (its findings) is not logged")

    def test_normal_writes_no_detail(self):
        folder = self.run_main("normal")[4]
        self.assertEqual(os.listdir(folder), [])


class TestAFloodedStderrCannotBlock(DetailTestCase):
    """A stand-in binary writes ~1.5 MB of log records to stderr before its only
    finding on stdout. Read only once stdout closes, the pipe fills at 64 KiB and
    TruffleHog blocks with the runner waiting on stdout for ever."""

    def setUp(self):
        super().setUp()
        self.binary = self.tmp / "trufflehog"
        self.binary.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "for i in range(20000):\n"
            "    sys.stderr.write(json.dumps({'level': 'info-2', 'msg': 'chunk %05d' % i}) + '\\n')\n"
            "sys.stderr.write(json.dumps({'level': 'info-0', 'msg': 'finished scanning'}) + '\\n')\n"
            f"print({finding_line()!r})\n")
        self.binary.chmod(self.binary.stat().st_mode | stat.S_IXUSR)

    def scan_in_thread(self, runner):
        result, out = {}, io.StringIO()
        worker = threading.Thread(target=lambda: result.update(findings=runner.run()),
                                  daemon=True)
        with redirect_stdout(out):
            worker.start()
            worker.join(timeout=120)
        self.assertFalse(worker.is_alive(), "the scan blocked on an undrained stderr pipe")
        return result["findings"], out.getvalue()

    def test_the_base_runner_completes_at_normal_and_parses_every_line(self):
        runner = th_main.TrufflehogRunner(self.job, binary=str(self.binary), env={})
        findings, out = self.scan_in_thread(runner)
        self.assertEqual(len(findings), 1)
        self.assertIn("chunk 00000", out)
        self.assertIn("chunk 19999", out)
        self.assertIn("finished scanning", out)

    def test_the_detail_runner_completes_and_logs_every_line(self):
        folder = self.tmp / "detail"
        folder.mkdir()
        with mock.patch.dict(os.environ, {"REDAMON_LOG_LEVEL": "verbose",
                                          "REDAMON_DETAIL_DIR": str(folder)}), \
                mock.patch.object(logging.getLogger(), "handlers", []):
            detail = detail_log.attach(("trufflehog_scan",))
            runner = th_main._DetailRunner(self.job, "--log-level=2",
                                           binary=str(self.binary), env={})
            try:
                findings, out = self.scan_in_thread(runner)
            finally:
                detail.close()
        self.assertEqual(len(findings), 1)
        self.assertIn("finished scanning", out)
        self.assertNotIn("chunk 00000", out)
        text = (folder / "scanner.log").read_text()
        self.assertIn("chunk 00000", text)
        self.assertIn("chunk 19999", text)


class TestTheStderrHook(DetailTestCase):
    def test_a_line_the_hook_refuses_skips_the_end_of_run_parsing(self):
        class _Runner(th_main.TrufflehogRunner):
            seen = []

            def _on_stderr_line(self, line):
                self.seen.append(line)
                return "drop me" not in line

        stderr = log_record("info-0", "keep me") + log_record("info-0", "drop me")

        class _Process(_FakeProcess):
            def __init__(self, argv):
                super().__init__(argv)
                self.stderr = io.StringIO(stderr)

        out = io.StringIO()
        with mock.patch("subprocess.Popen", side_effect=lambda argv, **_k: _Process(argv)), \
                redirect_stdout(out):
            _Runner(self.job, env={}).run()
        self.assertEqual(_Runner.seen, stderr.splitlines(keepends=True))
        self.assertIn("keep me", out.getvalue())
        self.assertNotIn("drop me", out.getvalue())


if __name__ == "__main__":
    unittest.main()
