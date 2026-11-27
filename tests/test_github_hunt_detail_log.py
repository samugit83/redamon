"""GitHub hunt at Verbose / Debug: its loggers at DEBUG in <detail>/scanner.log, at
Debug each request's URL, status and rate-limit headers plus each match's redacted
sample, never a raw secret; stdout and stderr exactly as at normal.

PyGithub logs every request on "github.Requester" at DEBUG with the whole response
body, and importing it (2.10.0, the shipped and the test image's version) sets the
"github" logger to INFO with a StreamHandler on stderr. The test reproduces both,
so raising that logger cannot leak a body to either stream.
"""

import io
import logging
import os
import signal
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent

# PyGithub stand-in when the image lacks it, as tests/test_github_hunt_sigterm.py.
_gh = types.ModuleType("github")
_gh.Github = object
_gh.Auth = types.SimpleNamespace(Token=lambda *a, **k: None)
_ghe = types.ModuleType("github.GithubException")
_ghe.RateLimitExceededException = type("RateLimitExceededException", (Exception,), {})
_ghe.GithubException = type("GithubException", (Exception,), {})
_gh.GithubException = _ghe
sys.modules.setdefault("github", _gh)
sys.modules.setdefault("github.GithubException", _ghe)

sys.path.insert(0, str(REPO_ROOT / "scanners" / "github_secret_hunt"))
import main as hunt_main  # noqa: E402

RAW_SECRET = "ghp_" + "Dt7" * 12
ACCESS_TOKEN = "ghp_" + "Ac9" * 12
SETTINGS = {"GITHUB_ACCESS_TOKEN": ACCESS_TOKEN, "GITHUB_TARGET_ORG": "acme",
            "GITHUB_OUTPUT_JSON": False}


class _Hunter(hunt_main.GitHubSecretHunter):
    """The real finding path (scan_file_content, _add_finding) with no GitHub
    client and no output file; run() makes one request as PyGithub logs it."""

    def __init__(self, token, target, project_id="", settings=None):
        self.token, self.target, self.project_id = token, target, project_id
        self.settings = {"GITHUB_OUTPUT_JSON": False}
        self.target_repos, self.findings, self.scanned_repos = set(), [], set()
        self.stats = {k: 0 for k in ("repos_scanned", "files_scanned", "commits_scanned",
                                     "gists_scanned", "secrets_found", "sensitive_files",
                                     "high_entropy")}
        self.rate_limit_hits = 0
        self.output_file = None

    def run(self):
        logging.getLogger("github.Requester").debug(
            "%s %s://%s%s %s %s ==> %i %s %s",
            "GET", "https", "api.github.com", "/repos/acme/app/contents/settings.py",
            {"Authorization": "token (oauth token removed)"}, None, 200,
            {"x-ratelimit-limit": "5000", "x-ratelimit-remaining": "4999",
             "content-type": "application/json"},
            '{"content": "' + RAW_SECRET + '"}')
        self.scan_file_content("acme/app", f'token = "{RAW_SECRET}"\n', "settings.py",
                               repository_public=True)
        return self.findings


class _FixedClock:
    @staticmethod
    def now():
        return datetime(2026, 1, 1, 12, 0, 0)


class HuntDetailTestCase(unittest.TestCase):
    def setUp(self):
        previous = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        github = logging.getLogger("github")
        saved = github.level, list(github.handlers)
        self.addCleanup(lambda: (github.setLevel(saved[0]),
                                 github.handlers.__setitem__(slice(None), saved[1])))
        # What `import github` does in 2.10.0: INFO, and a StreamHandler at NOTSET.
        self.console = io.StringIO()
        github.setLevel(logging.INFO)
        github.addHandler(logging.StreamHandler(self.console))
        root = logging.getLogger()
        handlers = list(root.handlers)
        self.addCleanup(root.handlers.__setitem__, slice(None), handlers)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        settings_module = sys.modules[hunt_main.load_project_settings.__module__]
        self.settings_module = settings_module

    def run_main(self, level):
        """(exit code, stdout, stderr, PyGithub console, detail folder)."""
        folder = self.tmp / level
        folder.mkdir()
        self.settings_module._settings = None
        self.settings_module._current_project_id = None
        out, err = io.StringIO(), io.StringIO()
        env = {"REDAMON_LOG_LEVEL": level, "REDAMON_DETAIL_DIR": str(folder)}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(logging.getLogger(), "handlers", []), \
                mock.patch.object(hunt_main, "PROJECT_ID", "p1"), \
                mock.patch.object(hunt_main, "get_setting",
                                  side_effect=lambda k, d=None: SETTINGS.get(k, d)), \
                mock.patch.object(hunt_main, "GitHubSecretHunter", _Hunter), \
                mock.patch.object(hunt_main, "datetime", _FixedClock), \
                redirect_stdout(out), redirect_stderr(err):
            os.environ.pop("WEBAPP_API_URL", None)
            code = hunt_main.main()
        console = self.console.getvalue()
        self.console.truncate(0)
        self.console.seek(0)
        return code, out.getvalue(), err.getvalue(), console, folder


class TestOutputIsTheSameAtEveryLevel(HuntDetailTestCase):
    def test_stdout_stderr_and_pygithubs_console_are_byte_identical(self):
        normal = self.run_main("normal")
        self.assertEqual(normal[0], 0)
        self.assertIn("SECRET FOUND: GitHub Token (Classic)", normal[1])
        self.assertIn("WEBAPP_API_URL not set", normal[2])
        for level in ("verbose", "debug"):
            with self.subTest(level=level):
                self.assertEqual(self.run_main(level)[:4], normal[:4])

    def test_the_response_body_reaches_no_stream(self):
        _code, out, err, console, _folder = self.run_main("debug")
        for text in (out, err, console):
            self.assertNotIn(RAW_SECRET, text)
            self.assertNotIn("api.github.com", text)


class TestWhatTheDetailHolds(HuntDetailTestCase):
    def test_debug_writes_each_request_line_with_its_rate_limit(self):
        text = (self.run_main("debug")[4] / "scanner.log").read_text()
        self.assertIn("GET https://api.github.com/repos/acme/app/contents/settings.py -> 200 "
                      "x-ratelimit-limit=5000 x-ratelimit-remaining=4999", text)
        self.assertNotIn("content-type", text)
        self.assertNotIn("Authorization", text)

    def test_debug_writes_each_match_as_its_redacted_sample_only(self):
        text = (self.run_main("debug")[4] / "scanner.log").read_text()
        sample = hunt_main.redact_sample(RAW_SECRET)
        self.assertIn(f"match SECRET GitHub Token (Classic) in acme/app:settings.py "
                      f"sample={sample}", text)
        self.assertNotIn(RAW_SECRET, text)

    def test_verbose_has_the_scanner_loggers_but_no_request_or_match_line(self):
        text = (self.run_main("verbose")[4] / "scanner.log").read_text()
        self.assertIn("WEBAPP_API_URL not set", text)
        self.assertNotIn("api.github.com", text)
        self.assertNotIn("match SECRET", text)

    def test_normal_writes_no_detail(self):
        self.assertEqual(os.listdir(self.run_main("normal")[4]), [])

    def test_close_takes_the_request_filter_and_level_back(self):
        self.run_main("debug")
        requester = logging.getLogger("github.Requester")
        self.assertEqual(requester.filters, [])
        self.assertEqual(requester.level, logging.NOTSET)


class TestTheRequestFilter(unittest.TestCase):
    def test_a_record_of_another_shape_is_dropped_whole(self):
        record = logging.LogRecord("github.Requester", logging.DEBUG, __file__, 1,
                                   "sleeping %ss with body %s", (1, RAW_SECRET), None)
        with mock.patch.object(hunt_main._detail, "debug") as written:
            self.assertFalse(hunt_main._request_line(record))
        written.assert_not_called()

    def test_a_warning_passes_untouched(self):
        record = logging.LogRecord("github.Requester", logging.WARNING, __file__, 1,
                                   "redirected", (), None)
        self.assertTrue(hunt_main._request_line(record))


if __name__ == "__main__":
    unittest.main()
