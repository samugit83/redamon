"""
The noise filter in setup_logging silences the HTTP client loggers, including
the httpx2 / httpcore2 fork the model SDKs run on.

Those loggers are named apart from httpx / httpcore, so silencing only the
latter left every model request's connection and header traffic in the
per-session files at DEBUG (tens of thousands of lines).

Run in the gate with: ./agentic/run_tests.sh tests/test_logging_noise_filter.py
"""
from __future__ import annotations

import logging
import os
import sys
import tempfile
import unittest
from pathlib import Path

_AGENTIC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _AGENTIC_DIR)

import logging_config  # noqa: E402  (imports only project_settings + stdlib)

# The names the libraries actually log under: httpx2 logs as "httpx2", httpcore2
# under "httpcore2.<module>" (http11, connection, proxy, ...).
_SILENCED = ("httpx", "httpcore", "httpx2", "httpcore2")
_CHILDREN = ("httpcore2.http11", "httpcore2.connection", "httpcore.http11")


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record):
        self.records.append(record)


class TestNoiseFilter(unittest.TestCase):
    def setUp(self):
        self._root = logging.getLogger()
        self._saved_handlers = list(self._root.handlers)
        self._saved_root_level = self._root.level
        self._saved_levels = {n: logging.getLogger(n).level for n in _SILENCED + _CHILDREN}
        self._saved_log_dir = logging_config.LOG_DIR
        self._saved_module_logs = logging_config.MODULE_LOGS
        logging_config.LOG_DIR = Path(tempfile.mkdtemp())
        logging_config.MODULE_LOGS = []  # avoid the root-owned codefix/triage dirs
        # Start from "not configured", so the assertions prove setup_logging set them.
        for name in self._saved_levels:
            logging.getLogger(name).setLevel(logging.NOTSET)

    def tearDown(self):
        for h in list(self._root.handlers):
            try:
                h.close()
            except Exception:
                pass
        self._root.handlers.clear()
        for h in self._saved_handlers:
            self._root.addHandler(h)
        self._root.setLevel(self._saved_root_level)
        for name, level in self._saved_levels.items():
            logging.getLogger(name).setLevel(level)
        logging_config.LOG_DIR = self._saved_log_dir
        logging_config.MODULE_LOGS = self._saved_module_logs

    def _setup(self):
        logging_config.setup_logging(log_to_console=False, log_to_file=False)

    def test_the_fork_loggers_get_the_same_level_as_httpx(self):
        self._setup()
        httpx_level = logging.getLogger("httpx").level
        self.assertEqual(httpx_level, logging.WARNING)
        self.assertEqual(logging.getLogger("httpcore").level, httpx_level)
        self.assertEqual(logging.getLogger("httpx2").level, httpx_level)
        self.assertEqual(logging.getLogger("httpcore2").level, httpx_level)

    def test_the_httpcore2_module_loggers_inherit_the_level(self):
        self._setup()
        for name in ("httpcore2.http11", "httpcore2.connection"):
            with self.subTest(logger=name):
                self.assertEqual(logging.getLogger(name).getEffectiveLevel(), logging.WARNING)
                self.assertFalse(logging.getLogger(name).isEnabledFor(logging.INFO))

    def test_no_debug_or_info_line_from_the_fork_reaches_a_handler(self):
        self._setup()
        capture = _Capture()
        self._root.addHandler(capture)
        logging.getLogger("httpx2").info('HTTP Request: POST <model-endpoint> "HTTP/1.1 200 OK"')
        logging.getLogger("httpcore2.http11").debug("send_request_headers.started")
        logging.getLogger("httpcore2.connection").debug("connect_tcp.started")
        logging.getLogger("httpcore2.http11").warning("kept: a warning still lands")
        logging.getLogger("test.noise_filter.agent").info("kept: the agent's own line")

        messages = [r.getMessage() for r in capture.records]
        self.assertEqual(messages, ["kept: a warning still lands", "kept: the agent's own line"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
