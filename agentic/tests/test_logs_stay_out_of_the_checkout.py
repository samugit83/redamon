"""
No agent-section test, and no agent, writes a log under the checkout's agentic/
(tests/conftest.py points the logs root at a temporary folder).

agentic/mcp-data is the running stack's /app/logs (the MCP presets' data) and
agentic/logs the folder an older stack wrote its flat logs to. setup_logging() once
fell back to that flat layout when no logs root was mounted, so every test that
imported api.py (which calls setup_logging at import) or logged under a route left
agent.<session>.log / triage.<id>.log files behind. With no usable root the agent now
writes no log file at all.

Only names are compared: the files already in those folders are never opened.

Run in the gate with: ./agentic/run_tests.sh tests/test_logs_stay_out_of_the_checkout.py
"""
from __future__ import annotations

import logging
import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

_AGENTIC_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_AGENTIC_DIR))

import logging_config as lc  # noqa: E402
from agent_context import current_log_policy, current_log_route  # noqa: E402

CHECKOUT_FOLDERS = (_AGENTIC_DIR / "logs", _AGENTIC_DIR / "mcp-data")


def _names(folder: Path):
    """The file names in a folder (recursively), or None when it does not exist."""
    if not folder.is_dir():
        return None
    return {str(p.relative_to(folder)) for p in folder.rglob("*")}


def _inside(path: Path, folder: Path) -> bool:
    try:
        Path(path).resolve().relative_to(folder.resolve())
        return True
    except ValueError:
        return False


class TestSetupLoggingStaysOutOfTheCheckout(unittest.TestCase):
    def setUp(self):
        root = logging.getLogger()
        events = logging.getLogger("session_events")
        self._saved = (list(root.handlers), root.level, lc._BOOK, lc.LOG_ROOT, list(events.handlers))
        self._tokens = [current_log_route.set(None), current_log_policy.set(None)]
        self.addCleanup(self._restore)

    def _restore(self):
        handlers, level, book, log_root, events_handlers = self._saved
        for logger, saved in ((logging.getLogger(), handlers), (logging.getLogger("session_events"), events_handlers)):
            for handler in list(logger.handlers):
                try:
                    handler.close()
                except Exception:
                    pass
            logger.handlers[:] = saved
        logging.getLogger().setLevel(level)
        lc._BOOK, lc.LOG_ROOT = book, log_root
        current_log_route.reset(self._tokens[0])
        current_log_policy.reset(self._tokens[1])

    def _log_probe(self, probe: str) -> None:
        logger = logging.getLogger("test.checkout_probe")
        token = current_log_route.set(("p1", "agent", probe))
        try:
            logger.info(f"routed {probe}")
            logging.getLogger("session_events").info(f'{{"kind": "decision", "probe": "{probe}"}}')
        finally:
            current_log_route.reset(token)
        logger.info(f"unrouted {probe}")
        for handler in logging.getLogger().handlers + logging.getLogger("session_events").handlers:
            handler.flush()

    def _assert_no_log_in_the_checkout(self, before: dict, probe: str) -> None:
        """No new name carrying the probe or shaped like a log file. Not every new name:
        the running stack may save MCP preset data into agentic/mcp-data meanwhile."""
        for folder, names in before.items():
            with self.subTest(folder=folder.name):
                after = _names(folder)
                if names is None:
                    self.assertIsNone(after, f"agentic/{folder.name} was created")
                else:
                    self.assertEqual(sorted(n for n in after - names if probe in n
                                            or n.endswith((".log", ".jsonl")) or ".log." in n), [])

    def test_setup_logging_and_routed_records_write_nothing_under_agentic(self):
        for folder in CHECKOUT_FOLDERS:
            self.assertFalse(_inside(lc.LOG_ROOT, folder))
        self.assertFalse(_inside(Path(os.environ["REDAMON_LOGS_DIR"]), _AGENTIC_DIR))
        before = {folder: _names(folder) for folder in CHECKOUT_FOLDERS}

        probe = f"session_probe_{uuid.uuid4().hex}"
        lc.setup_logging(log_to_console=False, log_to_file=True)
        self.assertEqual(lc._BOOK.root, lc.LOG_ROOT)
        self.assertFalse(_inside(lc._BOOK.root, _AGENTIC_DIR))
        self._log_probe(probe)

        session = lc._BOOK.root / "projects" / "p1" / "agent" / probe / "session.log"
        self.assertIn(f"routed {probe}", session.read_text(encoding="utf-8"))
        system = lc._BOOK.root / "system" / "agent" / "agent.log"
        self.assertIn(f"unrouted {probe}", system.read_text(encoding="utf-8"))
        self._assert_no_log_in_the_checkout(before, probe)

    def test_with_no_logs_root_nothing_is_written_under_agentic_either(self):
        lc.LOG_ROOT = Path(tempfile.mkdtemp()) / "not-mounted"
        before = {folder: _names(folder) for folder in CHECKOUT_FOLDERS}

        probe = f"session_probe_{uuid.uuid4().hex}"
        with self.assertLogs(lc._logger, level="ERROR"):
            lc.setup_logging(log_to_console=False, log_to_file=True)
        self.assertIsNone(lc._BOOK)
        self._log_probe(probe)

        self.assertFalse(lc.LOG_ROOT.exists(), "the agent never makes the logs root itself")
        self._assert_no_log_in_the_checkout(before, probe)


if __name__ == "__main__":
    unittest.main(verbosity=2)
