"""
No agent-section test writes under the checkout's agentic/logs (tests/conftest.py).

That folder is the running stack's /app/logs. With no logs root mounted in the gate,
setup_logging() used to fall back to the flat layout there, and every test that
imported api.py (which calls setup_logging at import) or logged under a route left
agent.<session>.log / triage.<id>.log files behind.

Only names are compared: the files already in that folder are never opened.

Run in the gate with: ./agentic/run_tests.sh tests/test_logs_stay_out_of_the_checkout.py
"""
from __future__ import annotations

import logging
import os
import sys
import unittest
import uuid
from pathlib import Path

_AGENTIC_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_AGENTIC_DIR))

import logging_config as lc  # noqa: E402
from agent_context import current_log_policy, current_log_route  # noqa: E402

CHECKOUT_LOGS = _AGENTIC_DIR / "logs"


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
        self._saved = (list(root.handlers), root.level, lc._BOOK)
        self._tokens = [current_log_route.set(None), current_log_policy.set(None)]
        self.addCleanup(self._restore)

    def _restore(self):
        root = logging.getLogger()
        for handler in list(root.handlers):
            try:
                handler.close()
            except Exception:
                pass
        root.handlers.clear()
        handlers, level, book = self._saved
        for handler in handlers:
            root.addHandler(handler)
        root.setLevel(level)
        lc._BOOK = book
        current_log_route.reset(self._tokens[0])
        current_log_policy.reset(self._tokens[1])

    def test_setup_logging_and_routed_records_write_nothing_under_agentic_logs(self):
        self.assertFalse(_inside(lc.LOG_ROOT, CHECKOUT_LOGS))
        self.assertFalse(_inside(lc.LOG_DIR, CHECKOUT_LOGS), "nor the flat fallback")
        self.assertFalse(_inside(Path(os.environ["REDAMON_LOGS_DIR"]), _AGENTIC_DIR))
        before = _names(CHECKOUT_LOGS)

        probe = f"session_probe_{uuid.uuid4().hex}"
        lc.setup_logging(log_to_console=False, log_to_file=True)
        self.assertEqual(lc._BOOK.layout, "projects")
        self.assertFalse(_inside(lc._BOOK.root, CHECKOUT_LOGS))
        logger = logging.getLogger("test.checkout_probe")
        token = current_log_route.set(("p1", "agent", probe))
        try:
            logger.info(f"routed {probe}")
        finally:
            current_log_route.reset(token)
        logger.info(f"unrouted {probe}")
        for handler in logging.getLogger().handlers:
            handler.flush()

        session = lc._BOOK.root / "projects" / "p1" / "agent" / probe / "session.log"
        self.assertIn(f"routed {probe}", session.read_text(encoding="utf-8"))
        system = lc._BOOK.root / "system" / "agent" / "agent.log"
        self.assertIn(f"unrouted {probe}", system.read_text(encoding="utf-8"))
        after = _names(CHECKOUT_LOGS)
        if before is None:
            self.assertIsNone(after, "agentic/logs was created")
        else:
            self.assertEqual([n for n in after - before if probe in n], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
