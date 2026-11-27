"""
/agent-session/stop closes the session's log route (Logs Management, phase 1).

The webapp's conversation DELETE calls the stop first and then has the orchestrator
remove the session's log folder. The stop therefore closes the session's open log
files and tombstones its route, so a late record of the cancelled run goes to
system/agent/ instead of recreating the folder just removed. Both forms of the stop
(with the conversation's author, and by project and session alone) do it.

The agent's startup copies the CodeFix/Triage logs an older image kept in its own
layer (copy_legacy_module_logs, whose behaviour test_logging_routes.py covers).

Run in the gate with: ./agentic/run_tests.sh tests/test_session_stop_closes_log_route.py
"""
from __future__ import annotations

import inspect
import logging
import os
import sys
import tempfile
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from unittest import mock

_AGENTIC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _AGENTIC_DIR)

# Before logging_config is first imported (api.py configures logging at import): the
# app writes to a temporary logs root, never to the checkout's agentic/logs.
_LOGS_ROOT = Path(tempfile.mkdtemp())
os.environ["REDAMON_LOGS_DIR"] = str(_LOGS_ROOT)

try:
    from fastapi.testclient import TestClient  # noqa: E402
    import websocket_api  # noqa: E402,F401
    _HAVE = True
except Exception:  # pragma: no cover - only outside the agent image
    _HAVE = False

MASTER = "master-key-for-log-route-tests"
PID = "cm000000000000000000000aa"
SID = "session_00000000000000000000000000000000"
PERSON = "cm000000000000000000000bb"


@unittest.skipUnless(_HAVE, "agent deps unavailable (run in-container)")
class TestStopClosesTheRoute(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        @asynccontextmanager
        async def fake_lifespan(_app):
            yield

        with mock.patch("api.lifespan", fake_lifespan):
            import api as api_module
        cls.api = api_module
        cls.client = TestClient(api_module.app)

    def setUp(self):
        env = mock.patch.dict(os.environ, {"INTERNAL_API_KEY": MASTER})
        env.start()
        self.addCleanup(env.stop)
        self.mgr = mock.MagicMock()
        self.mgr.stop_project_session = mock.AsyncMock(return_value=True)
        self.mgr.stop_session = mock.AsyncMock(return_value=True)
        manager = mock.patch.object(self.api, "ws_manager", self.mgr)
        manager.start()
        self.addCleanup(manager.stop)

    def _stop(self, **body):
        return self.client.post("/agent-session/stop", json={"project_id": PID, "session_id": SID, **body},
                                headers={"X-Internal-Key": MASTER})

    def test_both_forms_close_the_sessions_route(self):
        for body, awaited in (({"user_id": PERSON}, self.mgr.stop_session),
                              ({}, self.mgr.stop_project_session)):
            with self.subTest(body=body), mock.patch.object(self.api, "close_route") as close:
                res = self._stop(**body)
                self.assertEqual((res.status_code, res.json()), (200, {"stopped": True}))
                close.assert_called_once_with(PID, "agent", SID)
                awaited.assert_awaited()

    def test_no_manager_closes_nothing(self):
        with mock.patch.object(self.api, "ws_manager", None), \
                mock.patch.object(self.api, "close_route") as close:
            self.assertEqual(self._stop().status_code, 503)
        close.assert_not_called()

    def test_a_late_record_after_the_stop_goes_to_the_system_log(self):
        import logging_config as lc
        from agent_context import current_log_route

        self.assertEqual((lc._BOOK.layout, lc._BOOK.root), ("projects", _LOGS_ROOT))
        folder = _LOGS_ROOT / "projects" / PID / "agent" / SID
        token = current_log_route.set((PID, "agent", SID))
        try:
            logging.getLogger("test.stop.run").info("the run before its stop")
            self.assertEqual(self._stop(user_id=PERSON).status_code, 200)
            for child in folder.iterdir():          # the conversation delete's next step
                child.unlink()
            folder.rmdir()
            logging.getLogger("test.stop.run").info("a late record of the cancelled run")
        finally:
            current_log_route.reset(token)
        for handler in logging.getLogger().handlers:
            handler.flush()
        self.assertFalse(folder.exists(), "the folder the delete removed stays removed")
        system = (_LOGS_ROOT / "system" / "agent" / "agent.log").read_text(encoding="utf-8")
        self.assertIn("a late record of the cancelled run", system)

    def test_the_stop_buttons_handler_never_reopens_a_closed_route(self):
        # It builds a config only to read the run's state: not a new turn.
        import websocket_api

        source = inspect.getsource(websocket_api.WebSocketHandler.handle_stop)
        calls = [line for line in source.splitlines() if "create_config(" in line]
        self.assertTrue(calls)
        self.assertIn("new_turn=False", source)
        self.assertEqual(source.count("create_config("), source.count("new_turn=False"))

    def test_startup_copies_the_old_codefix_and_triage_logs(self):
        source = inspect.getsource(self.api.lifespan)
        self.assertIn("copy_legacy_module_logs()", source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
