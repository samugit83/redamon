"""
Triage and CodeFix runs each write their own log entry in their project's folder
(Logs Management, phase 1): projects/<pid>/triage/<ts>_<logId>.log and
projects/<pid>/codefix/<ts>_<codefixSessionId>.log, each with its <stem>.meta.json.

- Triage: the TriageRun id exists only once authorize answers, so the run makes its
  own logId at start. A run refused before authorize still leaves its file, with no
  triage_run_id; a run that authorizes gets triage_run_id in its meta. The meta says
  completed or failed when the run ends.
- CodeFix: the route key is the CodeFix session id and the meta names the remediation.
- Neither run takes the size policy of the chat whose task started it, nor logs into
  that chat's folder.

The runs use the fakes of test_triage_orchestrator_flow.py (no webapp, graph or
model) and the CodeFix loaders of test_codefix_error_details.py; no network.

Run in the gate with: ./agentic/run_tests.sh tests/test_triage_codefix_log_routes.py
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_TESTS_DIR))
sys.path.insert(0, _TESTS_DIR)

import logging_config as lc  # noqa: E402
from agent_context import LogPolicy, current_log_policy, current_log_route  # noqa: E402
from cypherfix_codefix import orchestrator as codefix_module  # noqa: E402
from cypherfix_triage.run_client import TriageRunAborted  # noqa: E402

import test_triage_orchestrator_flow as flow  # noqa: E402  (its Harness and fakes)

ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _meta(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class _Routed(unittest.TestCase):
    """A logs root on a temporary folder, its routing handler on the cypherfix_*
    loggers' parents (they propagate there in the agent too), logging_config's state
    pointed at it."""

    loggers = ("cypherfix_triage", "cypherfix_codefix")

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.book = lc._RouteBook(self.root)
        self.handler = lc.PerSessionRoutingHandler(self.book, "prose", logging.Formatter("%(message)s"))
        self._saved_book = lc._BOOK
        lc._BOOK = self.book
        self._levels = {}
        for name in self.loggers:
            logger = logging.getLogger(name)
            self._levels[name] = logger.level
            logger.setLevel(logging.DEBUG)
            logger.addHandler(self.handler)
        self._tokens = [current_log_route.set(None), current_log_policy.set(None)]
        self.addCleanup(self._restore)

    def _restore(self):
        for name in self.loggers:
            logger = logging.getLogger(name)
            logger.removeHandler(self.handler)
            logger.setLevel(self._levels[name])
        self.handler.close()
        lc._BOOK = self._saved_book
        current_log_route.reset(self._tokens[0])
        current_log_policy.reset(self._tokens[1])

    def entry(self, group: str, key: str, pid: str):
        folder = self.root / "projects" / pid / group
        logs = sorted(folder.glob(f"*_{key}.log"))
        metas = sorted(folder.glob(f"*_{key}.meta.json"))
        self.assertEqual((len(logs), len(metas)), (1, 1), sorted(p.name for p in folder.glob("*")))
        return logs[0], metas[0]


# -----------------------------------------------------------------------------
class TestTriageLog(_Routed):
    def test_a_run_refused_before_authorize_still_writes_its_file(self):
        refusal = TriageRunAborted("a version activation is in progress", "authorize_failed")
        h = flow.Harness(run_client=flow.FakeRunClient(authorize_error=refusal))
        h.run({"triageReviewBudget": 0})
        self.assertEqual(h.client.finished["status"], "failed")       # the run itself, unchanged

        log_id = h.orch.log_id
        self.assertRegex(log_id, r"^[0-9a-f]{32}$")
        log, meta_path = self.entry("triage", log_id, "p1")
        text = log.read_text(encoding="utf-8")
        self.assertIn(f"Triage run started (log {log_id})", text)
        self.assertIn("Triage run ended early", text)
        meta = _meta(meta_path)
        self.assertEqual((meta["log_id"], meta["project_id"], meta["group"], meta["kind"], meta["status"]),
                         (log_id, "p1", "triage", "triage", "failed"))
        self.assertNotIn("triage_run_id", meta, "no TriageRun row exists for a refused run")
        self.assertRegex(meta["finished_at"], ISO)

    def test_a_run_that_authorizes_gets_its_triage_run_id(self):
        h = flow.Harness()
        h.run({"default_repo": "acme/app", "triageReviewBudget": 0})
        self.assertEqual(h.client.finished["status"], "completed")
        log, meta_path = self.entry("triage", h.orch.log_id, "p1")
        meta = _meta(meta_path)
        self.assertEqual((meta["triage_run_id"], meta["status"]), ("run-1", "completed"))
        self.assertRegex(meta["started_at"], ISO)
        self.assertRegex(meta["finished_at"], ISO)
        self.assertIn("Grouped", log.read_text(encoding="utf-8"))
        self.assertEqual([p for p in self.handler._handlers if p[:3] == ("projects", "p1", "triage")], [],
                         "the run's file is closed when it ends")

    def test_each_run_has_its_own_entry(self):
        first, second = flow.Harness(), flow.Harness()
        first.run({"triageReviewBudget": 0})
        second.run({"triageReviewBudget": 0})
        self.assertNotEqual(first.orch.log_id, second.orch.log_id)
        self.entry("triage", first.orch.log_id, "p1")
        self.entry("triage", second.orch.log_id, "p1")

    def test_a_project_torn_down_mid_run_is_not_brought_back_by_the_runs_end(self):
        root = self.root

        class TearsDownAtPublish(flow.FakeRunClient):
            async def claim_publish(self):
                # The project is deleted while the run works; its log folder goes with it.
                __import__("shutil").rmtree(root / "projects" / "p1")
                await super().claim_publish()

        h = flow.Harness(run_client=TearsDownAtPublish())
        h.run({"triageReviewBudget": 0})
        self.assertEqual(h.client.finished["status"], "completed")       # the run itself, unchanged
        self.assertFalse((root / "projects" / "p1").exists(),
                         "neither the later records nor the finished meta recreate the entry")

    def test_a_run_never_logs_into_the_chat_that_started_it_nor_takes_its_size(self):
        chat = ("p1", "agent", "session_CHAT")
        current_log_route.set(chat)
        current_log_policy.set(LogPolicy(enabled=True, level="normal", max_bytes=64, backups=1))
        h = flow.Harness()
        h.run({"triageReviewBudget": 0})
        log, _meta_path = self.entry("triage", h.orch.log_id, "p1")
        self.assertGreater(log.stat().st_size, 64)
        self.assertFalse(log.with_name(log.name + ".1").exists(), "the defaults, not the chat's 64 bytes")
        self.assertFalse((self.root / "projects" / "p1" / "agent").exists())
        self.assertEqual(current_log_route.get(), chat, "the caller's own route is untouched")


# -----------------------------------------------------------------------------
class _Callback:
    def __init__(self):
        self.errors = []

    async def on_error(self, message, recoverable=True, code="", **details):
        self.errors.append(code)

    async def on_phase(self, phase, description):
        pass

    async def on_complete(self, *a, **k):
        pass


class TestCodeFixLog(_Routed):
    def _orchestrator(self, session_id="session_CODEFIX"):
        state = codefix_module.CodeFixState()
        state.project_id, state.session_id = "p1", session_id
        return codefix_module.CodeFixOrchestrator(state, _Callback())

    def _run(self, orch, remediation_id="rem-1"):
        async def settings(_project_id):
            return {"github_repo": "acme/app", "model": "gpt-5", "settings_unavailable": False}

        async def not_found(_remediation_id):
            return None

        orch._load_remediation = not_found
        with mock.patch.object(codefix_module, "load_cypherfix_settings", settings):
            asyncio.run(orch.run(remediation_id))

    def test_the_route_key_is_the_session_and_the_meta_names_the_remediation(self):
        orch = self._orchestrator()
        self._run(orch)
        self.assertEqual(orch.callback.errors, ["remediation_not_found"])   # the run itself, unchanged
        log, meta_path = self.entry("codefix", "session_CODEFIX", "p1")
        self.assertIn("CODEFIX SESSION START", log.read_text(encoding="utf-8"))
        meta = _meta(meta_path)
        self.assertEqual((meta["codefix_session_id"], meta["remediation_id"], meta["kind"], meta["status"]),
                         ("session_CODEFIX", "rem-1", "codefix", "failed"))
        self.assertRegex(meta["finished_at"], ISO)

    def test_a_second_fix_in_the_session_continues_its_entry(self):
        self._run(self._orchestrator(), "rem-1")
        self._run(self._orchestrator(), "rem-2")
        log, meta_path = self.entry("codefix", "session_CODEFIX", "p1")
        self.assertEqual(log.read_text(encoding="utf-8").count("CODEFIX SESSION START"), 2)
        self.assertEqual(_meta(meta_path)["remediation_id"], "rem-2")

    def test_the_meta_says_completed_only_when_the_fix_completed(self):
        async def completes(self, remediation_id):
            codefix_module.logger.info("fixed")
            self.state.status = "completed"

        orch = self._orchestrator("session_DONE")
        with mock.patch.object(codefix_module.CodeFixOrchestrator, "_run", completes):
            asyncio.run(orch.run("rem-3"))
        _log, meta_path = self.entry("codefix", "session_DONE", "p1")
        self.assertEqual(_meta(meta_path)["status"], "completed")

    def test_a_fix_that_raises_still_marks_its_meta(self):
        async def explodes(self, remediation_id):
            raise RuntimeError("boom")

        orch = self._orchestrator("session_BOOM")
        with mock.patch.object(codefix_module.CodeFixOrchestrator, "_run", explodes):
            with self.assertRaises(RuntimeError):
                asyncio.run(orch.run("rem-4"))
        meta_path = next((self.root / "projects" / "p1" / "codefix").glob("*_session_BOOM.meta.json"))
        meta = _meta(meta_path)
        self.assertEqual((meta["status"], meta["remediation_id"]), ("failed", "rem-4"))
        self.assertRegex(meta["finished_at"], ISO)


if __name__ == "__main__":
    unittest.main(verbosity=2)
