"""
A background job never starts another background job.

The confirmation, the Rules of Engagement, the recon budget and the permission check all run
before the executor, and they look through one `job_spawn` at the tool it would start. A
`job_spawn` inside a `job_spawn` has no node in front of it, so its tool would meet none of
them: the dispatch refuses it.

These tests run the real executor behind the two nodes that dispatch tools (a single call and
a plan wave; fireteam members reuse both), with only the call into the sandbox replaced, and
wait for every job that was started before they look at it.

Run: ./agentic/run_tests.sh tests/test_job_spawn_nesting.py
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import AsyncMock, MagicMock

_AGENTIC_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_AGENTIC_DIR))

import agent_context  # noqa: E402
import decision_check  # noqa: E402
import job_runner  # noqa: E402
import project_settings  # noqa: E402
import tools  # noqa: E402
from orchestrator_helpers.nodes.execute_plan_node import execute_plan_node  # noqa: E402
from orchestrator_helpers.nodes.execute_tool_node import execute_tool_node  # noqa: E402

_CONFIG = {"configurable": {"user_id": "u1", "project_id": "p1", "session_id": "s1"}}
_REFUSED = "job_spawn cannot start another job_spawn"
_NO_PERMISSION = decision_check.RunActor(
    user_id="collab", tenant_id="u1", project_id="p1", session_id="s1", cap=frozenset())


def _nested(tool_name: str) -> dict[str, dict]:
    """The arguments of a job_spawn that reaches `tool_name` through another one."""
    inner = {"tool_name": tool_name, "args": {"command": "id"}}
    return {
        "as an object": {"tool_name": "job_spawn", "args": inner},
        "as a JSON string": {"tool_name": "job_spawn", "args": json.dumps(inner)},
        "three deep": {"tool_name": "job_spawn", "args": {"tool_name": "job_spawn", "args": inner}},
    }


async def _single(executor, tool_args, phase, iteration):
    out = await execute_tool_node(
        {"messages": [], "current_iteration": iteration, "current_phase": phase,
         "_current_step": {"tool_name": "job_spawn", "tool_args": tool_args}},
        _CONFIG, tool_executor=executor, streaming_callbacks={})
    return out["_current_step"]


async def _plan(executor, tool_args, phase, iteration):
    out = await execute_plan_node(
        {"messages": [], "current_iteration": iteration, "current_phase": phase,
         "_current_plan": {"steps": [{"tool_name": "job_spawn", "tool_args": tool_args}]}},
        _CONFIG, tool_executor=executor, streaming_callbacks={})
    return out["_current_plan"]["steps"][0]


_PATHS = {"single call": _single, "plan wave": _plan}


class AJobNeverStartsAnother(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="redamon-nesting-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        root = mock.patch.object(job_runner, "WORKSPACE_ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)

    @contextlib.contextmanager
    def _executor(self, actor=None, **settings):
        """The real executor on an empty job registry; `sandbox` records what reached Kali."""
        values = {**project_settings.DEFAULT_AGENT_SETTINGS, **settings}
        token = decision_check.current_run_actor.set(actor)
        executor = tools.PhaseAwareToolExecutor(MagicMock(), None)
        sandbox = AsyncMock(return_value={"success": True, "output": "ran", "error": None})
        try:
            with mock.patch.object(job_runner, "_registry", None), \
                    mock.patch.object(project_settings, "_settings", values), \
                    mock.patch.object(executor, "_execute_job_in_sandbox", sandbox):
                yield executor, sandbox
        finally:
            decision_check.current_run_actor.reset(token)

    async def _finish_jobs(self) -> int:
        """Wait for every job, those that a job started included, and count them."""
        jobs = job_runner.get_registry()._jobs
        while running := [h.task for h in jobs.values() if h.task and not h.task.done()]:
            await asyncio.wait_for(asyncio.gather(*running, return_exceptions=True), timeout=10)
        return len(jobs)

    async def _assert_never_runs(self, tool_name, phase="exploitation", iteration=1, **run):
        for path, dispatch in _PATHS.items():
            for shape, tool_args in _nested(tool_name).items():
                with self.subTest(path=path, shape=shape), self._executor(**run) as (executor, sandbox):
                    step = await dispatch(executor, tool_args, phase, iteration)
                    started = await self._finish_jobs()
                    sandbox.assert_not_awaited()
                    self.assertEqual(started, 0, "a job was started")
                    self.assertFalse(step["success"])
                    self.assertIn(_REFUSED, step["error_message"])

    async def test_a_dangerous_tool_does_not_run_unconfirmed(self):
        await self._assert_never_runs("kali_shell", REQUIRE_TOOL_CONFIRMATION=True)

    async def test_a_tool_the_engagement_forbids_does_not_run(self):
        await self._assert_never_runs(
            "execute_nmap", ROE_ENABLED=True, ROE_FORBIDDEN_TOOLS=["execute_nmap"])

    async def test_a_discovery_tool_does_not_run_past_the_recon_budget(self):
        await self._assert_never_runs(
            "execute_nmap", phase="informational", iteration=15, RECON_MAX_INFORMATIONAL_ITERS=15)

    async def test_a_person_who_may_not_approve_dangerous_tools_cannot_run_one(self):
        await self._assert_never_runs(
            "kali_shell", actor=_NO_PERMISSION, REQUIRE_TOOL_CONFIRMATION=False)

    async def test_a_running_job_cannot_start_one_either(self):
        # As the runner of a job calls it: the phase check is skipped there.
        with self._executor() as (executor, sandbox):
            agent_context.set_tenant_context("u1", "p1", "s1")
            agent_context.set_phase_context("exploitation")
            result = await executor.execute(
                "job_spawn", _nested("kali_shell")["as an object"], "exploitation", skip_phase_check=True)
            self.assertEqual(await self._finish_jobs(), 0)
            sandbox.assert_not_awaited()
        self.assertFalse(result["success"])
        self.assertIn(_REFUSED, result["error"])

    async def test_a_job_that_starts_a_tool_still_runs_it(self):
        for path, dispatch in _PATHS.items():
            with self.subTest(path=path), self._executor() as (executor, sandbox):
                step = await dispatch(
                    executor, {"tool_name": "kali_shell", "args": {"command": "id"}}, "exploitation", 1)
                self.assertEqual(await self._finish_jobs(), 1)
                self.assertTrue(step["success"], step)
                sandbox.assert_awaited_once()
                self.assertEqual(sandbox.await_args.args[0], "kali_shell")


if __name__ == "__main__":
    unittest.main()
