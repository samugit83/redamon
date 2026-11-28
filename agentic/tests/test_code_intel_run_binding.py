"""Every streamed run binds the session's testing mode for its whole duration and resets it after,
so a node, a plan wave or a Fireteam member task created inside the run reads the snapshot, and
nothing outlives the run (review 2026-11-28: the binding moved back into _stream_graph itself)."""
import asyncio
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel import session as code_session  # noqa: E402
from code_intel_fakes import FLASK_APP, build_snapshot, tmp, workspace  # noqa: E402
import orchestrator as orchestrator_mod  # noqa: E402


class _Graph:
    def __init__(self):
        self.seen = []

    async def astream(self, _input, _config, stream_mode="values"):
        self.seen.append(("node", code_session.bound()))
        member = asyncio.get_running_loop().create_task(self._member())
        await member
        yield {"task_complete": True}

    async def _member(self):
        self.seen.append(("member", code_session.bound()))


class RunBinding(unittest.IsolatedAsyncioTestCase):
    async def test_the_snapshot_is_bound_during_the_run_and_reset_after(self):
        with tmp() as d, workspace(d):
            snap = build_snapshot(d, FLASK_APP)
            state = code_session.ModeState("white_box", snap)
            fetched = []

            async def fake_fetch(user_id, project_id, session_id, actor_id=None):
                fetched.append((user_id, project_id, session_id))
                return state

            graph = _Graph()
            fake = mock.MagicMock()
            fake.graph, fake.llm = graph, None
            with mock.patch.object(code_session, "fetch_mode", fake_fetch), \
                    mock.patch.object(orchestrator_mod, "emit_streaming_events", new=mock.AsyncMock()):
                final = await orchestrator_mod.AgentOrchestrator._stream_graph(fake, {}, {}, mock.MagicMock(), "u", "p", "s")
            self.assertEqual(final, {"task_complete": True})
            self.assertEqual(fetched, [("u", "p", "s")])
            self.assertEqual(graph.seen, [("node", snap), ("member", snap)])
            self.assertIsNone(code_session.bound())

    async def test_the_binding_is_reset_when_the_run_fails(self):
        class Boom:
            async def astream(self, *a, **k):
                raise RuntimeError("model gone")
                yield  # pragma: no cover

        async def fake_fetch(*a, **k):
            return code_session.ModeState("white_box", None, "notice")

        fake = mock.MagicMock()
        fake.graph, fake.llm = Boom(), None
        with mock.patch.object(code_session, "fetch_mode", fake_fetch):
            with self.assertRaises(RuntimeError):
                await orchestrator_mod.AgentOrchestrator._stream_graph(fake, {}, {}, mock.MagicMock(), "u", "p", "s")
        self.assertEqual(code_session.mode().mode, "black_box")
