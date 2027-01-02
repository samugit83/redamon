"""The workspace folders are there before a run's first tool call.

The prompt tells the agent to keep its cookie jar at /workspace/<projectId>/notes/, and the five
folders used to appear with the run's first fs_* call. `curl -s -c .../notes/jar` into a missing
folder fails without a word: the sign-in looked good, the next request had no session, and the
agent signed in again with another tool. Live runs lost a third of their request budget to it.

The last class runs the orchestrator's own graph, with only the model's step scripted.

Run: ./agentic/run_tests.sh tests/test_workspace_before_first_tool.py
"""
from __future__ import annotations

import asyncio
import errno
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_objective_only_from_person as whole  # noqa: E402

import workspace_fs  # noqa: E402
from orchestrator_helpers.nodes import initialize_node  # noqa: E402
from prompts import base  # noqa: E402

FOLDERS = {"notes", "tool-outputs", "jobs", "uploads", "wordlists"}
ROOT_OF_THE_TOOLS = workspace_fs.WORKSPACE_ROOT


class _Workspace(unittest.TestCase):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory(prefix="redamon-ws-start-")
        self.addCleanup(tmp.cleanup)
        self.outside = Path(tmp.name)
        self.ws = self.outside / "workspace"
        self.ws.mkdir()
        self._point_at(self.ws)
        self.addCleanup(os.umask, os.umask(0))      # as api.py starts the agent

    def _point_at(self, root):
        patcher = mock.patch.object(workspace_fs, "WORKSPACE_ROOT", root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def made(self, project=whole.PID) -> set:
        root = self.ws / project
        return {p.name for p in root.iterdir() if p.is_dir()} if root.is_dir() else set()


class TheFolders(_Workspace):
    def test_the_five_folders_are_open_to_the_agent_and_to_a_sandbox(self):
        """Either side may make a file in them first, whichever user it runs as."""
        self.assertIs(workspace_fs.prepare_for_run("p1"), True)
        self.assertEqual(self.made("p1"), FOLDERS)
        for path in (self.ws / "p1", *(self.ws / "p1").iterdir()):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o777, path.name)

    def test_the_prompt_names_the_folder_that_is_made(self):
        self.assertEqual(base._WORKSPACE_ROOT_FOR_PROMPT, ROOT_OF_THE_TOOLS)
        self.assertIn(f"-c {ROOT_OF_THE_TOOLS}/p1/notes/", base.build_workspace_rules_block("p1"))

    def test_a_second_start_changes_nothing(self):
        workspace_fs.prepare_for_run("p1")
        (self.ws / "p1/notes/jar").write_text("sid=x")
        (self.ws / "p1/notes").chmod(0o755)
        look = lambda: {str(p): (p.stat().st_ino, p.stat().st_mode, p.stat().st_mtime_ns) for p in self.ws.rglob("*")}
        before = look()
        self.assertIs(workspace_fs.prepare_for_run("p1"), True)
        self.assertEqual(look(), before)
        self.assertEqual((self.ws / "p1/notes/jar").read_text(), "sid=x")

    def test_a_file_named_like_a_folder_stays_and_the_others_are_made(self):
        (self.ws / "p1").mkdir()
        (self.ws / "p1/notes").write_text("mine")
        with self.assertLogs(workspace_fs.logger, "WARNING"):
            self.assertIs(workspace_fs.prepare_for_run("p1"), True)
        self.assertEqual(self.made("p1"), FOLDERS - {"notes"})
        self.assertEqual((self.ws / "p1/notes").read_text(), "mine")

    def test_a_workspace_that_cannot_be_written_is_logged_and_raises_nothing(self):
        for name, code in (("read only", errno.EROFS), ("another user's", errno.EACCES), ("full", errno.ENOSPC)):
            with self.subTest(name), mock.patch.object(Path, "mkdir", side_effect=OSError(code, name)), \
                    self.assertLogs(workspace_fs.logger, "WARNING") as logs:
                self.assertIs(workspace_fs.prepare_for_run("p1"), False)
                self.assertIn(name, logs.output[0])
        (self.outside / "a-file").write_text("")
        self._point_at(self.outside / "a-file")
        with self.assertLogs(workspace_fs.logger, "WARNING"):
            self.assertIs(workspace_fs.prepare_for_run("p1"), False)

    def test_no_project_no_folder(self):
        for project in ("", None):
            with self.subTest(project=project), self.assertNoLogs(workspace_fs.logger, "WARNING"):
                self.assertIs(workspace_fs.prepare_for_run(project), False)
        self.assertEqual(list(self.ws.iterdir()), [])

    def test_an_id_that_leaves_the_workspace_makes_nothing(self):
        for project in ("..", "../p2", "/tmp/p2", "p1/../../p2", ".", ".git", "a\\b", "a\0b", str(self.outside / "p2")):
            with self.subTest(project=project), self.assertLogs(workspace_fs.logger, "WARNING"):
                self.assertIs(workspace_fs.prepare_for_run(project), False)
        self.assertEqual([p.name for p in self.outside.rglob("*")], ["workspace"])


class TheStartOfARun(_Workspace, whole._Fixture):
    """Every start of a run goes through `initialize`: a message, an answer, a continued run."""

    _new_session, _run = whole.AWholeSession._new_session, whole.AWholeSession._run

    def setUp(self):
        super().setUp()
        self.gate = self._patch(mock.patch.object(whole.init_mod, "_scope_gate", mock.AsyncMock(return_value=(None, {}))))
        self._patch(mock.patch.object(whole.orch_mod, "think_node", self._scripted_think))
        for name in ("execute_tool_node", "generate_response_node"):
            self._patch(mock.patch.object(whole.orch_mod, name, mock.AsyncMock(return_value={"_completed_step": None})))
        self.at_think = []
        self._new_session()

    async def _scripted_think(self, state, config, **kwargs):
        self.at_think.append(self.made())
        notes = self.ws / whole.PID / "notes"
        if notes.is_dir():
            notes.rmdir()                           # the next start has to make it again
        return await whole.AWholeSession._scripted_think(self, state, config, **kwargs)

    def _start(self, config, **state):
        """The node alone, for a config the orchestrator never builds."""
        return asyncio.run(initialize_node({"messages": [whole.HumanMessage(content=whole.FIRST)], **state}, config,
                                           llm=None, neo4j_creds=whole.NEO4J))

    def test_they_are_there_when_the_model_picks_the_first_tool(self):
        self._run(["ask", "stop", "ask", "done"], ("say", whole.FIRST), ("decide", "approve"), ("continue",),
                  ("say", whole.NEXT))
        self.assertEqual(self.at_think, [FOLDERS] * 4)

    def test_a_run_goes_on_without_them(self):
        with mock.patch.object(Path, "mkdir", side_effect=OSError(errno.EROFS, "read only")), \
                self.assertLogs(workspace_fs.logger, "WARNING"):
            self.assertEqual(self._run(["done"], ("say", whole.FIRST)), [whole.FIRST])
        self.assertEqual(self.at_think, [set()])

    def test_a_run_without_a_project_makes_no_folder(self):
        for config in (None, {}, {"configurable": {"user_id": "u", "session_id": "s"}},
                       {"configurable": {"user_id": "u", "session_id": "s", "project_id": ""}}):
            with self.subTest(config=config):
                self.assertTrue(self._start(config)["conversation_objectives"])
        self.assertEqual(list(self.ws.iterdir()), [])

    def test_a_refused_run_makes_no_folder(self):
        self.gate.return_value = ({"task_complete": True, "_guardrail_blocked": True}, {})
        out = self._start(whole.CONFIG)
        self.assertTrue(out["_guardrail_blocked"])
        self.assertEqual(list(self.ws.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
