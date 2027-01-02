"""Only a new message from the person starts a new objective.

A run stores some notes of its own as HumanMessages: the rejection of a tool call, the
person's change to a phase transition, their answer to a question, a "[system]" correction.
Every start of a run goes through `_initialize`, which makes an objective of the latest human
message when it differs from the current one. A run also starts without a new message, when a
tool confirmation is answered and when a stopped run is continued, so the note became
objective #2 and the person's own objective, with its scope and test accounts, was lost.

The notes used here are the ones the real nodes write. The last class runs the orchestrator's
own graph over a real checkpointer, with only the model's step scripted.

Run: ./agentic/run_tests.sh tests/test_objective_only_from_person.py
"""
import ast
import asyncio
import importlib
import itertools
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("WEBAPP_API_URL", "http://fake-webapp")

from langchain_core.messages import AIMessage, HumanMessage  # noqa: E402
from langgraph.checkpoint.memory import MemorySaver  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_stray_answer as stray  # noqa: E402

import orchestrator as orch_mod  # noqa: E402
import orchestrator_helpers.chain_graph_writer as cg  # noqa: E402
from orchestrator_helpers.config import create_config  # noqa: E402
from orchestrator_helpers.nodes import (  # noqa: E402
    process_answer_node, process_approval_node, process_tool_confirmation_node)
from state import NO_TOOL_CONFIRMATION_ANSWER  # noqa: E402

init_mod = importlib.import_module("orchestrator_helpers.nodes.initialize_node")

USER, PID, SID = "uB", "pB", stray.SESSION
CONFIG = create_config(USER, PID, SID)
NEO4J = ("bolt://unused", "neo4j", "pw")
FIRST = "Test the lab shop. Scope: the lab shop only. Accounts: alice and bob."
NEXT = "Now look at the lab wiki instead."
QUESTION = {"question_id": "q1", "question": "Which account?", "context": "c", "format": "text"}
ANSWERS = ("approve", "modify", "reject")
MODES = ("single", "plan", "fireteam_escalation")


def _human(updates):
    [note] = [m for m in updates["messages"] if isinstance(m, HumanMessage)]
    return note


def _notes() -> dict:
    """kind -> the note, written by the node that writes it in production."""
    run = asyncio.run
    return {
        "rejection": _human(run(process_tool_confirmation_node(
            {"tool_confirmation_response": "reject", "tool_confirmation_pending": stray.CONFIRMATION}, CONFIG))),
        "modification": _human(run(process_approval_node(
            {"user_approval_response": "modify", "user_modification": "stay on the shop",
             "phase_transition_pending": stray.TRANSITION}, CONFIG, neo4j_creds=NEO4J))),
        "answer": _human(run(process_answer_node(
            {"user_question_answer": "use alice", "pending_question": QUESTION}, CONFIG))),
        "system": _human(stray._think(stray._stale_state(), {
            "thought": "t", "reasoning": "r", "action": "transition_phase",
            "phase_transition": {"to_phase": "informational", "reason": "x", "planned_actions": []}})),
    }


class _Fixture(stray._Patched):
    def setUp(self):
        super().setUp()
        names = [n for n in dir(cg) if n.startswith(("fire_", "sync_"))]
        for name in names:
            self._patch(mock.patch.object(cg, name))
        self._patch(mock.patch.object(cg, "query_prior_chains", return_value=[]))
        self.classify = self._patch(mock.patch.object(init_mod, "classify_attack_path", mock.AsyncMock(
            return_value=("recon-unclassified", "informational", None, None, []))))
        stray.ps._settings_ctx.set(dict(stray.ps.DEFAULT_AGENT_SETTINGS))

    def _patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()


class ANoteIsNotAnObjective(_Fixture):
    """`_initialize` with a note as the last human message."""

    def setUp(self):
        super().setUp()
        self.notes = _notes()
        self.assertEqual({k: n.content.split(":")[0].split("]")[0] for k, n in self.notes.items()},
                         {"rejection": "I rejected the execution of", "modification": "User modification",
                          "answer": "User answer", "system": "[system"})

    def _init(self, note, **state):
        self.classify.reset_mock()
        return asyncio.run(init_mod._initialize({
            "messages": [HumanMessage(content=FIRST), AIMessage(content="working"), note, AIMessage(content="ok")],
            "conversation_objectives": [{"content": FIRST}], "current_objective_index": 0,
            "original_objective": FIRST, "attack_path_type": "access_control", "todo_list": [{"description": "x"}],
            "execution_trace": [{"step_id": "s1"}], **state}, CONFIG, llm=None, neo4j_creds=NEO4J))

    def _assert_kept(self, new):
        self.assertEqual([o["content"] for o in new["conversation_objectives"]], [FIRST])
        self.assertEqual((new["current_objective_index"], new["attack_path_type"], new["todo_list"]),
                         (0, "access_control", [{"description": "x"}]))
        self.classify.assert_not_awaited()

    def test_an_answered_tool_confirmation_keeps_the_objective(self):
        # The text alone, as a checkpoint from before the mark holds it.
        for (kind, note), answer, mode in itertools.product(self.notes.items(), ANSWERS, MODES):
            with self.subTest(kind=kind, answer=answer, mode=mode):
                self._assert_kept(self._init(
                    HumanMessage(content=note.content), tool_confirmation_response=answer,
                    tool_confirmation_pending={**stray.CONFIRMATION, "mode": mode}, _tool_confirmation_mode=mode))

    def test_a_start_with_no_answer_and_no_message_keeps_the_objective(self):
        for kind, note in self.notes.items():
            with self.subTest(kind=kind):
                self._assert_kept(self._init(note))
                [title] = {c.kwargs["title"] for c in cg.fire_create_attack_chain.call_args_list}
                self.assertEqual(title, FIRST[:200], "the attack chain keeps the person's words as its title")

    def test_an_answered_approval_or_question_leaves_the_objectives_alone(self):
        for kind, note in self.notes.items():
            for answer in ({"user_approval_response": "approve", "phase_transition_pending": stray.TRANSITION},
                           {"user_question_answer": "alice", "pending_question": QUESTION}):
                with self.subTest(kind=kind, answer=sorted(answer)):
                    self.assertNotIn("conversation_objectives", self._init(note, **answer))
                    self.classify.assert_not_awaited()

    def test_a_new_message_after_a_note_is_a_new_objective(self):
        for kind, note in self.notes.items():
            for text in (NEXT, note.content):
                with self.subTest(kind=kind, text=text):
                    new = self._init(note, messages=[HumanMessage(content=FIRST), note, HumanMessage(content=text)])
                    self.assertEqual([o["content"] for o in new["conversation_objectives"]], [FIRST, text])
                    self.assertEqual(new["current_objective_index"], 1)

    def test_an_answer_left_without_its_request_does_not_hide_a_new_message(self):
        new = self._init(self.notes["rejection"], messages=[HumanMessage(content=FIRST), HumanMessage(content=NEXT)],
                         tool_confirmation_response="approve", tool_confirmation_pending=None)
        self.assertEqual([o["content"] for o in new["conversation_objectives"]], [FIRST, NEXT])


class EveryNoteIsMarked(unittest.TestCase):
    def test_a_human_message_a_node_stores_carries_the_mark(self):
        """A new note without `additional_kwargs=RUN_NOTE` would be the next lost objective."""
        nodes = Path(init_mod.__file__).parent
        found = []
        for path in sorted(nodes.glob("*.py")):
            if path.name == "fireteam_member_think_node.py":
                continue  # a member's messages stay in its own state, which never reaches _initialize
            for node in ast.walk(ast.parse(path.read_text())):
                stored = []
                if isinstance(node, ast.Assign) and any(
                        isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant)
                        and t.slice.value == "messages" for t in node.targets):
                    stored = [node.value]
                elif isinstance(node, ast.Dict):
                    stored = [v for k, v in zip(node.keys, node.values)
                              if isinstance(k, ast.Constant) and k.value == "messages"]
                for call in (c for value in stored for c in ast.walk(value) if isinstance(c, ast.Call)):
                    if getattr(call.func, "id", "") == "HumanMessage":
                        found.append(path.name)
                        marks = [getattr(k.value, "id", "") for k in call.keywords if k.arg == "additional_kwargs"]
                        self.assertEqual(marks, ["RUN_NOTE"], f"{path.name}:{call.lineno}")
        self.assertEqual({name: found.count(name) for name in found},
                         {"approval_nodes.py": 2, "think_node.py": 5, "tool_confirmation_nodes.py": 1})


class AWholeSession(_Fixture):
    """The orchestrator's entry points over its own graph and a real checkpointer."""

    def setUp(self):
        super().setUp()
        self._patch(mock.patch.object(init_mod, "_scope_gate", mock.AsyncMock(return_value=(None, {}))))
        self._patch(mock.patch.object(orch_mod, "think_node", self._scripted_think))
        for name in ("execute_tool_node", "generate_response_node"):
            self._patch(mock.patch.object(orch_mod, name, mock.AsyncMock(return_value={"_completed_step": None})))
        self._new_session()

    def _new_session(self):
        self.orch = stray._orchestrator(None)
        self.orch.neo4j_uri, self.orch.neo4j_user, self.orch.neo4j_password = NEO4J
        self.orch.tool_executor = None
        with mock.patch.object(orch_mod, "checkpointer", MemorySaver()):
            self.orch._build_graph()
        self.objective_seen = []

    async def _scripted_think(self, state, _config, **_kwargs):
        self.objective_seen.append(
            state["conversation_objectives"][state["current_objective_index"]]["content"])
        step = self.script.pop(0)
        if step == "stop":
            raise RuntimeError("the person stopped the run")
        if step == "done":
            return {"task_complete": True}
        return {**NO_TOOL_CONFIRMATION_ANSWER, "awaiting_tool_confirmation": True,
                "tool_confirmation_pending": stray.CONFIRMATION, "_tool_confirmation_mode": "single",
                "_decision": {"action": "use_tool", "tool_name": "execute_naabu"},
                "_current_step": {"tool_name": "execute_naabu", "tool_args": {}}}

    def _run(self, script, *starts):
        self.script = list(script)
        calls = {
            "say": lambda text: self.orch.invoke_with_streaming(text, USER, PID, SID, stray._Callback()),
            "decide": lambda word: self.orch.resume_after_tool_confirmation_with_streaming(
                SID, USER, PID, word, None, stray._Callback()),
            "continue": lambda: self.orch.resume_execution_with_streaming(USER, PID, SID, stray._Callback()),
        }

        async def main():
            for name, *args in starts:
                await asyncio.wait_for(calls[name](*args), stray.BOUND_S)
            return (await self.orch.graph.aget_state(create_config(USER, PID, SID))).values

        values = asyncio.run(main())
        self.assertEqual(self.script, [], "every scripted step ran")
        return [o["content"] for o in values["conversation_objectives"]]

    def test_the_confirmation_after_a_rejection_keeps_the_objective(self):
        for word in ANSWERS:
            with self.subTest(answer=word):
                self._new_session()
                self.assertEqual(self._run(["ask", "ask", "done"], ("say", FIRST), ("decide", "reject"),
                                           ("decide", word)), [FIRST])
                self.assertEqual(self.objective_seen, [FIRST] * 3)

    def test_a_run_stopped_after_a_rejection_continues_its_objective(self):
        self.assertEqual(self._run(["ask", "stop", "done"], ("say", FIRST), ("decide", "reject"), ("continue",)),
                         [FIRST])
        self.assertEqual(self.objective_seen, [FIRST] * 3)
        self.assertEqual(cg.fire_create_attack_chain.call_count, 3, "a continued run starts at initialize")

    def test_the_person_s_next_message_after_a_rejection_is_a_new_objective(self):
        self.assertEqual(self._run(["ask", "ask", "ask", "done"], ("say", FIRST), ("decide", "reject"),
                                   ("say", NEXT), ("decide", "approve")), [FIRST, NEXT])
        self.assertEqual(self.objective_seen, [FIRST, FIRST, NEXT, NEXT])


if __name__ == "__main__":
    unittest.main()
