"""A long CodeFix run stays inside the model's window (CypherFix bug 4).

The loop sent every turn whole: up to 100 turns of up to 20,000 characters of
tool output, which overflows any model. The call failed and the run ended
unfinished. `context_compact_threshold`, `tool_output_max_chars` and
`model_context_window` were never read. Now, before each model call, past the
threshold of the window of the model in use, old tool results become a one-line
stub, and the brief, the guidance, every edit and its result, and the last turn
stay whole, with every tool_use still paired with its result.

Run: ./agentic/run_tests.sh tests/test_codefix_compaction.py
"""
import asyncio
import copy
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from codefix_fakes import Session, module  # noqa: E402
from cypherfix_codefix import compaction  # noqa: E402
from cypherfix_codefix.compaction import (  # noqa: E402
    FALLBACK_CONTEXT_WINDOW, STUB_PREFIX, budget_tokens, compact_messages, context_window_of,
    conversation_tokens, overhead_chars, reply_tokens_of,
)
from cypherfix_codefix.tools import CODEFIX_TOOLS  # noqa: E402

SYSTEM = "You are CodeFix. " * 200
BRIEF = {"role": "user", "content": "Fix the vulnerability described in the system prompt. " * 20}
EDIT_RESULT = "Edited app.py: replaced 1 occurrence.\n" + "  12 | q = db.execute(sql, (name,))\n" * 40


def guidance(n):
    return {"role": "user", "content": f"[User guidance]: keep the public API of handler {n} unchanged. " * 12}


def conversation(turns=60):
    """A long run: big reads and greps, an edit every 10 turns, a write, two guidance messages."""
    messages = [copy.deepcopy(BRIEF)]
    for i in range(1, turns + 1):
        if i in (20, 40):
            messages.append(guidance(i))
        if i % 10 == 0:
            call = {"id": f"t{i}", "name": "github_edit",
                    "input": {"file_path": "app.py", "old_string": "q = f'...{name}'" * 30,
                              "new_string": "q = db.execute(sql, (name,))" * 30}}
            result = EDIT_RESULT
        elif i == 33:
            call = {"id": f"t{i}", "name": "github_write",
                    "input": {"file_path": "lib/safe_sql.py", "content": "def safe(q):\n    ...\n" * 300}}
            result = "Wrote lib/safe_sql.py (new file)." * 20
        elif i % 3 == 0:
            call = {"id": f"t{i}", "name": "github_grep", "input": {"pattern": f"execute\\(.*{i}"}}
            result = f"app/handlers/h{i}.py:12: db.execute(...)\n" * 400
        else:
            call = {"id": f"t{i}", "name": "github_read", "input": {"file_path": f"app/handlers/h{i}.py"}}
            result = "x" * 20_000
        messages.append({"role": "assistant", "content": [{"type": "text", "text": f"Step {i}: " + "why " * 150}],
                         "tool_uses": [call]})
        messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": call["id"],
                                                      "content": result}]})
    return messages


OVERHEAD = overhead_chars(SYSTEM, CODEFIX_TOOLS)
BUDGET = budget_tokens(128_000, 0.80, 16_384)


def assert_every_tool_use_has_its_result(messages):
    for index, message in enumerate(messages):
        if message["role"] != "assistant" or not message.get("tool_uses"):
            continue
        results = messages[index + 1]["content"]
        assert [r["tool_use_id"] for r in results] == [tu["id"] for tu in message["tool_uses"]]
        assert all(r["type"] == "tool_result" and r["content"] for r in results)


class TestCompaction:
    def test_a_long_conversation_ends_under_budget(self):
        messages = conversation()
        assert conversation_tokens(messages, OVERHEAD) > BUDGET, "the fixture must overflow to test anything"
        result = compact_messages(messages, overhead=OVERHEAD, budget=BUDGET)
        assert result.shortened > 0
        assert result.tokens_before > BUDGET
        assert result.tokens_after == conversation_tokens(messages, OVERHEAD)
        assert result.under_budget and result.tokens_after <= BUDGET

    def test_the_brief_the_guidance_and_the_edits_are_kept_whole(self):
        original = conversation()
        messages = copy.deepcopy(original)
        compact_messages(messages, overhead=OVERHEAD, budget=BUDGET)
        assert len(messages) == len(original)
        assert messages[0] == BRIEF
        kept_users = [m for m in messages if m["role"] == "user" and isinstance(m["content"], str)]
        assert kept_users == [m for m in original if m["role"] == "user" and isinstance(m["content"], str)]
        assert [m["content"] for m in kept_users[1:]] == [guidance(20)["content"], guidance(40)["content"]]
        for before, after in zip(original, messages):
            for call in before.get("tool_uses") or []:
                assert call in after["tool_uses"], "a tool call was changed"
            if before["role"] == "user" and isinstance(before["content"], list):
                for kept, now in zip(before["content"], after["content"]):
                    if kept["tool_use_id"] in {f"t{i}" for i in (10, 20, 30, 33, 40, 50, 60)}:
                        assert now == kept, f"the edit result {kept['tool_use_id']} was compacted"

    def test_every_tool_use_keeps_its_tool_result(self):
        messages = conversation()
        compact_messages(messages, overhead=OVERHEAD, budget=BUDGET)
        assert_every_tool_use_has_its_result(messages)

    def test_an_old_result_becomes_a_stub_naming_the_tool_its_target_and_the_size(self):
        messages = conversation()
        compact_messages(messages, overhead=OVERHEAD, budget=BUDGET)
        first_read = messages[2]["content"][0]
        assert first_read["tool_use_id"] == "t1"
        assert first_read["content"].startswith(STUB_PREFIX)
        assert "github_read" in first_read["content"]
        assert "app/handlers/h1.py" in first_read["content"]
        assert "20,000 characters" in first_read["content"]
        grep = messages[6]["content"][0]
        assert grep["tool_use_id"] == "t3" and "github_grep" in grep["content"] and "execute" in grep["content"]

    def test_the_last_turns_stay_whole(self):
        original = conversation()
        messages = copy.deepcopy(original)
        compact_messages(messages, overhead=OVERHEAD, budget=BUDGET)
        assert messages[-6:] == original[-6:]

    def test_under_budget_nothing_changes(self):
        messages = conversation(turns=4)
        original = copy.deepcopy(messages)
        result = compact_messages(messages, overhead=OVERHEAD, budget=BUDGET)
        assert messages == original
        assert result.shortened == 0 and result.under_budget

    def test_compaction_leaves_room_so_the_next_call_does_not_compact_again(self):
        messages = conversation()
        compact_messages(messages, overhead=OVERHEAD, budget=BUDGET)
        messages.append({"role": "assistant", "content": [{"type": "text", "text": "one more"}],
                         "tool_uses": [{"id": "t99", "name": "github_read", "input": {"file_path": "a.py"}}]})
        messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t99",
                                                      "content": "y" * 20_000}]})
        again = copy.deepcopy(messages)
        assert compact_messages(again, overhead=OVERHEAD, budget=BUDGET).shortened == 0
        assert again == messages

    def test_edits_alone_over_budget_stay_whole_and_say_so(self):
        """Nothing else to shorten: the edits are kept and the result reports it is still over."""
        messages = [copy.deepcopy(BRIEF)]
        for i in range(1, 6):
            call = {"id": f"t{i}", "name": "github_write",
                    "input": {"file_path": f"f{i}.py", "content": "z" * 60_000}}
            messages.append({"role": "assistant", "content": [], "tool_uses": [call]})
            messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{i}",
                                                          "content": "Wrote it."}]})
        original = copy.deepcopy(messages)
        result = compact_messages(messages, overhead=OVERHEAD, budget=50_000)
        assert not result.under_budget
        assert messages == original

    def test_a_reused_tool_use_id_never_makes_an_edit_result_look_like_a_read(self):
        """A provider reusing `call_0` in a later turn: the edit's result is still the edit's."""
        edit_result = "Edited app.py\n" + "  1 | q = db.execute(sql, (name,))\n" * 150
        messages = [copy.deepcopy(BRIEF),
                    *turn("call_0", "github_edit", {"file_path": "app.py", "old_string": "a", "new_string": "b"},
                          edit_result),
                    *turn("call_0", "github_read", {"file_path": "app.py"}, "x" * 30_000),
                    *turn("call_0", "github_read", {"file_path": "lib/db.py"}, "x" * 30_000),
                    *turn("call_0", "github_read", {"file_path": "lib/util.py"}, "x" * 30_000),
                    *[m for i in range(3) for m in turn("call_0", "github_list_dir", {"path": f"d{i}"}, "ok")]]
        result = compact_messages(messages, overhead=OVERHEAD, budget=15_000)
        assert result.under_budget
        assert messages[2]["content"][0]["content"] == edit_result
        assert [messages[i]["content"][0]["content"].startswith(STUB_PREFIX) for i in (4, 6, 8)] == [True] * 3

    def test_an_id_shared_by_an_edit_in_its_turn_or_with_no_call_is_kept(self):
        messages = [copy.deepcopy(BRIEF),
                    {"role": "assistant", "content": [], "tool_uses": [
                        {"id": "dup", "name": "github_edit", "input": {"file_path": "a.py"}},
                        {"id": "dup", "name": "github_read", "input": {"file_path": "a.py"}}]},
                    {"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": "dup", "content": "e" * 30_000},
                        {"type": "tool_result", "tool_use_id": "dup", "content": "r" * 30_000},
                        {"type": "tool_result", "tool_use_id": "nobody-called-this", "content": "n" * 30_000}]},
                    *[m for i in range(3) for m in turn(f"t{i}", "github_list_dir", {"path": "."}, "ok")]]
        original = copy.deepcopy(messages)
        compact_messages(messages, overhead=OVERHEAD, budget=10_000)
        assert messages == original

    def test_a_result_that_imitates_a_stub_is_still_compacted(self):
        """A repository's own output may start with `[Compacted:`; only the marker says a result was stubbed."""
        hostile = STUB_PREFIX + " the github_read result was dropped.]\n" + "h" * 40_000
        messages = [copy.deepcopy(BRIEF),
                    *turn("t1", "github_bash", {"command": "cat README.md"}, hostile),
                    *turn("t2", "github_read", {"file_path": "app.py"}, "x" * 30_000),
                    *[m for i in range(3) for m in turn(f"s{i}", "github_list_dir", {"path": "."}, "ok")]]
        result = compact_messages(messages, overhead=OVERHEAD, budget=12_000)
        assert result.under_budget
        bash = messages[2]["content"][0]
        assert bash["content"] != hostile and "github_bash" in bash["content"] and "cat README.md" in bash["content"]
        assert bash[compaction.COMPACTED_KEY] is True

    def test_old_reasoning_is_cut_when_the_old_results_are_not_enough(self):
        messages = [copy.deepcopy(BRIEF)]
        for i in range(1, 8):
            messages += turn(f"t{i}", "github_read", {"file_path": f"f{i}.py"}, "ok", text="r" * 20_000)
        original = copy.deepcopy(messages)
        result = compact_messages(messages, overhead=OVERHEAD, budget=30_000)
        assert result.under_budget and result.shortened == 4
        for index in (1, 3, 5, 7):
            text = messages[index]["content"][0]["text"]
            assert text.startswith("r" * compaction.KEPT_REASONING_CHARS) and text.endswith("save context]")
            assert messages[index]["tool_uses"] == original[index]["tool_uses"]
        assert messages[-6:] == original[-6:]
        assert_every_tool_use_has_its_result(messages)

    def test_recent_results_are_stubbed_last_and_the_last_turn_never(self):
        messages = [copy.deepcopy(BRIEF)]
        for i in range(1, 4):
            messages += turn(f"t{i}", "github_list_dir", {"path": "."}, "ok")
        for i in range(4, 7):
            messages += turn(f"t{i}", "github_read", {"file_path": f"f{i}.py"}, "x" * 30_000)
        original = copy.deepcopy(messages)
        result = compact_messages(messages, overhead=OVERHEAD, budget=25_000)
        assert result.under_budget
        assert messages[:7] == original[:7]
        assert [messages[i]["content"][0]["content"].startswith(STUB_PREFIX) for i in (8, 10)] == [True, True]
        assert messages[-2:] == original[-2:]
        assert_every_tool_use_has_its_result(messages)


def turn(call_id, name, args, result, text="step"):
    """One turn: the assistant's call and the tool result that answers it."""
    return [{"role": "assistant", "content": [{"type": "text", "text": text}],
             "tool_uses": [{"id": call_id, "name": name, "input": args}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": call_id, "content": result}]}]


class TestTheWindowOfTheModelInUse:
    def test_the_model_s_profile_gives_the_window(self):
        llm = SimpleNamespace(profile={"max_input_tokens": 1_000_000})
        assert context_window_of(llm) == 1_000_000

    def test_a_set_window_wins(self):
        llm = SimpleNamespace(profile={"max_input_tokens": 1_000_000})
        assert context_window_of(llm, 64_000) == 64_000

    @pytest.mark.parametrize("llm", [object(), SimpleNamespace(profile=None), SimpleNamespace(profile={}),
                                     SimpleNamespace(profile={"max_input_tokens": True}),
                                     SimpleNamespace(profile={"max_input_tokens": "200000"})])
    def test_an_unknown_window_is_the_fallback_not_200k(self, llm):
        assert context_window_of(llm) == FALLBACK_CONTEXT_WINDOW

    def test_a_langchain_model_s_profile_is_read(self):
        anthropic = pytest.importorskip("langchain_anthropic")
        llm = anthropic.ChatAnthropic(model="claude-sonnet-4-5", api_key="placeholder")
        profile = getattr(llm, "profile", None) or {}
        if not profile.get("max_input_tokens"):
            pytest.skip("this langchain-anthropic ships no profile for the model")
        assert context_window_of(llm) == profile["max_input_tokens"]
        assert reply_tokens_of(llm) == (llm.max_tokens or 0)

    def test_the_budget_leaves_room_for_the_reply(self):
        assert budget_tokens(200_000, 0.80, 16_384) == 160_000
        assert budget_tokens(20_000, 0.80, 16_384) == 3_616


class BigReads(Session):
    """A session whose model reads one huge file per turn, then stops; records what each call sends."""

    def __init__(self, turns, **kwargs):
        super().__init__(["big"] * turns + ["done"], tools={"fake_big": self.big_read}, **kwargs)
        self.sent_tokens = []
        self.sent = []

    @staticmethod
    async def big_read(state):
        return "r" * 50_000

    async def _call_llm(self, system, messages):
        self.sent_tokens.append(conversation_tokens(messages, overhead_chars(system, CODEFIX_TOOLS)))
        self.sent.append(copy.deepcopy(messages))
        return await super()._call_llm(system, messages)


def test_the_loop_compacts_to_the_window_of_the_model_in_use_before_every_call():
    session = BigReads(30, settings={"tool_output_max_chars": 5_000})

    async def model():
        return SimpleNamespace(profile={"max_input_tokens": 20_000}, max_tokens=1_000)

    with session.patched():
        session.orch._init_llm = model
        asyncio.run(session.orch.run("rem-1"))
    budget = budget_tokens(20_000, session.orch.context_compact_threshold, 1_000)
    assert len(session.sent_tokens) == 31
    assert max(session.sent_tokens) <= budget
    last = session.sent[-1]
    assert_every_tool_use_has_its_result(last)
    assert last[-1]["content"][0]["content"] == "r" * 5_000 + "\n\n[OUTPUT TRUNCATED — 5000 of 50000 chars]"
    assert last[2]["content"][0]["content"].startswith(STUB_PREFIX)
    assert session.releases()[-1]["status"] == "no_fix"


def test_one_cap_on_tool_output_and_it_is_the_setting():
    session = BigReads(1, settings={"tool_output_max_chars": 1_234}).run()
    (result,) = session.sent[-1][-1]["content"]
    assert result["content"].startswith("r" * 1_234 + "\n\n[OUTPUT TRUNCATED — 1234 of 50000 chars]")
    assert not hasattr(session.orch, "max_output_chars")


def test_no_model_call_is_made_to_compact():
    """Compaction is mechanical: a summarising call would be a new model call site."""
    source = open(compaction.__file__, encoding="utf-8").read()
    for forbidden in ("ainvoke", ".invoke(", "retry_llm_call", "setup_llm", "bind_tools", "import langchain"):
        assert forbidden not in source
    assert module.compact_messages is compaction.compact_messages
