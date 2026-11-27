"""Every ending of a CodeFix run stores its review history in the webapp's shape (CypherFix bug 8).

The run stored `[b.model_dump() for b in diff_blocks]`, a flat list with
snake_case keys, while the webapp reads `Remediation.fileChanges` as files that
hold blocks (`{filePath, language, blocks: [{id, oldCode, newCode, status}]}`),
and it wrote it only on some endings. After a reload nobody could see what had
been proposed, accepted or rejected. `serialize_file_changes` writes that shape,
and every ending of a run that reached the review loop carries it.

The model, the git side and the webapp are fakes (codefix_fakes.py); the loop,
`_finalize`, `_write_ending` and the release request are the real ones.

Run: ./agentic/run_tests.sh tests/test_codefix_review_history.py
"""
import asyncio
import contextlib
import json
import os
import sys
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from codefix_fakes import FakeRepo, Session, fake_edit, module  # noqa: E402
from cypherfix_codefix.file_changes import (  # noqa: E402
    MAX_BLOCK_CODE_CHARS, MAX_HISTORY_BLOCKS, MAX_HISTORY_CHARS, serialize_file_changes,
)
from cypherfix_codefix.state import DiffBlock  # noqa: E402
from decision_check import DecisionCheck  # noqa: E402

FILE_KEYS = {"filePath", "language", "blocks"}
FILE_OPTIONAL = {"omittedBlocks"}
BLOCK_REQUIRED = {"id", "oldCode", "newCode", "status"}
BLOCK_KEYS = BLOCK_REQUIRED | {"description", "startLine", "endLine"}


def block(block_id, path="app.py", status="accepted", old="a", new="b", start=1, end=1, description=""):
    return DiffBlock(block_id=block_id, file_path=path, language="python", old_code=old, new_code=new,
                     context_before="ctx", context_after="ctx", start_line=start, end_line=end,
                     description=description, status=status)


def assert_webapp_shape(file_changes):
    """Exactly `Remediation['fileChanges']` in webapp/src/lib/cypherfix-types.ts."""
    assert isinstance(file_changes, list)
    json.dumps(file_changes)
    for file in file_changes:
        assert FILE_KEYS <= set(file) <= FILE_KEYS | FILE_OPTIONAL, set(file)
        assert isinstance(file["filePath"], str) and isinstance(file["language"], str)
        omitted = file.get("omittedBlocks", 0)
        assert isinstance(omitted, int) and omitted >= 0 and ("omittedBlocks" not in file or omitted > 0)
        assert file["blocks"] or omitted, "a file is listed only for a block it holds or lost"
        for entry in file["blocks"]:
            assert BLOCK_REQUIRED <= set(entry) <= BLOCK_KEYS, set(entry)
            assert entry["status"] in ("pending", "accepted", "rejected")
            assert all(isinstance(entry[k], str) for k in ("id", "oldCode", "newCode"))
            assert all(isinstance(entry[k], int) for k in ("startLine", "endLine") if k in entry)


def history(ending):
    """(file, block id, status) of each stored block, in order."""
    return [(f["filePath"], b["id"], b["status"]) for f in ending["fileChanges"] for b in f["blocks"]]


class TestSerializer:
    def test_blocks_are_grouped_by_file_in_the_order_the_run_touched_them(self):
        out = serialize_file_changes([
            block("b1", "app.py", "accepted", old="q = f'{x}'", new="q = ?", start=10, end=10,
                  description="parameterise the query"),
            block("b2", "lib/db.py", "rejected", start=3, end=4),
            block("b3", "app.py", "pending", start=20, end=21),
        ])
        assert out == [
            {"filePath": "app.py", "language": "python", "blocks": [
                {"id": "b1", "oldCode": "q = f'{x}'", "newCode": "q = ?", "status": "accepted",
                 "description": "parameterise the query", "startLine": 10, "endLine": 10},
                {"id": "b3", "oldCode": "a", "newCode": "b", "status": "pending",
                 "description": "", "startLine": 20, "endLine": 21},
            ]},
            {"filePath": "lib/db.py", "language": "python", "blocks": [
                {"id": "b2", "oldCode": "a", "newCode": "b", "status": "rejected",
                 "description": "", "startLine": 3, "endLine": 4},
            ]},
        ]
        assert_webapp_shape(out)

    def test_each_side_of_a_block_is_capped(self):
        whole_file = "x" * (MAX_BLOCK_CODE_CHARS + 2500)
        (file,) = serialize_file_changes([block("b1", old=whole_file, new="short")])
        (entry,) = file["blocks"]
        assert entry["oldCode"].startswith("x" * MAX_BLOCK_CODE_CHARS)
        assert entry["oldCode"].endswith("[2,500 more characters not kept]")
        assert len(entry["oldCode"]) < MAX_BLOCK_CODE_CHARS + 100
        assert entry["newCode"] == "short"

    def test_an_unknown_status_reads_as_nobody_decided(self):
        dumped = block("b1").model_dump()
        dumped["status"] = "approved-ish"
        assert serialize_file_changes([dumped])[0]["blocks"][0]["status"] == "pending"

    def test_the_old_flat_dump_serializes_like_the_blocks_it_came_from(self):
        blocks = [block("b1"), block("b2", "lib/db.py", "rejected")]
        assert serialize_file_changes([b.model_dump() for b in blocks]) == serialize_file_changes(blocks)

    def test_no_blocks_is_an_empty_history(self):
        assert serialize_file_changes([]) == []


class TestTheHistoryIsBounded:
    def test_past_the_block_cap_the_accepted_and_newest_blocks_are_kept(self):
        blocks = [block(f"r{i}", "lib/db.py", "rejected") for i in range(MAX_HISTORY_BLOCKS)]
        blocks += [block(f"a{i}", "app.py", "accepted") for i in range(30)]
        blocks += [block(f"p{i}", "app.py", "pending") for i in range(20)]
        out = serialize_file_changes(blocks)
        assert_webapp_shape(out)
        kept = [b["id"] for f in out for b in f["blocks"]]
        assert len(kept) == MAX_HISTORY_BLOCKS
        assert {f"a{i}" for i in range(30)} | {f"p{i}" for i in range(20)} <= set(kept)
        rejected_kept = [k for k in kept if k.startswith("r")]
        assert rejected_kept == [f"r{i}" for i in range(50, MAX_HISTORY_BLOCKS)], "the newest rejected blocks stay"
        db, app = out
        assert (db["filePath"], db["omittedBlocks"]) == ("lib/db.py", 50)
        assert "omittedBlocks" not in app
        assert sum(len(f["blocks"]) + f.get("omittedBlocks", 0) for f in out) == len(blocks)

    def test_past_the_size_cap_the_history_stays_within_it(self):
        big = "x" * MAX_BLOCK_CODE_CHARS
        blocks = [block(f"b{i}", f"src/f{i % 7}.py", "rejected" if i % 4 else "accepted", old=big, new=big)
                  for i in range(150)]
        out = serialize_file_changes(blocks)
        assert_webapp_shape(out)
        assert len(json.dumps(out, ensure_ascii=False)) <= MAX_HISTORY_CHARS + 2_000
        kept = {b["id"] for f in out for b in f["blocks"]}
        assert 0 < len(kept) < 150
        assert {f"b{i}" for i in range(150) if i % 4 == 0} <= kept, "every accepted block fits first"
        assert sum(len(f["blocks"]) + f.get("omittedBlocks", 0) for f in out) == 150

    def test_a_file_that_lost_every_block_is_still_listed_with_its_count(self):
        blocks = [block(f"r{i}", "old.py", "rejected") for i in range(5)]
        blocks += [block(f"a{i}", "app.py", "accepted") for i in range(MAX_HISTORY_BLOCKS)]
        out = serialize_file_changes(blocks)
        assert out[0] == {"filePath": "old.py", "language": "python", "blocks": [], "omittedBlocks": 5}
        assert_webapp_shape(out)


async def rejected_edit(state):
    """A change a person rejected: shown, never committable."""
    state.diff_blocks.append(block(f"b{len(state.diff_blocks) + 1}", "lib/db.py", "rejected", start=7, end=7))
    state.files_modified.add("lib/db.py")
    return "Edit REJECTED by user."


class PushFails(FakeRepo):
    def push(self, branch):
        raise RuntimeError("remote rejected the push")


def stopped_mid_tool():
    """A person's stop lands while a tool runs, after one accepted change."""
    started = {}

    async def edit_then_hang(state):
        await fake_edit(state)
        started["event"].set()
        await asyncio.Event().wait()

    session = Session(["hang"], tools={"fake_hang": edit_then_hang})

    async def run_and_stop():
        started["event"] = asyncio.Event()
        task = asyncio.create_task(session.orch.run("rem-1"))
        await started["event"].wait()
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    with session.patched():
        asyncio.run(run_and_stop())
    return session


def stopped_after_the_pr():
    """A stop that lands once the PR is open: the ending records the PR."""
    reached = {}
    session = Session(["edit", "done"])

    class StopsAtThePr(type(session.callback)):
        async def on_pr_created(self, pr_data):
            reached["event"].set()
            await asyncio.Event().wait()

    session.callback = session.orch.callback = StopsAtThePr()

    async def run_and_stop():
        reached["event"] = asyncio.Event()
        task = asyncio.create_task(session.orch.run("rem-1"))
        await reached["event"].wait()
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        await session.orch.cleanup()

    with session.patched():
        asyncio.run(run_and_stop())
    return session


def push_refused():
    session = Session(["edit", "done"])
    refused = mock.AsyncMock(return_value=DecisionCheck(False, "permission_required", "codefix:run"))
    with session.patched(), mock.patch.object(module, "authorize_decision", refused):
        asyncio.run(session.orch.run("rem-1"))
    return session


def claim_lost():
    async def edit_then_lose_the_claim(state):
        await fake_edit(state)
        session.orch.claim_lost = True
        return "edited app.py"

    session = Session(["lose"], tools={"fake_lose": edit_then_lose_the_claim})
    return session.run()


#: Each way a run that reached the review loop can end: (status, notes start, history).
ENDINGS = {
    "pr_created": (lambda: Session(["edit", "done"]).run(),
                   "pr_created", None, [("app.py", "b1", "accepted")]),
    "no_fix": (lambda: Session(["rejected", "done"], tools={"fake_rejected": rejected_edit}).run(),
               "no_fix", None, [("lib/db.py", "b1", "rejected")]),
    "llm_error": (lambda: Session(["edit", "fail"]).run(),
                  "pending", module.UNFINISHED_NOTES["llm_error"], [("app.py", "b1", "accepted")]),
    "max_iterations": (lambda: Session(["edit", "rejected"], max_iterations=2,
                                       tools={"fake_rejected": rejected_edit}).run(),
                       "pending", "Nothing was pushed: the run reached its limit of 2 iterations",
                       [("app.py", "b1", "accepted"), ("lib/db.py", "b2", "rejected")]),
    "claim_lost": (claim_lost, "pending", module.UNFINISHED_NOTES["claim_lost"], [("app.py", "b1", "accepted")]),
    "stopped": (stopped_mid_tool, "pending", module.UNFINISHED_NOTES["stopped"], [("app.py", "b1", "accepted")]),
    "stopped_after_the_pr": (stopped_after_the_pr, "pr_created", None, [("app.py", "b1", "accepted")]),
    "push_refused": (push_refused, "pending", "The fix was not pushed", [("app.py", "b1", "accepted")]),
    "push_failed": (lambda: Session(["edit", "done"], repo_class=PushFails).run(),
                    "pending", "Push/PR failed: remote rejected the push", [("app.py", "b1", "accepted")]),
}


@pytest.mark.parametrize("name", sorted(ENDINGS))
def test_every_ending_stores_the_review_history_in_the_webapp_shape(name):
    run, status, notes, expected = ENDINGS[name]
    session = run()
    (ending,) = session.releases()
    assert ending["status"] == status
    if notes:
        assert ending["agentNotes"].startswith(notes)
    assert_webapp_shape(ending["fileChanges"])
    assert history(ending) == expected


def test_the_history_keeps_each_block_s_code_and_lines():
    session = Session(["edit", "done"]).run()
    (ending,) = session.releases()
    assert ending["fileChanges"] == [{"filePath": "app.py", "language": "python", "blocks": [
        {"id": "b1", "oldCode": "a", "newCode": "b", "status": "accepted",
         "description": "parameterise the query", "startLine": 1, "endLine": 1}]}]


def test_a_run_that_proposed_nothing_stores_an_empty_history():
    """The last run is the item's history: an older run's blocks must not read as this one's."""
    session = Session(["read", "done"]).run()
    (ending,) = session.releases()
    assert ending["status"] == "no_fix"
    assert ending["fileChanges"] == []


def test_a_run_refused_before_the_loop_leaves_the_last_history_in_place():
    """No repository set: nothing was proposed, so the stored history of the last run stays."""
    session = Session(["edit", "done"], settings={"github_repo": ""}).run()
    (ending,) = session.releases()
    assert ending == {"status": "pending", "sessionId": "codefix-1", "projectId": "p1"}
    assert session.model_calls == []
