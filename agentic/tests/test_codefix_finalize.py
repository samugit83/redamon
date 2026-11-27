"""A CodeFix run opens a pull request only when it finished (CypherFix bug 3).

After the third failed model call the loop gave up, and at its iteration limit it
simply ran out; either way `_finalize` committed, pushed and opened a `fix: ...`
PR from whatever had been accepted, with nothing saying the run had not finished.
The loop now records why it ended, and only `finished` (the model stopped calling
tools) pushes. Any other end commits, pushes and opens nothing, gives the item
back as pending with the reason and what was left out in its notes, and keeps
every block on the item for a person.

The model, the git side and the webapp are fakes (codefix_fakes.py); the loop,
`_finalize` and the release request are the real ones.

Run: ./agentic/run_tests.sh tests/test_codefix_finalize.py
"""
import asyncio
import contextlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from codefix_fakes import TITLE, Callback, Session, fake_edit, module  # noqa: E402


def block_ids(ending):
    """The ids of the blocks an ending stored, across its files (the webapp's fileChanges shape)."""
    return [block["id"] for file in ending["fileChanges"] for block in file["blocks"]]


def assert_nothing_shipped(session):
    repo = session.repo
    assert repo is not None, "the run never reached the clone"
    assert (repo.commits, repo.pushes, repo.prs) == ([], [], [])
    assert "on_pr_created" not in [name for name, _a, _k in session.callback.events]


def the_ending(session):
    (ending,) = session.releases()
    return ending


class TestARunThatDidNotFinish:
    def test_three_model_errors_commit_push_and_open_nothing(self):
        session = Session(["fail"]).run()
        assert session.model_calls == ["fail"] * 3
        assert_nothing_shipped(session)
        ending = the_ending(session)
        assert ending["status"] == "pending"
        assert ending["agentNotes"] == module.UNFINISHED_NOTES["llm_error"]
        assert session.callback.error_codes() == ["llm_error"]
        assert session.callback.completed() == ["incomplete"]

    def test_an_accepted_change_then_a_failing_model_ships_nothing_and_keeps_the_change(self):
        # Before: the accepted edit went out as a `fix: ...` PR.
        session = Session(["edit", "fail"]).run()
        assert session.model_calls == ["edit", "fail", "fail"]
        assert_nothing_shipped(session)
        ending = the_ending(session)
        assert ending["status"] == "pending"
        assert ending["agentNotes"].startswith(module.UNFINISHED_NOTES["llm_error"])
        assert "Changes to 1 file(s) were left out" in ending["agentNotes"]
        assert block_ids(ending) == ["b1"]
        assert ending["fileChanges"][0]["blocks"][0]["status"] == "accepted"
        assert session.state.status == "incomplete"

    def test_one_hundred_iterations_commit_push_and_open_nothing(self):
        session = Session(["edit"], max_iterations=100).run()
        assert len(session.model_calls) == 100
        assert_nothing_shipped(session)
        ending = the_ending(session)
        assert ending["status"] == "pending"
        assert ending["agentNotes"].startswith(
            "Nothing was pushed: the run reached its limit of 100 iterations before it finished.")
        assert "Changes to 1 file(s) were left out" in ending["agentNotes"]
        assert len(block_ids(ending)) == 100
        assert session.callback.error_codes() == ["iteration_limit"]
        assert session.callback.completed() == ["incomplete"]

    def test_a_stopped_run_ships_nothing_and_gives_the_item_back(self):
        """A person's stop cancels the run mid-tool; the release keeps what it proposed."""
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
        assert_nothing_shipped(session)
        ending = the_ending(session)
        assert ending["status"] == "pending"
        assert ending["agentNotes"].startswith(module.UNFINISHED_NOTES["stopped"])
        assert block_ids(ending) == ["b1"]


class TestARunThatFinished:
    def test_a_clean_finish_opens_one_pr(self):
        session = Session(["edit", "done"]).run()
        repo = session.repo
        assert repo.commits == [f"fix: {TITLE}"]
        assert repo.pushes == ["cypherfix/rem-1"]
        assert repo.prs == [f"fix: {TITLE}"]
        ending = the_ending(session)
        assert ending["status"] == "pr_created"
        assert ending["prUrl"] == "https://example.test/acme/app/pull/1"
        assert block_ids(ending) == ["b1"]
        assert session.callback.completed() == ["pr_created"]
        assert session.state.status == "completed"

    def test_a_finish_with_no_change_opens_nothing_and_says_no_fix(self):
        session = Session(["read", "done"]).run()
        assert_nothing_shipped(session)
        assert the_ending(session)["status"] == "no_fix"
        assert session.callback.completed() == ["no_fix"]


class TestAStopAfterThePush:
    """A stop that lands once GitHub has the work must not say "Nothing was pushed"."""

    @staticmethod
    def stopped_at_the_pr(how):
        reached = {}

        class StopsAtThePr(Callback):
            async def on_pr_created(self, pr_data):
                self.events.append(("on_pr_created", (pr_data,), {}))
                reached["event"].set()
                await asyncio.Event().wait()

        session = Session(["edit", "done"])
        session.callback = session.orch.callback = StopsAtThePr()

        async def run_and_stop():
            reached["event"] = asyncio.Event()
            task = asyncio.create_task(session.orch.run("rem-1"))
            await reached["event"].wait()
            task.cancel()
            if how == "disconnect":
                # The socket's teardown: cancel, then clean up at once without waiting.
                await session.orch.cleanup()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            if how == "stop":
                await session.orch.cleanup()

        with session.patched():
            asyncio.run(run_and_stop())
        return session

    @pytest.mark.parametrize("how", ["stop", "disconnect"])
    def test_a_stop_after_the_pr_was_opened_records_the_pr(self, how):
        session = self.stopped_at_the_pr(how)
        assert session.repo.prs == [f"fix: {TITLE}"]
        ending = the_ending(session)
        assert ending["status"] == "pr_created"
        assert ending["prUrl"] == "https://example.test/acme/app/pull/1"
        assert ending["fixBranch"] == "cypherfix/rem-1"
        assert "Nothing was pushed" not in str(ending)
        assert session.state.status == "completed"

    def test_a_stop_after_the_push_before_the_pr_names_the_pushed_branch(self):
        # No await lies between the push and the PR today; the ending still tells it right.
        session = Session(["edit"])
        orch = session.orch
        orch._claimed = True
        orch._pushed_branch = "cypherfix/rem-1"
        asyncio.run(fake_edit(session.state))
        with session.patched():
            asyncio.run(orch._release_unfinished("rem-1", "stopped"))
        ending = the_ending(session)
        assert ending["status"] == "pending"
        assert ending["fixBranch"] == "cypherfix/rem-1"
        assert "pushed branch cypherfix/rem-1" in ending["agentNotes"]
        assert "Nothing was pushed" not in ending["agentNotes"]
        assert block_ids(ending) == ["b1"]


def test_finalize_has_no_default_end_reason():
    """A call that forgets why the run ended must not be read as `finished`, which pushes."""
    import inspect
    parameter = inspect.signature(module.CodeFixOrchestrator._finalize).parameters["end_reason"]
    assert parameter.default is inspect.Parameter.empty
