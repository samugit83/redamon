"""A CodeFix run outlives its tab (CypherFix bug 7).

Before, the socket owned the run: closing the tab cancelled it, the item went
back to pending and every block nobody had reviewed yet was lost. Now:

- the agent owns the run (cypherfix_codefix/runs.py); a disconnect detaches the
  tab and the run goes on, its heartbeat still keeping the claim;
- a tab that comes back (the same person, on a fresh ticket) re-attaches and is
  replayed the phase, the blocks with their current status and the review that
  waits; the claim stays the starting session's;
- a block waiting for review with no tab open pauses the run instead of being
  rejected, up to the idle deadline; then the run ends unfinished and pushes
  nothing;
- only the person who started a run follows, decides or stops it, and a loss of
  access (close_sockets) stops the person's runs even with no tab open;
- the ending is written even when a stop lands during its write (resent when it
  got no answer), and cleanup never removes a worktree a stopped clone still
  writes.

Run: ./agentic/run_tests.sh tests/test_codefix_detached_run.py
"""
import asyncio
import contextlib
import itertools
import json
import os
import sys
import threading
import time
import types
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from codefix_fakes import TITLE, Callback, FakeRepo, Session, module  # noqa: E402
from cypherfix_codefix import runs  # noqa: E402
from cypherfix_codefix import websocket_handler as handler  # noqa: E402
from cypherfix_codefix.state import CodeFixState, DiffBlock  # noqa: E402
from cypherfix_codefix.tools.review_gate import propose_change  # noqa: E402

#: The ticket of the person who starts the runs: a collaborator on the owner's project.
PERSON = {"sub": "u-actor", "ten": "u-owner", "pid": "p1"}
TICKETS = {}
_ticket_ids = itertools.count(1)


@pytest.fixture(autouse=True)
def fresh_registry():
    runs._RUNS.clear()
    yield
    runs._RUNS.clear()


class Tab:
    """One browser tab on /ws/cypherfix-codefix, fed one frame at a time."""

    def __init__(self, sid="codefix-1", **claims):
        self.ticket = f"ticket-{next(_ticket_ids)}"
        TICKETS[self.ticket] = {**PERSON, "sid": sid, **claims}
        self.headers = {"origin": "http://example.test", "host": "example.test"}
        self.query_params = {"ticket": self.ticket}
        self.frames = asyncio.Queue()
        self.sent = []
        self.task = None

    def open(self):
        self.task = asyncio.create_task(handler.handle_codefix_websocket(self))
        return self

    def send(self, msg_type, **payload):
        self.frames.put_nowait({"type": msg_type, "payload": payload})

    async def close(self):
        self.frames.put_nowait(None)
        await self.task

    async def accept(self):
        pass

    async def receive_text(self):
        from fastapi import WebSocketDisconnect
        frame = await self.frames.get()
        if frame is None:
            raise WebSocketDisconnect()
        return json.dumps(frame)

    async def send_json(self, data):
        self.sent.append(data)

    def of(self, msg_type):
        return [m.get("payload") for m in self.sent if m["type"] == msg_type]

    def phases(self):
        return [p["phase"] for p in self.of("codefix_phase")]

    def codes(self):
        return [p.get("code") for p in self.of("error")]


@contextlib.contextmanager
def the_agent(session):
    """The socket handler with its ticket gate and socket registry faked, building
    each run's orchestrator from `session` (its webapp, repository and model)."""
    import ws_ticket
    registry = types.SimpleNamespace(add=lambda *a, **k: None, remove=lambda *a, **k: None)
    # fake_propose stands in for github_edit, which runs alone and waits for its review.
    sequential = module.SEQUENTIAL_TOOLS | {"fake_propose"}
    with session.patched(), \
            mock.patch.object(module, "SEQUENTIAL_TOOLS", sequential), \
            mock.patch.dict(sys.modules, {"websocket_api": types.SimpleNamespace(PROXIED_SOCKETS=registry)}), \
            mock.patch.object(ws_ticket, "authorize_ws",
                              lambda _origin, _host, ticket, _allowed, aud: (True, TICKETS[ticket], "")), \
            mock.patch.object(handler, "CodeFixOrchestrator", session.orchestrator_class()):
        yield


async def until(condition, timeout=5.0):
    """Yield to the loop until `condition()` holds. asyncio.sleep is the session's
    no-op mock, so this yields with a bare future."""
    loop = asyncio.get_running_loop()
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for the run")
        step = loop.create_future()
        loop.call_soon(step.set_result, None)
        await step


async def steps(count):
    """Let the loop run `count` steps (asyncio.sleep is mocked)."""
    loop = asyncio.get_running_loop()
    for _ in range(count):
        step = loop.create_future()
        loop.call_soon(step.set_result, None)
        await step


def pending_block(block_id="b1"):
    return DiffBlock(block_id=block_id, file_path="app.py", language="python", old_code="a", new_code="b",
                     context_before="", context_after="", start_line=1, end_line=1,
                     description="parameterise the query")


def proposing(target, gate=None):
    """A github_edit that holds its change for review, as the real one does with approval on."""
    async def propose(state):
        if gate is not None:
            await gate.wait()
        state.repo_path = target.parent  # the gate writes inside the checkout only
        await propose_change(state, "app.py", target, "a", "b", pending_block(f"b{len(state.diff_blocks) + 1}"))
        return "edited app.py"
    return propose


class TestTheRunOutlivesTheTab:
    def test_a_disconnect_mid_run_leaves_the_run_going_and_its_heartbeat_beating(self):
        gate = {}
        beats = []

        async def hold(state):
            gate["held"].set()
            await gate["release"].wait()
            return "read app.py"

        async def heartbeat():
            beats.append(gate.get("tab_closed", False))
            return 200

        session = Session(["hold", "edit", "done"], tools={"fake_hold": hold})
        session.webapp.answers["PATCH"] = heartbeat

        async def scenario():
            gate.update(held=asyncio.Event(), release=asyncio.Event())
            tab = Tab().open()
            tab.send("init")
            tab.send("start_fix", remediation_id="rem-1")
            await gate["held"].wait()
            await tab.close()
            gate["tab_closed"] = True
            run = runs.get_run("p1", "rem-1")
            assert run.live, "closing the tab ended the run"
            assert run.sockets == []
            await until(lambda: beats.count(True) >= 2)
            gate["release"].set()
            await run.closed.wait()
            return run

        with the_agent(session), mock.patch.object(module, "CLAIM_HEARTBEAT_SECONDS", 0.01):
            run = asyncio.run(scenario())
        assert session.model_calls == ["hold", "edit", "done"]
        # It finished with nobody connected, and finished means a PR.
        assert session.repo.prs == [f"fix: {TITLE}"]
        (ending,) = session.releases()
        assert (ending["status"], ending["sessionId"]) == ("pr_created", "codefix-1")
        assert ("codefix_complete", {"remediation_id": "rem-1", "status": "pr_created",
                                     "pr_url": "https://example.test/acme/app/pull/1"}) in \
               [(t, p) for _s, t, p, _z in run.history]

    def test_a_reconnect_gets_the_phase_the_blocks_and_the_pending_review_back(self, tmp_path):
        target = tmp_path / "app.py"
        target.write_text("a")
        session = Session(["propose", "done"], tools={"fake_propose": proposing(target)},
                          settings={"require_approval": True})

        async def scenario():
            first = Tab(sid="codefix-1").open()
            first.send("init")
            first.send("start_fix", remediation_id="rem-1")
            await until(lambda: "awaiting_approval" in first.phases())
            await first.close()
            run = runs.get_run("p1", "rem-1")
            assert run.live and run.orchestrator.approval_future is not None
            assert run.state.diff_blocks[0].status == "pending", "the block was decided with nobody there"

            second = Tab(sid="codefix-2").open()
            second.send("init")
            second.send("attach", remediation_id="rem-1")
            await until(lambda: second.of("attached"))
            replay = list(second.sent)
            second.send("block_decision", block_id="b1", decision="accept")
            await run.closed.wait()
            await second.close()
            return first, second, replay

        with the_agent(session):
            first, second, replay = asyncio.run(scenario())

        assert [m["type"] for m in replay[:2]] == ["connected", "attached"]
        assert replay[1]["payload"] == {"remediation_id": "rem-1", "running": True, "trimmed": 0}
        # The second tab is replayed exactly what the first was sent, in order.
        assert replay[2:] == first.sent[1:]
        (block,) = [m["payload"] for m in replay if m["type"] == "diff_block"]
        assert (block["block_id"], block["status"]) == ("b1", "pending")
        assert [p["phase"] for m in replay if m["type"] == "codefix_phase" for p in [m["payload"]]][-1] \
            == "awaiting_approval"
        # The decision from the tab that came back is the one the run acted on.
        assert {"block_id": "b1", "status": "accepted"} in second.of("block_status")
        assert session.repo.prs == [f"fix: {TITLE}"]
        assert second.of("codefix_complete")[-1]["status"] == "pr_created"
        # The claim stays the starting session's: the ending is written as it.
        (ending,) = session.releases()
        assert (ending["status"], ending["sessionId"]) == ("pr_created", "codefix-1")

    def test_a_review_left_with_nobody_connected_past_the_deadline_ends_the_run_without_a_pr(self, tmp_path):
        target = tmp_path / "app.py"
        target.write_text("a")
        gate = {}

        async def propose_once_the_tab_left(state):
            return await proposing(target, gate["tab_closed"])(state)

        session = Session(["edit", "propose", "done"], tools={"fake_propose": propose_once_the_tab_left},
                          settings={"require_approval": True})

        async def scenario():
            gate["tab_closed"] = asyncio.Event()
            tab = Tab().open()
            tab.send("init")
            tab.send("start_fix", remediation_id="rem-1")
            await until(lambda: session.model_calls == ["edit", "propose"])
            await tab.close()
            gate["tab_closed"].set()
            run = runs.get_run("p1", "rem-1")
            await run.closed.wait()

            # A tab that comes back afterwards still sees how it ended.
            late = Tab(sid="codefix-3").open()
            late.send("init")
            late.send("attach", remediation_id="rem-1")
            await until(lambda: late.of("codefix_complete"))
            await late.close()
            return late

        with the_agent(session), mock.patch.object(module, "IDLE_DEADLINE_SECONDS", 0):
            late = asyncio.run(scenario())

        assert session.model_calls == ["edit", "propose"], "the run went on past the deadline"
        repo = session.repo
        assert (repo.commits, repo.pushes, repo.prs) == ([], [], []), "a run that did not finish shipped"
        (ending,) = session.releases()
        assert ending["status"] == "pending"
        assert ending["agentNotes"].startswith(module.UNFINISHED_NOTES["idle"].format(idle_minutes=0))
        assert "Changes to 1 file(s) were left out" in ending["agentNotes"]
        # The accepted block and the one nobody reviewed are both kept (bug 8).
        statuses = {b["id"]: b["status"] for f in ending["fileChanges"] for b in f["blocks"]}
        assert statuses == {"b1": "accepted", "b2": "pending"}
        assert late.of("attached")[0]["running"] is False
        assert "idle_timeout" in late.codes()
        assert late.of("codefix_complete")[-1]["status"] == "incomplete"

    def test_stop_from_a_tab_that_came_back_ends_the_run_at_once_for_every_tab(self):
        gate = {}

        async def hold(state):
            gate["held"].set()
            await asyncio.Event().wait()

        session = Session(["hold", "done"], tools={"fake_hold": hold})

        async def scenario():
            gate["held"] = asyncio.Event()
            first = Tab(sid="codefix-1").open()
            first.send("init")
            first.send("start_fix", remediation_id="rem-1")
            await gate["held"].wait()
            await first.close()
            watching, stopping = Tab(sid="codefix-2").open(), Tab(sid="codefix-3").open()
            for tab in (watching, stopping):
                tab.send("init")
                tab.send("attach", remediation_id="rem-1")
            await until(lambda: watching.of("attached") and stopping.of("attached"))
            stopping.send("stop")
            await until(lambda: watching.of("stopped") and stopping.of("stopped"))
            await watching.close()
            await stopping.close()
            return runs.get_run("p1", "rem-1")

        with the_agent(session):
            run = asyncio.run(scenario())
        assert run.closed.is_set() and run.cancelled
        assert session.model_calls == ["hold"]
        (ending,) = session.releases()
        assert ending["status"] == "pending"
        assert ending["agentNotes"].startswith(module.UNFINISHED_NOTES["stopped"])
        assert session.repo.pushes == []


class TestWhoFollowsARun:
    @staticmethod
    async def a_run_awaiting_review():
        owner = Tab(sid="codefix-1").open()
        owner.send("init")
        owner.send("start_fix", remediation_id="rem-1")
        await until(lambda: "awaiting_approval" in owner.phases())
        await owner.close()
        return runs.get_run("p1", "rem-1")

    @staticmethod
    def still_waiting(run):
        """Neither a decision nor a stop reached the run: it waits for its person."""
        return (run.live, run.stop_requested, run.orchestrator.approval_future is not None,
                run.state.diff_blocks[0].status)

    @pytest.mark.parametrize("claims", [{"sub": "u-other"}, {"act": "admin-1"}, {"ten": "u-new-owner"}],
                             ids=["another_person", "an_admin_acting_as_the_person", "another_tenant"])
    def test_only_the_person_who_started_a_run_attaches_decides_or_stops_it(self, tmp_path, claims):
        target = tmp_path / "app.py"
        target.write_text("a")
        session = Session(["propose", "done"], tools={"fake_propose": proposing(target)},
                          settings={"require_approval": True})

        async def scenario():
            run = await self.a_run_awaiting_review()
            stranger = Tab(sid="codefix-9", **claims).open()
            stranger.send("init")
            stranger.send("attach", remediation_id="rem-1")
            stranger.send("start_fix", remediation_id="rem-1")
            await until(stranger.codes)
            stranger.send("block_decision", block_id="b1", decision="accept")
            stranger.send("stop")
            await until(lambda: stranger.of("stopped"))
            await stranger.close()
            return stranger, run, self.still_waiting(run)

        with the_agent(session):
            stranger, run, still = asyncio.run(scenario())
        assert stranger.of("not_running") == [{"remediation_id": "rem-1"}]
        assert stranger.of("attached") == []
        assert stranger.codes() == ["claim_held"]
        assert len(session.built) == 1, "a second run was started on the item"
        assert runs._RUNS[("p1", "rem-1")] is run, "the item's run was displaced"
        assert still == (True, False, True, "pending")
        assert not any(t in ("codefix_phase", "diff_block", "thinking") for t in [m["type"] for m in stranger.sent])

    def test_a_ticket_for_another_project_never_reaches_nor_holds_the_items_run(self, tmp_path):
        """The registry is keyed by the ticket's project too. Naming another project's
        item id reaches nothing of its run, and the start it makes is the caller's own,
        refused at the remediation load like any id outside its project: the same
        answer whether that item has a run or not, and the item's run stays its own."""
        target = tmp_path / "app.py"
        target.write_text("a")
        session = Session(["propose", "done"], tools={"fake_propose": proposing(target)},
                          settings={"require_approval": True})

        async def scenario():
            run = await self.a_run_awaiting_review()
            outsider = Tab(sid="codefix-9", pid="p2").open()
            outsider.send("init")
            outsider.send("attach", remediation_id="rem-1")
            outsider.send("start_fix", remediation_id="rem-1")
            await until(outsider.codes)
            outsider.send("block_decision", block_id="b1", decision="accept")
            outsider.send("stop")
            await until(lambda: outsider.of("stopped"))
            await outsider.close()
            theirs = runs.get_run("p2", "rem-1")
            await theirs.closed.wait()

            owner = Tab(sid="codefix-2").open()
            owner.send("init")
            owner.send("attach", remediation_id="rem-1")
            await until(lambda: owner.of("attached"))
            await owner.close()
            return outsider, owner, run, theirs, self.still_waiting(run)

        with the_agent(session):
            outsider, owner, run, theirs, still = asyncio.run(scenario())
        assert outsider.of("not_running") == [{"remediation_id": "rem-1"}]
        # The orchestrator's own refusal of an id outside the ticket's project.
        assert outsider.codes() == ["remediation_not_found"]
        assert theirs is not run and theirs.project_id == "p2"
        assert len(session.webapp.bodies("POST")) == 1, "the outsider's run claimed the item"
        assert runs._RUNS[("p1", "rem-1")] is run
        assert still == (True, False, True, "pending")
        assert owner.of("attached")[0]["running"] is True

    def test_a_stop_while_the_run_is_being_replayed_to_the_tab_stops_the_run(self):
        """A start that found the person's own run replays it to the tab; a Stop sent
        during that replay must reach the run, and the tab must hear the run's own
        `stopped`, not an answer that leaves the run going."""
        gate = {}

        async def hold(state):
            gate["held"].set()
            await asyncio.Event().wait()

        class SlowTab(Tab):
            """A tab whose socket takes its time over each frame of a replay."""

            def __init__(self, **kwargs):
                super().__init__(**kwargs)
                self.slow = asyncio.Event()
                self.blocked = asyncio.Event()

            async def send_json(self, data):
                if data["type"] not in ("connected", "attached") and not self.slow.is_set():
                    self.blocked.set()
                    await self.slow.wait()
                self.sent.append(data)

        session = Session(["hold", "done"], tools={"fake_hold": hold})

        async def scenario():
            gate["held"] = asyncio.Event()
            first = Tab(sid="codefix-1").open()
            first.send("init")
            first.send("start_fix", remediation_id="rem-1")
            await gate["held"].wait()
            await first.close()
            run = runs.get_run("p1", "rem-1")

            second = SlowTab(sid="codefix-2").open()
            second.send("init")
            second.send("start_fix", remediation_id="rem-1")
            await second.blocked.wait()
            second.send("stop")
            await until(lambda: run.stop_requested)
            second.slow.set()
            await run.closed.wait()
            await until(lambda: second.of("stopped"))
            await second.close()
            return run, second

        with the_agent(session):
            run, second = asyncio.run(scenario())
        assert run.cancelled, "the Stop never reached the run"
        assert session.model_calls == ["hold"]
        assert (session.repo.pushes, session.repo.prs) == ([], [])
        (ending,) = session.releases()
        assert ending["status"] == "pending"
        assert ending["agentNotes"].startswith(module.UNFINISHED_NOTES["stopped"])
        # The run's own `stopped` (it carries a payload), reaching a tab now attached to it.
        assert second.of("stopped") == [{}]
        assert second.of("attached")[0]["running"] is True
        assert second.codes() == []

    def test_a_start_by_the_same_person_from_another_tab_attaches_instead_of_starting_again(self):
        gate = {}

        async def hold(state):
            gate["held"].set()
            await gate["release"].wait()
            return "read app.py"

        session = Session(["hold", "done"], tools={"fake_hold": hold})

        async def scenario():
            gate.update(held=asyncio.Event(), release=asyncio.Event())
            first = Tab(sid="codefix-1").open()
            first.send("init")
            first.send("start_fix", remediation_id="rem-1")
            await gate["held"].wait()
            second = Tab(sid="codefix-2").open()
            second.send("init")
            second.send("start_fix", remediation_id="rem-1")
            await until(lambda: second.of("attached"))
            gate["release"].set()
            await until(lambda: first.of("codefix_complete") and second.of("codefix_complete"))
            await first.close()
            await second.close()

        with the_agent(session):
            asyncio.run(scenario())
        assert len(session.built) == 1
        assert len(session.releases()) == 1


class TestAStartWhileTheLastRunTearsDown:
    """A stopped run can take minutes to tear down (the ending's resends, a clone it
    interrupted, its sandbox). A start on the item waits for it, without holding
    up the tab's other frames, and only one start may then take the item."""

    @staticmethod
    def a_session(gate, holds):
        async def hold(state):
            holds.append(state.session_id)
            await asyncio.Event().wait()

        async def teardown(job_id):
            gate["tearing_down"].set()
            await gate["torn_down"].wait()

        session = Session(["hold"], tools={"fake_hold": hold}, sandbox=True)
        return session, mock.patch.object(module.sandbox_client, "teardown", teardown)

    @staticmethod
    async def stopped_and_tearing_down(gate, holds):
        gate.update(tearing_down=asyncio.Event(), torn_down=asyncio.Event())
        first = Tab(sid="codefix-1").open()
        first.send("init")
        first.send("start_fix", remediation_id="rem-1")
        await until(lambda: len(holds) == 1)
        first.send("stop")
        await gate["tearing_down"].wait()
        run = runs.get_run("p1", "rem-1")
        assert not run.live and not run.closed.is_set()
        return first, run

    def test_two_starts_waiting_on_one_teardown_start_exactly_one_run_that_is_registered(self):
        gate, holds = {}, []
        session, slow_teardown = self.a_session(gate, holds)

        async def scenario():
            first, stopped = await self.stopped_and_tearing_down(gate, holds)
            mine, theirs = Tab(sid="codefix-2").open(), Tab(sid="codefix-3", sub="u-other").open()
            for tab in (mine, theirs):
                tab.send("init")
                tab.send("start_fix", remediation_id="rem-1")
            await steps(5)
            # Both starts now wait on the teardown, and the tab still reads its frames.
            mine.send("ping")
            await until(lambda: mine.of("pong"))
            started_while_tearing_down = len(session.built)
            gate["torn_down"].set()
            await until(lambda: len(holds) == 2 and "claim_held" in mine.codes() + theirs.codes())
            run = runs.get_run("p1", "rem-1")
            seen = {
                "started_while_tearing_down": started_while_tearing_down,
                "registered": run is session.built[-1].presence and run is not stopped,
                "counted": runs.open_runs("p1") == [run],
                "stopped": runs.stop_runs(lambda r: True),
            }
            await run.closed.wait()
            seen["loser_codes"] = sorted([mine.codes(), theirs.codes()], key=len)
            for tab in (first, mine, theirs):
                await tab.close()
            return seen

        with the_agent(session), slow_teardown:
            seen = asyncio.run(scenario())
        assert seen["started_while_tearing_down"] == 1, "a start did not wait for the teardown"
        assert len(session.built) == 2, "two runs were started on one item"
        assert seen["registered"] and seen["counted"]
        assert seen["stopped"] == 1, "the run that started cannot be stopped"
        # The start that lost hears what the claim would say; the winner hears nothing of it.
        assert seen["loser_codes"] == [[], ["claim_held"]]

    def test_a_stop_while_a_start_waits_drops_the_start(self):
        gate, holds = {}, []
        session, slow_teardown = self.a_session(gate, holds)

        async def scenario():
            first, _stopped = await self.stopped_and_tearing_down(gate, holds)
            second = Tab(sid="codefix-2").open()
            second.send("init")
            second.send("start_fix", remediation_id="rem-1")
            # A few loop steps: the start's task has run and now waits on the teardown.
            await steps(5)
            second.send("stop")
            await until(lambda: second.of("stopped"))
            gate["torn_down"].set()
            await runs.get_run("p1", "rem-1").closed.wait()
            await first.close()
            await second.close()

        with the_agent(session), slow_teardown:
            asyncio.run(scenario())
        assert len(session.built) == 1
        assert holds == ["codefix-1"]

    def test_start_never_replaces_a_run_not_yet_torn_down(self):
        def a_run():
            state = CodeFixState()
            state.remediation_id, state.project_id = "rem-1", "p1"
            return runs.CodeFixRun(state)

        class Hanging:
            approval_future = None

            async def run(self, _rid):
                await asyncio.Event().wait()

            async def cleanup(self):
                pass

        async def scenario():
            first, second = a_run(), a_run()
            started = (first.start(Hanging()), second.start(Hanging()))
            registered = runs._RUNS[("p1", "rem-1")]
            first.request_stop()
            await first.closed.wait()
            return started, registered is first, second.task, second.start(Hanging())

        started, first_kept, refused_task, after_teardown = asyncio.run(scenario())
        assert started == (True, False)
        assert first_kept and refused_task is None
        assert after_teardown is True


class TestALossOfAccessEndsTheRuns:
    """close_sockets used to end a CodeFix run by closing its socket; a run outlives
    its socket now, so a revoke must reach the runs the person started too."""

    @staticmethod
    def _run(remediation_id, sub, pid, act=None):
        state = CodeFixState()
        state.remediation_id, state.project_id, state.user_id = remediation_id, pid, "u-owner"
        state.actor_user_id, state.real_actor_user_id = sub, act

        class Hanging:
            def __init__(self):
                self.state, self.approval_future = state, None

            async def run(self, _rid):
                await asyncio.Event().wait()

            async def cleanup(self):
                pass

        run = runs.CodeFixRun(state)
        run.start(Hanging())
        return run

    @pytest.mark.parametrize("close, stopped", [
        ({"user_id": "uA", "project_id": "p1"}, {"mine", "acting_as_me"}),
        ({"user_id": "uA"}, {"mine", "mine_elsewhere"}),
        ({"user_id": "uA", "scope": "account"}, {"mine", "mine_elsewhere", "acting_as_me"}),
        ({"project_id": "p1"}, {"mine", "acting_as_me", "theirs"}),
    ], ids=["the_person_on_a_project", "the_person_everywhere", "the_account", "the_project"])
    def test_close_sockets_stops_the_matching_runs_with_no_tab_open(self, close, stopped):
        from websocket_api import ProxiedSocketRegistry, close_sockets

        async def scenario():
            made = {
                "mine": self._run("rem-1", "uA", "p1"),
                "mine_elsewhere": self._run("rem-2", "uA", "p2"),
                "theirs": self._run("rem-3", "uB", "p1"),
                "acting_as_me": self._run("rem-4", "uA", "p1", act="admin-1"),
            }
            out = await close_sockets(None, ProxiedSocketRegistry(), kinds=["cypherfix-codefix"], **close)
            ended = {name for name, run in made.items() if run.stop_requested}
            for name in ended:
                await made[name].closed.wait()
            for run in made.values():
                run.request_stop()
            return out, ended

        out, ended = asyncio.run(scenario())
        assert ended == stopped
        assert out["stopped_runs"] == len(stopped)


class TestTheEndingIsWrittenWhateverStopsTheRun:
    def test_a_stop_during_the_ending_write_lets_it_land_and_sends_no_other_ending(self):
        session = Session(["edit", "done"])
        gate = {}
        landed = []

        async def held_open():
            gate["in_flight"].set()
            await gate["answer"].wait()
            landed.append(True)
            return 200

        session.webapp.answers["DELETE"] = held_open

        async def scenario():
            gate.update(in_flight=asyncio.Event(), answer=asyncio.Event())
            task = asyncio.create_task(session.orch.run("rem-1"))
            await gate["in_flight"].wait()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            gate["answer"].set()
            await session.orch.cleanup()

        with session.patched():
            asyncio.run(scenario())
        assert landed == [True], "the stop cut the ending's write short"
        (ending,) = session.releases()
        assert ending["status"] == "pr_created"

    @pytest.mark.parametrize("no_answer", [503, ConnectionError("webapp unreachable")], ids=["5xx", "unreachable"])
    def test_an_ending_that_got_no_answer_is_sent_again(self, no_answer):
        session = Session(["edit", "done"])
        answers = iter([no_answer, 200])

        async def answer():
            return next(answers)

        session.webapp.answers["DELETE"] = answer
        session.run()
        with session.patched():
            asyncio.run(session.orch.cleanup())
        first, second = session.releases()
        assert first == second
        assert first["status"] == "pr_created"

    def test_an_ending_the_webapp_refused_is_not_sent_again(self):
        """409: another session holds the item now; resending cannot change that."""
        session = Session(["edit", "done"])
        session.webapp.answers["DELETE"] = 409
        session.run()
        with session.patched():
            asyncio.run(session.orch.cleanup())
        assert len(session.releases()) == 1

    def test_the_resends_give_up_after_their_tries(self):
        session = Session(["edit", "done"])
        session.webapp.answers["DELETE"] = 503
        session.run()
        with session.patched():
            asyncio.run(session.orch.cleanup())
        assert len(session.releases()) == 1 + len(module.ENDING_RETRY_DELAYS)


class TestAStopDuringTheClone:
    def test_cleanup_waits_for_the_clone_before_it_removes_the_worktree(self):
        started, release = threading.Event(), threading.Event()
        order = []

        class SlowClone(FakeRepo):
            def clone(self):
                started.set()
                release.wait(timeout=5)
                order.append("clone ended")
                return super().clone()

            def cleanup(self):
                order.append("worktree removed")

        session = Session(["done"], repo_class=SlowClone)

        async def scenario():
            task = asyncio.create_task(session.orch.run("rem-1"))
            await until(started.is_set)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            endings_before_the_clone_ended = len(session.releases())
            cleanup = asyncio.create_task(session.orch.cleanup())
            done, _ = await asyncio.wait({cleanup}, timeout=0.2)
            removed_while_cloning = bool(done) or "worktree removed" in order
            release.set()
            await cleanup
            return removed_while_cloning, endings_before_the_clone_ended

        with session.patched():
            removed_while_cloning, endings = asyncio.run(scenario())
        assert not removed_while_cloning, "cleanup removed the worktree while git was still cloning into it"
        assert order == ["clone ended", "worktree removed"]
        # The stop itself was not held up by the clone: its ending went out first.
        assert endings == 1
        (ending,) = session.releases()
        assert ending["agentNotes"].startswith(module.UNFINISHED_NOTES["stopped"])


class FakePresence:
    """Whether a tab follows the run, set by the test."""

    def __init__(self, attended):
        self._attended = attended
        self._change = asyncio.Event()

    def attended(self):
        return self._attended

    def next_change(self):
        return self._change

    def set(self, attended):
        self._attended = attended
        change, self._change = self._change, asyncio.Event()
        change.set()


class TestTheReviewClock:
    """What an unanswered block does depends on whether a tab follows the run."""

    @staticmethod
    def waiting(scenario, *, approval, idle):
        orch = module.CodeFixOrchestrator(CodeFixState(), Callback())
        with mock.patch.object(module, "APPROVAL_TIMEOUT_SECONDS", approval), \
                mock.patch.object(module, "IDLE_DEADLINE_SECONDS", idle):
            return asyncio.run(scenario(orch))

    def test_with_nobody_connected_an_unanswered_block_waits_instead_of_being_rejected(self):
        async def scenario(orch):
            orch.presence = FakePresence(attended=False)
            wait = asyncio.create_task(orch._await_block_approval())
            done, _ = await asyncio.wait({wait}, timeout=0.05)
            assert not done, "a block with nobody connected was decided"
            orch.approval_future.set_result({"block_id": "b1", "decision": "accept"})
            return await wait

        assert self.waiting(scenario, approval=0, idle=60)["decision"] == "accept"

    def test_past_the_idle_deadline_the_wait_ends_the_run(self):
        async def scenario(orch):
            orch.presence = FakePresence(attended=False)
            with pytest.raises(module.RunIdle):
                await orch._await_block_approval()
            return orch.approval_future

        assert self.waiting(scenario, approval=60, idle=0) is None

    def test_a_tab_that_leaves_switches_to_the_idle_clock(self):
        async def scenario(orch):
            orch.presence = presence = FakePresence(attended=True)
            wait = asyncio.create_task(orch._await_block_approval())
            await until(lambda: orch.approval_future is not None)
            presence.set(False)
            with pytest.raises(module.RunIdle):
                await wait

        self.waiting(scenario, approval=60, idle=0)

    def test_a_tab_that_comes_back_gets_the_attended_clock_again(self):
        async def scenario(orch):
            orch.presence = presence = FakePresence(attended=False)
            wait = asyncio.create_task(orch._await_block_approval())
            await until(lambda: orch.approval_future is not None)
            presence.set(True)
            return await wait

        # An open tab that never answers still gets the block rejected, never accepted.
        assert self.waiting(scenario, approval=0, idle=60) == {"decision": "reject", "reason": "approval timed out"}

    def test_the_idle_deadline_never_ends_a_run_a_tab_follows(self):
        async def scenario(orch):
            orch.presence = FakePresence(attended=True)
            wait = asyncio.create_task(orch._await_block_approval())
            done, _ = await asyncio.wait({wait}, timeout=0.05)
            assert not done
            orch.approval_future.set_result({"block_id": "b1", "decision": "reject", "reason": "no"})
            return await wait

        assert self.waiting(scenario, approval=60, idle=0)["decision"] == "reject"


class TestTheRunsHistory:
    @staticmethod
    def a_run():
        state = CodeFixState()
        state.remediation_id, state.project_id, state.user_id, state.actor_user_id = "rem-1", "p1", "u-owner", "u-a"
        return runs.CodeFixRun(state)

    def test_past_its_size_the_oldest_reasoning_goes_first_and_phases_and_blocks_stay(self):
        run = self.a_run()

        async def scenario():
            await run.callback.on_phase("exploring_codebase", "Starting analysis...")
            for n in range(20):
                await run.callback.on_thinking(f"thought {n} " + "x" * 80)
            block = pending_block()
            run.state.diff_blocks.append(block)
            await run.callback.on_diff_block(block)
            await run.callback.on_thinking("the last thought")
            tab = Tab()
            await run.attach(tab)
            return tab

        with mock.patch.object(runs, "HISTORY_MAX_CHARS", 600):
            tab = asyncio.run(scenario())
        assert run.trimmed > 0
        assert tab.of("attached")[0]["trimmed"] == run.trimmed
        assert tab.phases() == ["exploring_codebase"]
        assert [b["block_id"] for b in tab.of("diff_block")] == ["b1"]
        thoughts = [p["thought"] for p in tab.of("thinking")]
        assert thoughts[-1] == "the last thought"
        assert not any(t.startswith("thought 0 ") for t in thoughts), "the oldest reasoning was kept"
        assert sum(len(json.dumps({"thought": t})) for t in thoughts) <= 600

    def test_a_replayed_block_carries_its_current_status(self):
        run = self.a_run()

        async def scenario():
            block = pending_block()
            run.state.diff_blocks.append(block)
            await run.callback.on_diff_block(block)
            block.status = "accepted"
            tab = Tab()
            await run.attach(tab)
            return tab

        tab = asyncio.run(scenario())
        assert [b["status"] for b in tab.of("diff_block")] == ["accepted"]

    def test_a_decision_naming_another_block_is_ignored(self):
        run = self.a_run()

        class Waiting:
            def __init__(self):
                self.state = run.state
                self.approval_future = None

        async def scenario():
            run.orchestrator = waiting = Waiting()
            run.state.pending_block_id = "b2"
            waiting.approval_future = asyncio.get_running_loop().create_future()
            run.decide({"block_id": "b1", "decision": "accept"})
            stale = waiting.approval_future.done()
            run.decide({"block_id": "b2", "decision": "reject", "reason": "no"})
            return stale, waiting.approval_future.result()

        stale, decided = asyncio.run(scenario())
        assert stale is False
        assert decided["decision"] == "reject"

    def test_a_finished_run_is_forgotten_after_its_grace(self):
        run = self.a_run()
        run.closed_at = 100.0
        runs._RUNS[run.key] = run
        runs._evict(now=100.0 + runs.FINISHED_RUN_TTL_SECONDS - 1)
        assert runs._RUNS.get(run.key) is run
        runs._evict(now=100.0 + runs.FINISHED_RUN_TTL_SECONDS + 1)
        assert run.key not in runs._RUNS


def test_a_stop_before_the_run_took_its_first_step_still_tells_its_tab():
    state = CodeFixState()
    state.remediation_id, state.project_id = "rem-1", "p1"
    run = runs.CodeFixRun(state)

    cleaned = []

    class NeverRuns:
        approval_future = None

        async def run(self, _rid):
            raise AssertionError("a run stopped before its first step went on")

        async def cleanup(self):
            cleaned.append(True)

    async def scenario():
        tab = Tab()
        assert run.start(NeverRuns(), socket=tab)
        assert run.request_stop()
        assert not run.request_stop(), "a second stop would cancel again"
        await run.closed.wait()
        return tab

    tab = asyncio.run(scenario())
    assert tab.of("stopped") == [{}]
    assert cleaned == [True]
    assert run.closed.is_set() and not run.live


def test_the_idle_error_has_its_own_sentence():
    from cypherfix_errors import safe_error
    assert safe_error("idle_timeout", codefix=True) != safe_error("no_such_code", codefix=True)


def test_a_tool_that_needs_no_review_never_waits_for_one():
    """With approval off the run does not care whether a tab follows: it finishes alone."""
    session = Session(["edit", "done"])
    session.orch.presence = types.SimpleNamespace(attended=lambda: False, next_change=asyncio.Event)
    with mock.patch.object(module, "IDLE_DEADLINE_SECONDS", 0):
        session.run()
    assert session.repo.prs == [f"fix: {TITLE}"]
