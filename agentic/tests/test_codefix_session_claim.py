"""One CodeFix session per fix item, on the agent's side (CypherFix bug 5).

Before, a run set the item `in_progress` with a plain PUT whatever its status,
named its worktree and sandbox after the item, and its teardown reset the item to
pending whoever held it; a second `start_fix` frame on one socket started a
second task on the same state. Now:

- the run claims the item before it clones, and a refused or unanswered claim
  stops it there (a claim whose answer was lost is given back);
- the worktree and sandbox are per session, the branch stays per item;
- every ending, and cleanup's, is a release the webapp applies only for the
  session that holds the item; the heartbeat keeps the claim (through a slow
  clone too) and learns when another session took it or the item is gone, and
  such a run pushes nothing, whenever it learned it;
- the socket refuses a second `start_fix` while its run is live, and a new run
  on the socket starts from none of the last run's changes.

The route's own conditions are pinned in
webapp/src/app/api/remediations/[id]/codefix-claim/route.test.ts.

Run: ./agentic/run_tests.sh tests/test_codefix_session_claim.py
"""
import asyncio
import contextlib
import json
import os
import sys
import threading
import types
from unittest import mock

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from codefix_fakes import CLAIM_PATH, TITLE, Callback, FakeRepo, FakeWebapp, Session, module  # noqa: E402


class TestTheClaim:
    def test_the_claim_names_the_session_and_the_ticket_project_with_the_internal_key(self):
        session = Session(["done"]).run()
        (method, path, body, headers) = session.webapp.calls[0]
        assert (method, path) == ("POST", CLAIM_PATH)
        assert body == {"sessionId": "codefix-1", "projectId": "p1"}
        assert "X-Internal-Key" in headers

    def test_a_held_item_stops_the_run_before_the_clone(self):
        session = Session(["edit", "done"])
        session.webapp.answers["POST"] = 409
        session.run()
        assert session.repos == [], "the run cloned an item another session holds"
        assert session.model_calls == []
        assert session.callback.error_codes() == ["claim_held"]
        assert session.releases() == [], "a session that never held the item released it"

    def test_a_core_plugin_operation_stops_the_run_before_the_clone(self):
        """The socket was open before the installation began, so the claim is the first to ask."""
        session = Session(["edit", "done"])
        session.webapp.answers["POST"] = (409, "core_plugin_operation")
        session.run()
        assert session.repos == [] and session.model_calls == []
        assert session.callback.error_codes() == ["core_plugin_operation"]
        assert session.releases() == []

    def test_an_unanswered_claim_stops_the_run_too(self):
        session = Session(["edit", "done"])
        session.webapp.answers["POST"] = ConnectionError("webapp unreachable")
        session.run()
        assert session.repos == []
        (error,) = [k for n, _a, k in session.callback.events if n == "on_error"]
        assert (error["code"], error["error_class"]) == ("claim_unavailable", "ConnectionError")

    def test_a_claim_whose_answer_timed_out_is_given_back(self):
        """It may have landed: without the release the item stays held for two minutes."""
        session = Session(["edit", "done"])
        session.webapp.answers["POST"] = httpx.ReadTimeout("timed out")
        session.run()
        assert session.repos == []
        assert session.callback.error_codes() == ["claim_unavailable"]
        assert session.releases() == [{"status": "pending", "sessionId": "codefix-1", "projectId": "p1"}]

    def test_a_stop_while_the_claim_is_in_flight_gives_it_back(self):
        session = Session(["edit", "done"])
        sent = {}

        async def held_open():
            sent["event"].set()
            await asyncio.Event().wait()

        session.webapp.answers["POST"] = held_open

        async def run_and_stop():
            sent["event"] = asyncio.Event()
            task = asyncio.create_task(session.orch.run("rem-1"))
            await sent["event"].wait()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        with session.patched():
            asyncio.run(run_and_stop())
        assert session.repos == []
        assert session.releases() == [{"status": "pending", "sessionId": "codefix-1", "projectId": "p1"}]

    def test_a_webapp_error_is_not_read_as_a_claim(self):
        session = Session(["done"])
        session.webapp.answers["POST"] = 500
        session.run()
        assert session.repos == []
        assert session.callback.error_codes() == ["claim_unavailable"]

    def test_a_setup_failure_after_the_claim_gives_the_item_back(self):
        session = Session(["done"])

        async def no_repo(_project_id):
            return {"github_repo": "", "model": "fake/model", "settings_unavailable": False}

        with session.patched(), mock.patch.object(module, "load_cypherfix_settings", no_repo):
            asyncio.run(session.orch.run("rem-1"))
        assert session.releases() == [{"status": "pending", "sessionId": "codefix-1", "projectId": "p1"}]


class TestPerSessionJobIds:
    def test_two_sessions_on_one_item_get_their_own_worktree_and_sandbox_and_the_same_branch(self):
        first = Session(["done"], session_id="codefix-1", sandbox=True).run()
        second = Session(["done"], session_id="codefix-2", sandbox=True).run()
        assert first.repo.job_id != second.repo.job_id
        assert (first.spawned, second.spawned) == ([first.repo.job_id], [second.repo.job_id])
        # The branch stays per item, so a re-run still updates its open PR.
        assert first.repo.branch == second.repo.branch == "cypherfix/rem-1"

    def test_a_job_id_is_a_safe_path_segment(self):
        job = module.codefix_job_id("rem-1", "../../etc/x")
        assert "." not in job and "/" not in job
        assert job.startswith("rem-1_")

    def test_session_ids_that_read_the_same_once_made_safe_never_share_a_worktree(self):
        assert module.codefix_job_id("rem-1", "x.y") != module.codefix_job_id("rem-1", "x_y")
        assert module.codefix_job_id("rem-1", "x/y") != module.codefix_job_id("rem-1", "x_y")

    def test_a_long_session_id_is_cut_and_still_tells_sessions_apart(self):
        a = module.codefix_job_id("rem-1", "s" * 200)
        b = module.codefix_job_id("rem-1", "s" * 199 + "t")
        assert a != b
        assert len(a) <= len("rem-1_") + 48 + len("_") + 12

    def test_a_job_id_is_stable_for_its_session(self):
        assert module.codefix_job_id("rem-1", "codefix-1") == module.codefix_job_id("rem-1", "codefix-1")
        assert module.codefix_job_id("rem-1", "codefix-1").startswith("rem-1_codefix-1_")


class TestReleasingOnlyYourOwnClaim:
    def test_every_ending_carries_this_session(self):
        session = Session(["edit", "done"]).run()
        (ending,) = session.releases()
        assert (ending["sessionId"], ending["projectId"]) == ("codefix-1", "p1")

    def test_cleanup_after_the_run_ended_writes_nothing_more(self):
        session = Session(["edit", "done"]).run()
        with session.patched():
            asyncio.run(session.orch.cleanup())
        assert len(session.releases()) == 1

    def test_cleanup_of_a_session_that_never_held_the_item_releases_nothing(self):
        session = Session(["done"])
        session.webapp.answers["POST"] = 409
        session.run()
        with session.patched():
            asyncio.run(session.orch.cleanup())
        assert session.releases() == []

    def test_cleanup_of_an_interrupted_run_releases_its_own_claim_as_stopped(self):
        session = Session(["done"])
        session.orch._claimed = True
        with session.patched():
            asyncio.run(session.orch.cleanup())
        (ending,) = session.releases()
        assert (ending["sessionId"], ending["status"]) == ("codefix-1", "pending")
        assert ending["agentNotes"].startswith(module.UNFINISHED_NOTES["stopped"])

    def test_a_release_the_webapp_refuses_is_reported_not_retried(self):
        session = Session(["edit", "done"])
        session.webapp.answers["DELETE"] = 409
        session.run()
        assert len(session.releases()) == 1


class TestTheHeartbeat:
    def test_a_claim_taken_over_before_the_push_ships_nothing(self):
        session = Session(["edit", "done"])
        session.webapp.answers["PATCH"] = 409
        session.run()
        assert session.webapp.bodies("PATCH") == [{"sessionId": "codefix-1", "projectId": "p1"}]
        assert (session.repo.commits, session.repo.pushes, session.repo.prs) == ([], [], [])
        assert session.callback.error_codes() == ["claim_lost"]
        assert session.callback.completed() == ["incomplete"]

    def test_a_claim_lost_during_the_last_model_call_ships_nothing_even_if_the_last_check_is_unanswered(self):
        """The heartbeat hears 409 while the model gives its final answer; the check before the push gets a 503."""
        session = Session(["edit", "done"])
        session.webapp.answers["PATCH"] = 503
        answer_from_script = session._call_llm

        async def final_answer_while_the_claim_is_lost(system, messages):
            answer = await answer_from_script(system, messages)
            if answer["stop_reason"] == "end_turn":
                session.orch.claim_lost = True
            return answer

        session._call_llm = final_answer_while_the_claim_is_lost
        session.run()
        assert session.model_calls == ["edit", "done"]
        assert (session.repo.commits, session.repo.pushes, session.repo.prs) == ([], [], [])
        assert session.callback.error_codes() == ["claim_lost"]
        assert session.callback.completed() == ["incomplete"]

    def test_an_item_deleted_mid_run_ships_nothing(self):
        session = Session(["edit", "done"])
        session.webapp.answers["PATCH"] = 404
        session.run()
        assert (session.repo.commits, session.repo.pushes, session.repo.prs) == ([], [], [])
        assert session.callback.error_codes() == ["claim_lost"]

    def test_a_heartbeat_answered_404_is_a_lost_claim_not_a_missing_answer(self):
        webapp = FakeWebapp()
        webapp.answers["PATCH"] = 404
        orch = module.CodeFixOrchestrator(module.CodeFixState(), Callback())
        with mock.patch.object(module.httpx, "AsyncClient", webapp.client_class()):
            assert asyncio.run(orch._heartbeat("rem-1")) is False
        webapp.answers["PATCH"] = 503
        with mock.patch.object(module.httpx, "AsyncClient", webapp.client_class()):
            assert asyncio.run(orch._heartbeat("rem-1")) is None

    def test_the_heartbeat_keeps_beating_during_a_slow_clone(self):
        beat = threading.Event()

        class SlowClone(FakeRepo):
            def clone(self):
                # Let go only by a heartbeat; a clone on the event loop would stop every
                # beat and wait this out.
                self.saw_a_beat = beat.wait(timeout=5)
                return super().clone()

        async def heartbeat_answered():
            beat.set()
            return 200

        session = Session(["done"], repo_class=SlowClone)
        session.webapp.answers["PATCH"] = heartbeat_answered
        with mock.patch.object(module, "CLAIM_HEARTBEAT_SECONDS", 0.01):
            session.run()
        assert session.repo.saw_a_beat, "no heartbeat went out while the clone ran"

    def test_an_unanswered_heartbeat_before_the_push_does_not_block_it(self):
        # The push check that follows asks the webapp too, and refuses without an answer.
        session = Session(["edit", "done"])
        session.webapp.answers["PATCH"] = 503
        session.run()
        assert session.repo.prs == [f"fix: {TITLE}"]

    def test_a_claim_lost_mid_run_ends_the_loop_at_the_next_iteration(self):
        session = Session(["lose", "edit", "edit", "done"])

        async def lose(state):
            session.orch.claim_lost = True
            return "ok"

        session.tools["fake_lose"] = lose
        session.run()
        assert session.model_calls == ["lose"]
        assert session.repo.pushes == []
        assert session.callback.error_codes() == ["claim_lost"]

    @staticmethod
    def _beating(webapp, scenario):
        state = module.CodeFixState()
        state.project_id, state.session_id = "p1", "codefix-1"
        orch = module.CodeFixOrchestrator(state, Callback())
        with mock.patch.object(module, "CLAIM_HEARTBEAT_SECONDS", 0.02), \
             mock.patch.object(module.httpx, "AsyncClient", webapp.client_class()):
            result = asyncio.run(scenario(orch))
        return orch, result

    def test_the_heartbeat_beats_on_its_interval_until_stopped(self):
        webapp = FakeWebapp()

        async def scenario(orch):
            orch._start_heartbeat("rem-1")
            await asyncio.sleep(0.15)
            orch._stop_heartbeat()
            count = len(webapp.bodies("PATCH"))
            await asyncio.sleep(0.1)
            return count

        orch, count = self._beating(webapp, scenario)
        assert count >= 2
        assert len(webapp.bodies("PATCH")) == count, "the heartbeat went on after it was stopped"
        assert webapp.bodies("PATCH")[0] == {"sessionId": "codefix-1", "projectId": "p1"}
        assert orch.claim_lost is False

    def test_a_heartbeat_answered_409_flags_the_claim_lost_and_stops_beating(self):
        webapp = FakeWebapp()
        webapp.answers["PATCH"] = 409

        async def scenario(orch):
            orch._start_heartbeat("rem-1")
            for _ in range(300):
                if orch.claim_lost:
                    break
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.1)

        orch, _ = self._beating(webapp, scenario)
        assert orch.claim_lost is True
        assert len(webapp.bodies("PATCH")) == 1


# -- the socket ---------------------------------------------------------------

class FakeSocket:
    def __init__(self, frames):
        self.frames = list(frames)
        self.sent = []
        self.headers = {"origin": "http://example.test", "host": "example.test"}
        self.query_params = {"ticket": "t"}

    async def accept(self):
        pass

    async def close(self, code=1000, reason=""):
        pass

    async def receive_text(self):
        from fastapi import WebSocketDisconnect
        # Lets the run started by the previous frame make progress first.
        await asyncio.sleep(0.02)
        if not self.frames:
            raise WebSocketDisconnect()
        return json.dumps(self.frames.pop(0))

    async def send_json(self, data):
        self.sent.append(data)


CLAIMS = {"sub": "u-actor", "ten": "u-owner", "pid": "p1", "sid": "codefix-1"}


def drive(frames, orchestrator_class):
    from cypherfix_codefix import websocket_handler as handler
    import ws_ticket

    registry = types.SimpleNamespace(add=lambda *a, **k: None, remove=lambda *a, **k: None)
    socket = FakeSocket(frames)
    with mock.patch.dict(sys.modules, {"websocket_api": types.SimpleNamespace(PROXIED_SOCKETS=registry)}), \
         mock.patch.object(ws_ticket, "authorize_ws", lambda *a, **k: (True, CLAIMS, "")), \
         mock.patch.object(handler, "CodeFixOrchestrator", orchestrator_class):
        asyncio.run(handler.handle_codefix_websocket(socket))
    return socket


def errors(socket):
    return [m["payload"].get("code") for m in socket.sent if m["type"] == "error"]


class TestTheSocket:
    def test_a_second_start_fix_is_refused_while_the_run_is_live(self):
        made, ran = [], []

        class Hanging:
            def __init__(self, state, callback):
                self.state, self.approval_future = state, None
                made.append(self)

            async def run(self, remediation_id):
                ran.append(remediation_id)
                await asyncio.Event().wait()

            async def cleanup(self):
                pass

        socket = drive([{"type": "init"},
                        {"type": "start_fix", "payload": {"remediation_id": "rem-1"}},
                        {"type": "start_fix", "payload": {"remediation_id": "rem-1"}}], Hanging)
        assert (len(made), ran) == (1, ["rem-1"])
        assert errors(socket) == ["fix_running"]

    @pytest.mark.parametrize("between", [[], [{"type": "stop"}]], ids=["after_it_finished", "after_a_stop"])
    def test_a_new_run_on_the_socket_starts_from_none_of_the_last_runs_changes(self, between):
        made = []

        class Leaves:
            def __init__(self, state, callback):
                self.state, self.approval_future, self.cleaned = state, None, False
                made.append(self)

            async def run(self, remediation_id):
                self.state.committable["app.py"] = "half a fix"
                self.state.diff_blocks.append("b1")
                if remediation_id == "rem-1" and between:
                    await asyncio.Event().wait()

            async def cleanup(self):
                self.cleaned = True

        drive([{"type": "init"},
               {"type": "start_fix", "payload": {"remediation_id": "rem-1"}},
               *between,
               {"type": "start_fix", "payload": {"remediation_id": "rem-2"}}], Leaves)
        first, second = made
        assert first.cleaned, "the last run's worktree and sandbox were left behind"
        assert second.state is not first.state
        assert second.state.remediation_id == "rem-2"
        assert (second.state.user_id, second.state.actor_user_id, second.state.project_id,
                second.state.session_id) == ("u-owner", "u-actor", "p1", "codefix-1")
        # What the second run itself wrote, never the first one's too.
        assert second.state.diff_blocks == ["b1"]


def test_the_new_error_codes_have_their_own_sentences():
    from cypherfix_errors import safe_error
    generic = safe_error("no_such_code", codefix=True)
    for code in ("claim_held", "claim_unavailable", "core_plugin_operation", "iteration_limit", "claim_lost", "fix_running"):
        assert safe_error(code, codefix=True) != generic, code
