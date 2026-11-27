"""CodeFix runs that outlive their tab (CypherFix bug 7).

Closing the tab used to cancel the run: the item went back to pending and every
block nobody had reviewed yet was lost. The agent process owns a run now. The
registry below holds its task, its orchestrator (which holds the item's claim and
beats its heartbeat) and what it has sent so far. A socket only follows a run: it
starts one or attaches to one, and detaches when the tab goes away, while the run
goes on. Only Stop, a loss of access (close_sockets), the idle deadline
(orchestrator.IDLE_DEADLINE_SECONDS) or the end of the agent process end it; a
run the process took with it leaves a claim that expires through its heartbeat.

Only the person who started a run follows it (`CodeFixRun.started_by`): a socket
is authorized afresh for the project when its ticket is minted (codefix:run), and
the run then checks that the ticket names the same project, tenant, person and
acting admin. Another person's run is answered as no run at all.

Process-local, like the triage registry: CodeFix runs inside the one agent
container.
"""

import asyncio
import json
import logging
import time
from typing import Callable, Optional

from cypherfix_errors import safe_error

logger = logging.getLogger(__name__)

#: How long a finished run is kept, so a tab that comes back still sees how it ended.
FINISHED_RUN_TTL_SECONDS = 10 * 60

#: The size of the activity a run keeps for a tab that attaches. Past it the oldest
#: reasoning and tool lines go first; phases, blocks, decisions and the outcome stay.
HISTORY_MAX_CHARS = 1_000_000
_TRIMMABLE = frozenset({"thinking", "thinking_chunk", "tool_start", "tool_complete"})


class CodeFixRunCallback:
    """The orchestrator's callback, bound to a run rather than to one socket."""

    def __init__(self, run: "CodeFixRun"):
        self.run = run

    async def on_phase(self, phase: str, description: str):
        await self.run.emit("codefix_phase", {"phase": phase, "description": description})

    async def on_thinking(self, thought: str):
        await self.run.emit("thinking", {"thought": thought})

    async def on_thinking_chunk(self, chunk: str):
        await self.run.emit("thinking_chunk", {"chunk": chunk})

    async def on_tool_start(self, tool_name: str, tool_args: dict):
        display_args = {
            k: v[:200] if isinstance(v, str) and len(v) > 200 else v
            for k, v in tool_args.items()
        }
        await self.run.emit("tool_start", {"tool_name": tool_name, "tool_args": display_args})

    async def on_tool_complete(self, tool_name: str, success: bool, output_summary: str):
        await self.run.emit("tool_complete", {
            "tool_name": tool_name, "success": success,
            "output_summary": output_summary[:500],
        })

    async def on_diff_block(self, block):
        await self.run.emit_block(block)

    async def on_block_status(self, block_id: str, status: str):
        await self.run.emit("block_status", {"block_id": block_id, "status": status})

    async def on_fix_plan(self, plan: dict):
        await self.run.emit("fix_plan", plan)

    async def on_pr_created(self, pr_data: dict):
        await self.run.emit("pr_created", pr_data)

    async def on_complete(self, remediation_id: str, status: str, pr_url: str = None):
        await self.run.emit("codefix_complete", {
            "remediation_id": remediation_id, "status": status, "pr_url": pr_url,
        })

    async def on_error(self, message: str, recoverable: bool = True, code: str = "",
                       **details):
        await self.run.emit("error", {"message": message, "recoverable": recoverable,
                                      "code": code, **details})


class CodeFixRun:
    """One CodeFix run on one fix item, and the tabs following it.

    Also the orchestrator's `presence`: whether a tab follows the run decides
    whether a block nobody answers is rejected or waits (_await_block_approval).
    """

    def __init__(self, state):
        self.state = state
        self.remediation_id = state.remediation_id
        # Who the run is for, as the starting socket's ticket verified it.
        self.project_id = state.project_id
        self.tenant = state.user_id
        self.actor_user_id = state.actor_user_id
        self.real_actor_user_id = state.real_actor_user_id or None
        self.callback = CodeFixRunCallback(self)
        self.orchestrator = None
        self.task: Optional[asyncio.Task] = None
        self.sockets: list = []
        #: (seq, type, payload, trimmable size); a diff_block's payload is its block id,
        #: read back from the state when replayed, so its status is the current one.
        self.history: list[tuple[int, str, object, int]] = []
        self._seq = 0
        self._history_chars = 0
        self.trimmed = 0
        self.last_phase = ""
        self.stop_requested = False
        self._started = False
        self.cancelled = False
        #: The run itself ended: its ending decided and sent.
        self.finished = asyncio.Event()
        #: Torn down too (worktree, sandbox), so its session's job id is free again.
        self.closed = asyncio.Event()
        self.closed_at: Optional[float] = None
        self._presence = asyncio.Event()

    # -- who follows it -------------------------------------------------------

    def started_by(self, identity) -> bool:
        """Whether a socket's verified identity (a CodeFixState) is the run's own person.

        The same project and tenant, the same person (`sub`) and the same acting
        admin (`act`, or none): a collaborator never follows, decides or stops
        another person's run, and an admin's act-as run stays the admin's.
        """
        return (str(identity.project_id) == str(self.project_id)
                and str(identity.user_id) == str(self.tenant)
                and str(identity.actor_user_id) == str(self.actor_user_id)
                and (identity.real_actor_user_id or None) == self.real_actor_user_id)

    @property
    def key(self) -> tuple[str, str]:
        return _key(self.project_id, self.remediation_id)

    @property
    def live(self) -> bool:
        return self.task is not None and not self.finished.is_set()

    def attended(self) -> bool:
        return bool(self.sockets)

    def next_change(self) -> asyncio.Event:
        """Set at the next attach or detach."""
        return self._presence

    def _presence_changed(self) -> None:
        self._presence.set()
        self._presence = asyncio.Event()

    def is_attached(self, socket) -> bool:
        return any(s is socket for s in self.sockets)

    async def attach(self, socket) -> None:
        """Catch `socket` up on everything the run sent, then stream to it.

        Replayed by sequence number until caught up, and attached with no await
        after the last check, so an event sent during the replay is neither lost
        nor delivered out of order.
        """
        if self.is_attached(socket):
            return
        if not await _send(socket, "attached", {"remediation_id": self.remediation_id,
                                                 "running": self.live, "trimmed": self.trimmed}):
            return
        sent = 0
        while True:
            pending = [entry for entry in self.history if entry[0] > sent]
            if not pending:
                break
            for seq, msg_type, payload, _size in pending:
                sent = seq
                frame = self._replayed(msg_type, payload)
                if frame is not None and not await _send(socket, *frame):
                    return
        self.sockets.append(socket)
        self._presence_changed()

    def detach(self, socket) -> None:
        """Stop streaming to this one socket; the run goes on. By identity, idempotent."""
        kept = [s for s in self.sockets if s is not socket]
        if len(kept) != len(self.sockets):
            self.sockets = kept
            self._presence_changed()

    # -- what the run sends ---------------------------------------------------

    async def emit(self, msg_type: str, payload: dict) -> None:
        self._record(msg_type, payload)
        await self._broadcast(msg_type, payload)

    async def emit_block(self, block) -> None:
        self._record("diff_block", block.block_id)
        await self._broadcast("diff_block", block.model_dump())

    def _record(self, msg_type: str, payload) -> None:
        if msg_type == "codefix_phase":
            self.last_phase = str(payload.get("phase") or "")
        size = len(json.dumps(payload, default=str)) if msg_type in _TRIMMABLE else 0
        self._seq += 1
        self.history.append((self._seq, msg_type, payload, size))
        self._history_chars += size
        if self._history_chars > HISTORY_MAX_CHARS:
            self._trim()

    def _trim(self) -> None:
        # Down to 90%, so a run at the limit does not rescan the history on every event.
        target = HISTORY_MAX_CHARS * 9 // 10
        kept = []
        for entry in self.history:
            if self._history_chars > target and entry[3]:
                self._history_chars -= entry[3]
                self.trimmed += 1
                continue
            kept.append(entry)
        self.history = kept

    def _replayed(self, msg_type: str, payload) -> Optional[tuple[str, dict]]:
        if msg_type != "diff_block":
            return msg_type, payload
        block = next((b for b in self.state.diff_blocks if b.block_id == payload), None)
        return ("diff_block", block.model_dump()) if block is not None else None

    async def _broadcast(self, msg_type: str, payload: dict) -> None:
        for socket in list(self.sockets):
            if not await _send(socket, msg_type, payload):
                self.detach(socket)

    # -- what a follower sends --------------------------------------------------

    def decide(self, payload: dict) -> None:
        """A decision on the block awaiting review. One naming another block (a
        stale tab, a replayed old block) is ignored: it must not decide this one."""
        orchestrator = self.orchestrator
        future = getattr(orchestrator, "approval_future", None)
        if future is None or future.done():
            return
        if payload.get("block_id") != orchestrator.state.pending_block_id:
            logger.info("CodeFix decision for block %r ignored: block %r awaits review",
                        payload.get("block_id"), orchestrator.state.pending_block_id)
            return
        future.set_result(payload)

    def add_guidance(self, message: str) -> None:
        if self.live and self.orchestrator is not None:
            self.orchestrator.add_guidance(message)

    # -- lifecycle --------------------------------------------------------------

    def start(self, orchestrator, socket=None) -> bool:
        """Register the run and start it. False, with nothing registered or started,
        while the item already has a run not yet torn down: replacing that entry
        would leave a run nobody could follow, stop or count (stop_runs, open_runs).
        No await, so the check and the registration are one step of the event loop."""
        held = _RUNS.get(self.key)
        if held is not None and not held.closed.is_set():
            return False
        self.orchestrator = orchestrator
        orchestrator.presence = self
        if socket is not None:
            # Before the task exists, so its first event reaches the tab that started it.
            self.sockets.append(socket)
        _RUNS[self.key] = self
        self.task = asyncio.create_task(self._drive())
        self.task.add_done_callback(self._task_done)
        return True

    def request_stop(self) -> bool:
        """Stop the run once, at once; every tab following it hears `stopped` when it
        has written its ending and torn down. False when it is not running or is
        already stopping: a second cancel would land in the run's own ending write."""
        if not self.live or self.stop_requested:
            return False
        self.stop_requested = True
        # A task cancelled before its first step would skip _drive, and with it the
        # `stopped` its tabs wait for; one that has not started sees the flag instead.
        if self._started:
            self.task.cancel()
        return True

    async def _drive(self) -> None:
        self._started = True
        try:
            if self.stop_requested:
                self.cancelled = True
            else:
                await self.orchestrator.run(self.remediation_id)
        except asyncio.CancelledError:
            # Stop's cancel, consumed here: the run ends through cleanup like any other.
            self.cancelled = True
            asyncio.current_task().uncancel()
        except Exception as exc:
            logger.exception("CodeFix failed")
            await self.callback.on_error(
                safe_error("internal_error", codefix=True), recoverable=False,
                code="internal_error", error_class=type(exc).__name__, phase=self.last_phase)
        finally:
            self.finished.set()
            await self._close()

    async def _close(self) -> None:
        # The run tears itself down: no socket is guaranteed to be there when it ends.
        cleanup = asyncio.ensure_future(self.orchestrator.cleanup())
        try:
            # Shielded from a cancel of this task alone, which leaves cleanup running.
            # The process shutting down cancels cleanup too; the item's claim then
            # expires through its heartbeat, and the orchestrator's reaper removes
            # the sandbox.
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            pass
        except Exception:
            logger.exception("CodeFix cleanup failed")
        if self.cancelled:
            await self.emit("stopped", {})
        self._mark_closed()

    def _mark_closed(self) -> None:
        if not self.closed.is_set():
            self.finished.set()
            self.closed_at = time.monotonic()
            self.closed.set()

    def _task_done(self, _task) -> None:
        # A task cancelled before its first step (the loop shutting down) never runs
        # _drive's `finally`.
        self._mark_closed()


async def _send(socket, msg_type: str, payload: dict) -> bool:
    try:
        await socket.send_json({"type": msg_type, "payload": payload})
        return True
    except Exception:
        return False


def _key(project_id: str, remediation_id: str) -> tuple[str, str]:
    return str(project_id), str(remediation_id)


#: Every run on this agent, keyed by the ticket's project and the fix item: live
#: ones, and finished ones for FINISHED_RUN_TTL_SECONDS after they closed. The
#: project is in the key so a ticket for another project never reaches, nor holds,
#: an item's entry by naming its id; its own run is refused at the remediation load.
_RUNS: dict[tuple[str, str], CodeFixRun] = {}


def _evict(now: Optional[float] = None) -> None:
    now = time.monotonic() if now is None else now
    for key, run in list(_RUNS.items()):
        if run.closed_at is not None and now - run.closed_at > FINISHED_RUN_TTL_SECONDS:
            del _RUNS[key]


def get_run(project_id: str, remediation_id: str) -> Optional[CodeFixRun]:
    _evict()
    return _RUNS.get(_key(project_id, remediation_id))


def open_runs(project_id: Optional[str] = None) -> list[CodeFixRun]:
    """Runs not yet torn down, whether or not a tab follows them: each still works
    on the project with the tenant it started with."""
    return [run for run in list(_RUNS.values())
            if not run.closed.is_set() and (project_id is None or run.project_id == project_id)]


def stop_runs(matches: Callable[[CodeFixRun], bool]) -> int:
    """Cancel every running run `matches` picks; how many were stopped.

    A loss of access closes the person's sockets (close_sockets), and since a run
    outlives its socket, it must end the runs that person started too.
    """
    return sum(1 for run in list(_RUNS.values()) if run.live and matches(run) and run.request_stop())
