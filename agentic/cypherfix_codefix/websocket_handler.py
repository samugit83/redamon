"""WebSocket handler for the CodeFix agent."""

import asyncio
import json
import logging
import uuid
from fastapi import WebSocket, WebSocketDisconnect

from cypherfix_errors import reject_websocket, safe_error
from .orchestrator import CodeFixOrchestrator
from .state import CodeFixState

logger = logging.getLogger(__name__)

#: What a new run on the same socket keeps of the last one: who runs it, on what.
_IDENTITY = ("user_id", "actor_user_id", "real_actor_user_id", "project_id",
             "session_id", "streaming_callback")


def next_run_state(previous: CodeFixState) -> CodeFixState:
    """A new run's state on the same socket: the identity, none of the last run's changes.

    A reused state would carry the last run's `committable` into the next run's
    PR, so the changes of a run that ended unfinished, and pushed nothing, would
    still ship.
    """
    state = CodeFixState()
    for name in _IDENTITY:
        setattr(state, name, getattr(previous, name))
    return state


class CodeFixStreamingCallback:
    """Streams CodeFix events to frontend via WebSocket."""

    def __init__(self, websocket: WebSocket):
        self.ws = websocket
        #: Named in an internal error, so a crash says which step it died in.
        self.last_phase = ""

    async def on_phase(self, phase: str, description: str):
        self.last_phase = phase
        await self._send("codefix_phase", {"phase": phase, "description": description})

    async def on_thinking(self, thought: str):
        await self._send("thinking", {"thought": thought})

    async def on_thinking_chunk(self, chunk: str):
        await self._send("thinking_chunk", {"chunk": chunk})

    async def on_tool_start(self, tool_name: str, tool_args: dict):
        display_args = {
            k: v[:200] if isinstance(v, str) and len(v) > 200 else v
            for k, v in tool_args.items()
        }
        await self._send("tool_start", {"tool_name": tool_name, "tool_args": display_args})

    async def on_tool_complete(self, tool_name: str, success: bool, output_summary: str):
        await self._send("tool_complete", {
            "tool_name": tool_name, "success": success,
            "output_summary": output_summary[:500],
        })

    async def on_diff_block(self, block):
        await self._send("diff_block", block.model_dump())

    async def on_block_status(self, block_id: str, status: str):
        await self._send("block_status", {"block_id": block_id, "status": status})

    async def on_fix_plan(self, plan: dict):
        await self._send("fix_plan", plan)

    async def on_pr_created(self, pr_data: dict):
        await self._send("pr_created", pr_data)

    async def on_complete(self, remediation_id: str, status: str, pr_url: str = None):
        await self._send("codefix_complete", {
            "remediation_id": remediation_id, "status": status, "pr_url": pr_url,
        })

    async def on_error(self, message: str, recoverable: bool = True, code: str = "",
                       **details):
        await self._send("error", {"message": message, "recoverable": recoverable,
                                   "code": code, **details})

    async def _send(self, msg_type: str, payload: dict):
        try:
            await self.ws.send_json({"type": msg_type, "payload": payload})
        except Exception:
            pass


async def handle_codefix_websocket(websocket: WebSocket):
    """Main WebSocket handler for CodeFix agent connections.

    STRIDE S4: same-origin + fail-closed ws-ticket gate BEFORE accept(). The
    CodeFix agent can clone/edit repos and open PRs, so an unauthenticated /
    cross-origin drive-by here is high impact. Identity is bound from the verified
    ticket claims, never the self-asserted init frame.
    """
    import sys as _sys
    from pathlib import Path as _Path
    _agentic = str(_Path(__file__).resolve().parents[1])
    if _agentic not in _sys.path:
        _sys.path.insert(0, _agentic)
    from ws_ticket import authorize_ws, cors_allowlist, ticket_tenant
    from websocket_api import PROXIED_SOCKETS

    _origin = websocket.headers.get("origin")
    _host = websocket.headers.get("host")
    _ticket = websocket.query_params.get("ticket")
    _ok, _claims, _reason = authorize_ws(_origin, _host, _ticket, cors_allowlist(), aud="cypherfix-codefix")
    if not _ok:
        logger.warning("Rejected /ws/cypherfix-codefix: %s (origin=%r)", _reason, _origin)
        await reject_websocket(websocket, _reason)
        return

    await websocket.accept()
    # Found again by POST /ws/close when the user's access ends.
    PROXIED_SOCKETS.add(websocket, "cypherfix-codefix", _claims)
    callback = CodeFixStreamingCallback(websocket)

    state: CodeFixState | None = None
    orchestrator: CodeFixOrchestrator | None = None
    codefix_task: asyncio.Task | None = None

    try:
        while True:
            raw = await websocket.receive_text()
            msg = json.loads(raw)
            msg_type = msg.get("type", "")

            if msg_type == "ping":
                await websocket.send_json({"type": "pong"})

            elif msg_type == "init":
                # Identity from the VERIFIED ticket claims (S4), not the frame. The
                # project's tenant (`ten`, its owner), whose graph and settings it is.
                state = CodeFixState()
                state.user_id = ticket_tenant(_claims)
                state.actor_user_id = str(_claims["sub"])
                state.real_actor_user_id = _claims.get("act") or None
                state.project_id = str(_claims["pid"])
                state.session_id = str(_claims["sid"])
                state.streaming_callback = callback
                await websocket.send_json({
                    "type": "connected", "session_id": state.session_id,
                })

            elif msg_type == "start_fix":
                if not state:
                    await callback.on_error("Not initialized. Send init first.", recoverable=True)
                    continue

                # Two tasks in one socket would share one state and one worktree;
                # the person stops the running fix first.
                if codefix_task and not codefix_task.done():
                    await callback.on_error(safe_error("fix_running", codefix=True),
                                            recoverable=True, code="fix_running")
                    continue
                if orchestrator:
                    await orchestrator.cleanup()
                if state.remediation_id:
                    state = next_run_state(state)

                payload = msg.get("payload", msg)
                remediation_id = payload.get("remediation_id", "")
                state.remediation_id = remediation_id

                orchestrator = CodeFixOrchestrator(state=state, callback=callback)

                async def run_codefix():
                    try:
                        await orchestrator.run(remediation_id)
                    except Exception as e:
                        logger.exception("CodeFix failed")
                        await callback.on_error(
                            safe_error("internal_error", codefix=True),
                            recoverable=False,
                            code="internal_error",
                            error_class=type(e).__name__,
                            phase=callback.last_phase,
                        )

                codefix_task = asyncio.create_task(run_codefix())

            elif msg_type == "block_decision":
                payload = msg.get("payload", msg)
                if orchestrator and orchestrator.approval_future and not orchestrator.approval_future.done():
                    orchestrator.approval_future.set_result(payload)

            elif msg_type == "guidance":
                payload = msg.get("payload", msg)
                if orchestrator:
                    orchestrator.add_guidance(payload.get("message", ""))

            elif msg_type == "stop":
                if codefix_task and not codefix_task.done():
                    codefix_task.cancel()
                    try:
                        await codefix_task
                    except (asyncio.CancelledError, Exception):
                        pass
                if orchestrator:
                    await orchestrator.cleanup()
                    orchestrator = None
                await websocket.send_json({"type": "stopped"})

    except WebSocketDisconnect:
        logger.info("CodeFix WebSocket disconnected")
    except Exception as e:
        logger.exception(f"CodeFix WebSocket error: {e}")
    finally:
        PROXIED_SOCKETS.remove(websocket)
        if codefix_task and not codefix_task.done():
            codefix_task.cancel()
        if orchestrator:
            await orchestrator.cleanup()
