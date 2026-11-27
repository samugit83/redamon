"""WebSocket handler for the CodeFix agent.

A socket follows a run (runs.CodeFixRun) and never owns it: closing the tab
detaches it, and the run goes on until it ends, is stopped, or its person loses
access.
"""

import asyncio
import json
import logging
from fastapi import WebSocket, WebSocketDisconnect

from cypherfix_errors import reject_websocket, safe_error
from . import runs
from .orchestrator import CodeFixOrchestrator
from .state import CodeFixState

logger = logging.getLogger(__name__)

#: What each run on a socket takes from the socket's identity: who runs it, on what.
_IDENTITY = ("user_id", "actor_user_id", "real_actor_user_id", "project_id",
             "session_id", "streaming_callback")


def next_run_state(previous: CodeFixState) -> CodeFixState:
    """A new run's state on a socket: the identity, none of a last run's changes.

    A reused state would carry the last run's `committable` into the next run's
    PR, so the changes of a run that ended unfinished, and pushed nothing, would
    still ship.
    """
    state = CodeFixState()
    for name in _IDENTITY:
        setattr(state, name, getattr(previous, name))
    return state


class CodeFixStreamingCallback:
    """One socket's own answers (a refusal); a run's events go through runs.CodeFixRunCallback."""

    def __init__(self, websocket: WebSocket):
        self.ws = websocket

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

    #: Who this socket is, from its ticket; each run starts from a copy.
    identity: CodeFixState | None = None
    #: The run this socket follows, started here or attached to.
    following: runs.CodeFixRun | None = None
    #: A start waiting for the item's last run to tear down, which can take minutes
    #: (a clone a Stop interrupted, the ending's resends). A task, so the socket
    #: keeps reading frames meanwhile and a Stop from this tab is still heard.
    starting: asyncio.Task | None = None

    async def follow(run: runs.CodeFixRun) -> None:
        nonlocal following
        if following is not None:
            following.detach(websocket)
        # Also from this run: a tab that asks again has cleared its view and is replayed it whole.
        run.detach(websocket)
        following = run
        await run.attach(websocket)

    def start_pending() -> bool:
        return starting is not None and not starting.done()

    def drop_start() -> None:
        nonlocal starting
        if start_pending():
            starting.cancel()
        starting = None

    async def start_when_free(remediation_id: str) -> None:
        nonlocal following
        try:
            while True:
                current = runs.get_run(identity.project_id, remediation_id)
                if current is not None and current.live:
                    if current.started_by(identity):
                        # The person's own run, from a tab that did not know of it.
                        await follow(current)
                    else:
                        # What the claim would answer: someone else is fixing it.
                        await callback.on_error(safe_error("claim_held", codefix=True),
                                                recoverable=True, code="claim_held")
                    return
                if current is not None and not current.closed.is_set():
                    # Still tearing down: a run of the same session would reuse its
                    # worktree. Then the registry is read again, since another start
                    # waiting on the same teardown may have taken the item.
                    await current.closed.wait()
                    continue
                state = next_run_state(identity)
                state.remediation_id = remediation_id
                run = runs.CodeFixRun(state)
                state.streaming_callback = run.callback
                # No await since the registry was read; start() refuses to replace a
                # run not yet torn down all the same, and the registry is read again.
                if run.start(CodeFixOrchestrator(state=state, callback=run.callback), socket=websocket):
                    if following is not None:
                        following.detach(websocket)
                    following = run
                    return
        except Exception:
            logger.exception("CodeFix start failed")
            await callback.on_error(safe_error("internal_error", codefix=True),
                                    recoverable=False, code="internal_error")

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
                identity = CodeFixState()
                identity.user_id = ticket_tenant(_claims)
                identity.actor_user_id = str(_claims["sub"])
                identity.real_actor_user_id = _claims.get("act") or None
                identity.project_id = str(_claims["pid"])
                identity.session_id = str(_claims["sid"])
                await websocket.send_json({
                    "type": "connected", "session_id": identity.session_id,
                })

            elif msg_type == "start_fix":
                if not identity:
                    await callback.on_error("Not initialized. Send init first.", recoverable=True)
                    continue

                # The person stops the run this tab follows before starting another.
                if (following is not None and following.live) or start_pending():
                    await callback.on_error(safe_error("fix_running", codefix=True),
                                            recoverable=True, code="fix_running")
                    continue

                payload = msg.get("payload", msg)
                starting = asyncio.create_task(
                    start_when_free(str(payload.get("remediation_id", "") or "")))

            elif msg_type == "attach":
                # A tab opened (or reloaded) over a run already going.
                if not identity:
                    await callback.on_error("Not initialized. Send init first.", recoverable=True)
                    continue
                drop_start()
                payload = msg.get("payload", msg)
                remediation_id = str(payload.get("remediation_id", "") or "")
                current = runs.get_run(identity.project_id, remediation_id)
                if current is None or not current.started_by(identity):
                    # Another person's run reads as none, so its existence is not confirmed.
                    await websocket.send_json({"type": "not_running",
                                               "payload": {"remediation_id": remediation_id}})
                    continue
                await follow(current)

            elif msg_type == "block_decision":
                if following is not None:
                    following.decide(msg.get("payload", msg))

            elif msg_type == "guidance":
                if following is not None:
                    following.add_guidance(msg.get("payload", msg).get("message", ""))

            elif msg_type == "stop":
                if following is not None and following.live:
                    # Checked first: a start that found the person's own run is
                    # replaying it to this tab (follow() names it before the replay),
                    # and that replay goes on, so this tab is attached when the run
                    # ends. Not awaited: every tab following the run hears `stopped`
                    # from it once it has written its ending and torn down.
                    following.request_stop()
                elif start_pending():
                    # The start still waits for the item's last run to tear down:
                    # nothing started, so it is dropped.
                    drop_start()
                    await websocket.send_json({"type": "stopped"})
                else:
                    await websocket.send_json({"type": "stopped"})

    except WebSocketDisconnect:
        logger.info("CodeFix WebSocket disconnected")
    except Exception as e:
        logger.exception(f"CodeFix WebSocket error: {e}")
    finally:
        PROXIED_SOCKETS.remove(websocket)
        # A start still waiting is dropped: nobody is left to follow the run it would begin.
        drop_start()
        # Detach, never cancel: the run outlives its tab, and the next tab re-attaches.
        if following is not None:
            following.detach(websocket)
