"""One real agent chat run over the agent's WebSocket, driven the way the browser drives it.

It runs INSIDE the redamon-agent container, which has httpx and websockets; the host has neither.
run_scenarios.py feeds it on stdin with the account's credentials in UI_EMAIL / UI_PASS:

  docker exec -i -e UI_EMAIL -e UI_PASS redamon-agent python3 - <mode> ... < agent_client.py

  warm <project>                          mint a chat ticket, which starts the person's sandbox
  run <project> <scenario> <prompt> [go]  one run; JSON lines on stdout
  get <project>                           the project row as JSON
  put <project> <json>                    PUT a partial project update
  create <name> <domain>                  create a project, print its id

An action run (`go`) approves every tool confirmation, phase change and fireteam member, answers a
question with "go ahead", and gives a final answer that ends on a question one "Yes, go ahead."
follow-up: an action scenario must not fail only because the model asked before scanning.

A question run (no `go`) needs no target traffic, and approving everything let a model turn a
catalog question into a 45-minute hunt for a target. It rejects every confirmation and phase
change, tells the agent once to answer from what it has, and stops the run after
QUESTION_REJECTS_MAX rejections. Every request is logged first either way, so the log shows which
tools asked.
"""
import asyncio
import json
import os
import sys
import time
import uuid

import httpx
import websockets

WEBAPP = "http://webapp:3000"
AGENT_WS = "ws://localhost:8080/ws/agent"
RUN_TIMEOUT_S = 45 * 60
OUT_HEAD = 6000
SKIPPED = {"thinking_chunk", "pong", "todo_update", "execution_step", "lats_tree_update"}
QUESTION_REJECTS_MAX = 4
QUESTION_ONLY = ("This is a question, not an engagement: answer it from what you already have, "
                 "without sending anything to a target, and finish.")


def emit(kind, **kw):
    print(json.dumps({"t": round(time.time(), 1), "kind": kind, **kw}, ensure_ascii=False, default=str), flush=True)


def client() -> httpx.Client:
    c = httpx.Client(base_url=WEBAPP, timeout=120)
    c.post("/api/auth/login", json={"email": os.environ["UI_EMAIL"], "password": os.environ["UI_PASS"]}).raise_for_status()
    return c


def user_id(c: httpx.Client) -> str:
    me = c.get("/api/auth/me").json()
    return (me.get("user") or me)["id"]


def ticket(c: httpx.Client, project: str, session: str) -> str:
    r = c.post("/api/agent/ws-ticket", json={"projectId": project, "sessionId": session, "socket": "agent"})
    if r.status_code != 200:
        emit("ticket_refused", status=r.status_code, body=r.text[:500])
        sys.exit(2)
    return r.json().get("ticket")


def _key(p: dict) -> str:
    return f"{p.get('member_id', '')}/{p.get('tool_name')}/{p.get('wave_id', '')}/{p.get('step_index', '')}"


async def run(project: str, scenario: str, prompt: str, go: bool) -> None:
    session = f"wle2e-{scenario}-{uuid.uuid4().hex[:8]}"
    c = client()
    try:
        uid = user_id(c)
        tk = ticket(c, project, session)
    finally:
        c.close()
    emit("start", scenario=scenario, session=session, project=project, prompt=prompt)
    chunks: dict[str, list[str]] = {}
    followed = False
    rejects = 0
    async with websockets.connect(AGENT_WS, max_size=64 * 1024 * 1024, ping_interval=20, ping_timeout=120) as ws:
        async def send(typ, payload):
            await ws.send(json.dumps({"type": typ, "payload": payload}))

        async def refuse(kind: str, payload: dict) -> None:
            nonlocal rejects, done_at
            rejects += 1
            emit("question_reject", what=kind, n=rejects)
            await send(kind, payload)
            if rejects == 1:
                await send("guidance", {"message": QUESTION_ONLY})
            elif rejects >= QUESTION_REJECTS_MAX:
                await send("stop", {})
                emit("harness_stop", rejects=rejects)
                done_at = done_at or time.time() + 15

        await send("init", {"user_id": uid, "project_id": project, "session_id": session, "ticket": tk})
        sent, done_at, followup_at, responses = False, None, None, 0
        deadline = time.time() + RUN_TIMEOUT_S
        while time.time() < deadline and not (done_at and time.time() > done_at):
            if followup_at and time.time() > followup_at:
                followup_at = None
                await send("query", {"question": "Yes, go ahead."})
                emit("followup_sent")
            try:
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            except asyncio.TimeoutError:
                continue
            typ, p = msg.get("type"), msg.get("payload") or {}
            if typ in SKIPPED:
                continue
            if typ == "connected" and not sent:
                await send("query", {"question": prompt})
                sent = True
                emit("query_sent")
            elif typ in ("tool_output_chunk", "fireteam_tool_output_chunk"):
                chunks.setdefault(_key(p), []).append(p.get("chunk") or "")
            elif typ in ("tool_start", "fireteam_tool_start"):
                emit("tool_start", fireteam=typ.startswith("fireteam"), member=p.get("member_id"),
                     tool=p.get("tool_name"), args=p.get("tool_args"), wave=p.get("wave_id"), step=p.get("step_index"))
            elif typ in ("tool_complete", "fireteam_tool_complete"):
                out = "".join(chunks.pop(_key(p), []))
                emit("tool_complete", fireteam=typ.startswith("fireteam"), member=p.get("member_id"),
                     tool=p.get("tool_name"), success=p.get("success"), wave=p.get("wave_id"), step=p.get("step_index"),
                     summary=(p.get("output_summary") or "")[:2000], output_head=out[:OUT_HEAD], output_len=len(out))
            elif typ == "thinking":
                emit("thinking", thought=(p.get("thought") or "")[:1500], reasoning=(p.get("reasoning") or "")[:1500])
            elif typ == "tool_confirmation_request":
                emit("confirm_request", req=p)
                if go:
                    await send("tool_confirmation", {"decision": "approve"})
                else:
                    await refuse("tool_confirmation", {"decision": "reject"})
            elif typ == "approval_request":
                emit("approval_request", req=p)
                if go:
                    await send("approval", {"decision": "approve"})
                else:
                    await refuse("approval", {"decision": "abort"})
            elif typ == "question_request":
                emit("question_request", req=p)
                await send("answer", {"answer": "Use your own judgement and go ahead: this is an authorized local lab."
                                      if go else QUESTION_ONLY})
            elif typ == "fireteam_member_awaiting_confirmation":
                emit("member_confirm_request", req=p)
                member = {"wave_id": p.get("wave_id"), "member_id": p.get("member_id")}
                if go:
                    await send("fireteam_member_confirmation", {**member, "decision": "approve"})
                else:
                    await refuse("fireteam_member_confirmation", {**member, "decision": "reject"})
            elif typ == "response":
                answer = p.get("answer") or ""
                responses += 1
                emit("response", answer=answer, task_complete=p.get("task_complete"),
                     phase=p.get("phase"), iterations=p.get("iteration_count"))
                if go and not followed and not p.get("task_complete") and "?" in answer[-400:]:
                    # The run that asked is still closing: a query sent now can be refused.
                    followed = True
                    followup_at = time.time() + 15
                    continue
                done_at = done_at or time.time() + 20
            elif typ in ("task_complete", "stopped"):
                emit(typ, p=p)
                # With a follow-up planned, the first run's end is not the end: wait for its answer.
                if not (followed and responses < 2):
                    done_at = done_at or time.time() + 10
            elif typ == "error":
                emit("error", p=p)
                if not p.get("recoverable", True):
                    done_at = done_at or time.time() + 5
            else:
                emit(typ, p={k: (v if len(json.dumps(v, default=str)) < 2000 else "...") for k, v in p.items()})
        else:
            if not done_at:
                emit("timeout")
    emit("end", scenario=scenario, session=session)


def main(argv: list[str]) -> None:
    mode = argv[0]
    if mode == "run":
        asyncio.run(run(argv[1], argv[2], argv[3], len(argv) > 4 and argv[4] == "go"))
        return
    c = client()
    try:
        if mode == "warm":
            ticket(c, argv[1], f"wle2e-warm-{uuid.uuid4().hex[:8]}")
            emit("ticket_ok")
        elif mode == "get":
            print(json.dumps(c.get(f"/api/projects/{argv[1]}").json()))
        elif mode == "put":
            r = c.put(f"/api/projects/{argv[1]}", json=json.loads(argv[2]))
            print(json.dumps({"status": r.status_code, "body": r.text[:300]}))
            sys.exit(0 if r.status_code == 200 else 3)
        elif mode == "create":
            r = c.post("/api/projects", json={"name": argv[1], "targetDomain": argv[2]})
            r.raise_for_status()
            print(r.json()["id"])
    finally:
        c.close()


if __name__ == "__main__":
    main(sys.argv[1:])
