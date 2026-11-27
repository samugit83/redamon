"""The lab driver's reads and its triage run, from inside the redamon-agent container.

agent_vuln_lab.py feeds it on stdin, as wordlist_lab's run_scenarios.py feeds agent_client.py:
the container has the Neo4j driver, the graph_db package, httpx and websockets, and the host has
none of them. The account's credentials arrive by name in UI_EMAIL / UI_PASS, never on a command
line.

  docker exec -i -e UI_EMAIL -e UI_PASS redamon-agent python3 - <mode> ... < agent_vuln_lab_client.py

  cypher '<json list of {name, query, params}>'   every query in a READ transaction; one JSON object
  board <user_id> <project_id>                     the Priority Board rows (list_triage_findings) as JSON
  triage <project_id>                              one Priority Board run over /ws/cypherfix-triage;
                                                   JSON lines, exit 0 only on triage_complete

Nothing here writes the graph: the sessions are opened in READ access mode, which Neo4j enforces,
and the board is read through the triage mixin on a client whose constructor is skipped, because
Neo4jClient.__init__ runs init_schema (constraint and index writes).
"""
import asyncio
import json
import os
import sys
import time
import uuid
from urllib.parse import quote

WEBAPP = "http://webapp:3000"
TRIAGE_WS = "ws://localhost:8080/ws/cypherfix-triage"
TRIAGE_TIMEOUT_S = 60 * 60


def emit(kind, **kw):
    print(json.dumps({"t": round(time.time(), 1), "kind": kind, **kw}, ensure_ascii=False, default=str), flush=True)


def _driver():
    from neo4j import GraphDatabase
    return GraphDatabase.driver(os.environ["NEO4J_URI"],
                                auth=(os.environ["NEO4J_USER"], os.environ["NEO4J_PASSWORD"]))


def cypher(spec: list) -> None:
    import neo4j
    out = {}
    driver = _driver()
    try:
        with driver.session(default_access_mode=neo4j.READ_ACCESS) as session:
            for q in spec:
                out[q["name"]] = session.execute_read(
                    lambda tx, q=q: [r.data() for r in tx.run(q["query"], **(q.get("params") or {}))])
    finally:
        driver.close()
    print(json.dumps(out, default=str))


class _ReadOnlyDriver:
    def __init__(self, driver):
        self._driver = driver

    def session(self, **kw):
        import neo4j
        kw["default_access_mode"] = neo4j.READ_ACCESS
        return self._driver.session(**kw)


def board(user_id: str, project_id: str) -> None:
    from graph_db.neo4j_client import Neo4jClient
    driver = _driver()
    client = object.__new__(Neo4jClient)
    client.driver = _ReadOnlyDriver(driver)
    try:
        rows = client.list_triage_findings(user_id, project_id)
    finally:
        driver.close()
    print(json.dumps(rows, default=str))


def _login():
    import httpx
    c = httpx.Client(base_url=WEBAPP, timeout=120)
    c.post("/api/auth/login", json={"email": os.environ["UI_EMAIL"], "password": os.environ["UI_PASS"]}).raise_for_status()
    me = c.get("/api/auth/me").json()
    return c, (me.get("user") or me)["id"]


async def triage(project_id: str) -> int:
    import websockets
    c, uid = _login()
    session = f"avlab-triage-{uuid.uuid4().hex[:8]}"
    try:
        r = c.post("/api/agent/ws-ticket", json={"projectId": project_id, "sessionId": session,
                                                  "socket": "cypherfix-triage"})
    finally:
        c.close()
    if r.status_code != 200:
        emit("ticket_refused", status=r.status_code, body=r.text[:500])
        return 2
    ticket = r.json().get("ticket")
    url = TRIAGE_WS + (f"?ticket={quote(ticket)}" if ticket else "")
    emit("start", session=session, project=project_id)
    deadline = time.time() + TRIAGE_TIMEOUT_S
    async with websockets.connect(url, max_size=16 * 1024 * 1024, ping_interval=20, ping_timeout=120) as ws:
        async def send(typ, payload=None):
            await ws.send(json.dumps({"type": typ, "payload": payload or {}}))

        await send("init", {"user_id": uid, "project_id": project_id, "session_id": session})
        started = running = False
        while time.time() < deadline:
            try:
                msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
            except asyncio.TimeoutError:
                continue
            typ, p = msg.get("type"), msg.get("payload") or {}
            if typ == "connected" and not started:
                # A run already going on the project is attached to, not refused: its answer is ours too.
                await send("start_triage")
                started = True
                emit("start_sent")
            elif typ == "triage_phase":
                running = True
                emit("phase", phase=p.get("phase"), progress=p.get("progress"), description=p.get("description"))
            elif typ == "triage_complete":
                emit("complete", total_remediations=p.get("total_remediations"),
                     by_severity=p.get("by_severity"), summary=p.get("summary"))
                return 0
            elif typ == "stopped":
                emit(typ, p=p)
                return 3
            elif typ == "error":
                emit(typ, p=p)
                # A refusal at start (no model, a busy project) arrives recoverable, before any phase.
                if not running or p.get("recoverable") is False:
                    return 3
            elif typ not in ("pong", "thinking", "thinking_chunk", "tool_start", "tool_complete",
                             "triage_finding"):
                emit(typ or "unknown")
    emit("timeout")
    return 4


def main(argv: list) -> int:
    mode = argv[0]
    if mode == "cypher":
        cypher(json.loads(argv[1]))
    elif mode == "board":
        board(argv[1], argv[2])
    elif mode == "triage":
        return asyncio.run(triage(argv[1]))
    else:
        print(f"unknown mode {mode!r}", file=sys.stderr)
        return 64
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
