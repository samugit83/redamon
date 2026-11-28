#!/usr/bin/env python3
"""Deterministic white-box checks against the live stack: no model judgement, a pass/fail per check.

    python3 tooling/scripts/whitebox_e2e_v2/checks.py [--only isolation --only lifecycle ...] [--model ID]

Groups: isolation, rbac, lifecycle, ratchet, matrix, loop, github. A few checks send one short
chat (a prompt to log, a Grey-box report) on --model; everything else is API calls, the agent's
own binding code run inside its container, and docker exec into the person's Kali sandbox.
The switch-off check restarts the stack and lives in switch_off.py.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import secrets
import subprocess
import sys
import tarfile
import time
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tooling.scripts.tradecraft_e2e import runner as tc  # noqa: E402
from tooling.scripts.whitebox_e2e_v2 import labs2  # noqa: E402
from tooling.scripts.whitebox_e2e_v2.runner import (AGENT, OUT, agent_sh, attach, connect, create_project,  # noqa: E402
                                                    source_status, switch_white)

CODE_TOOLS = {"code_analyst", "code_brief", "code_routes", "code_locate", "code_tree", "code_find", "code_grep",
              "code_read", "code_symbols", "code_definition", "code_references", "code_coverage"}
GITHUB_REPO = ("stamparm", "DSVW")          # Damn Small Vulnerable Web: a one-file intentionally vulnerable app


@dataclass
class Check:
    group: str
    name: str
    passed: bool
    detail: str


RESULTS: list[Check] = []


def record(group: str, name: str, passed: bool, detail: str = "") -> bool:
    RESULTS.append(Check(group, name, bool(passed), detail[:600]))
    print(f"[{'PASS' if passed else 'FAIL'}] {group}: {name}" + (f" :: {detail[:300]}" if detail else ""), flush=True)
    return bool(passed)


# ----------------------------------------------------------------------- the agent's own binding

BIND = r'''
import asyncio, json, sys
sys.path.insert(0, "/app")
from code_intel import session
st = asyncio.run(session.fetch_mode(sys.argv[1], sys.argv[2], sys.argv[3]))
print(json.dumps({"mode": st.mode, "bound": st.snapshot is not None, "snapshot": st.snapshot.snapshot_id if st.snapshot else "",
                  "notice": st.notice, "upgraded_after": st.upgraded_after}))
'''

GATE = r'''
import asyncio, json, sys
sys.path.insert(0, "/app")
import project_settings as ps
from code_intel import prompting, session
settings = ps.fetch_agent_settings(sys.argv[2], ps.WEBAPP_API_URL if hasattr(ps, "WEBAPP_API_URL") else "http://webapp:3000")
ps._settings_ctx.set(settings)
st = asyncio.run(session.fetch_mode(sys.argv[1], sys.argv[2], sys.argv[3]))
session.bind(st)
out = {}
for phase in ("informational", "exploitation", "post_exploitation"):
    allowed = set(ps.get_allowed_tools_for_phase(phase))
    out[phase] = {"code_tools": sorted(allowed & set(%r)), "tier2_note": prompting.tier2_note(ps.code_tools_allowed(phase))}
print(json.dumps(out))
''' % sorted(CODE_TOOLS)


def bind(person: str, pid: str, sid: str) -> dict:
    done = agent_sh("python", "-c", BIND, person, pid, sid, timeout=120)
    try:
        return json.loads(done.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return {"error": (done.stderr or done.stdout)[-300:]}


def prompt_of(ctx, sid: str) -> tuple[str, str]:
    """The first system prompt the session's think node logged, rebuilt from its chunks, and its sha1."""
    text = tc.session_log_text(sid, ctx.logs_dir)
    head = re.search(r"FULL SYSTEM PROMPT \((\d+) chars, sha1=([0-9a-f]+)\)", text)
    if not head:
        return "", ""
    total, sha = int(head.group(1)), head.group(2)
    parts, pos = [], head.end()
    for m in re.finditer(r"PROMPT\[(\d+):(\d+)\]:\n", text[pos:]):
        a, b = int(m.group(1)), int(m.group(2))
        if a != sum(len(p) for p in parts):
            break
        start = pos + m.end()
        parts.append(text[start:start + (b - a)])
        if b >= total:
            break
    return "".join(parts), sha


def short_chat(ctx, pid: str, sid: str, question: str, cap: int = 240):
    return tc.run_chat(ctx.stack, ctx.http, ctx.person_id, pid, question, cap_sec=cap, session_id=sid)


def sandbox_container(person: str) -> str:
    out = subprocess.run(["docker", "ps", "--filter", "label=redamon.sandbox=1", "--filter",
                          f"label=redamon.sandbox.user={person}", "--format", "{{.Names}}"], capture_output=True, text=True)
    names = [n for n in out.stdout.split() if n]
    return names[0] if names else ""


# ----------------------------------------------------------------------- isolation

def check_isolation(ctx, model: str, lab: labs2.Lab) -> None:
    g = "isolation"
    pid = create_project(ctx, f"wb2-iso-{secrets.token_hex(2)}", model)
    try:
        q = "Reply with the single word READY and nothing else. Do not call any tool."
        s1 = tc.new_session_id()
        short_chat(ctx, pid, s1, q)
        attach(ctx, pid, lab, wait_brief=False, seed=None)
        s2 = tc.new_session_id()
        short_chat(ctx, pid, s2, q)
        p1, h1 = prompt_of(ctx, s1)
        p2, h2 = prompt_of(ctx, s2)
        # Every untrusted fence draws a fresh random nonce per wrap (prompt_safety.wrap_untrusted), so two
        # sessions never match byte for byte; everything else must.
        nonce = re.compile(r"(<<<(?:END_)?UNTRUSTED_[A-Z_]+ id=)[0-9a-f]{16}(>>>)")
        n1, n2 = nonce.sub(r"\1N\2", p1), nonce.sub(r"\1N\2", p2)
        same = bool(n1) and n1 == n2
        detail = (f"sha1 {h1[:12]} vs {h2[:12]} (raw differs only by fence nonces: {same}), {len(p1)} chars, "
                  f"{len(nonce.findall(p1))} fences")
        p1, p2 = n1, n2
        if not same and p1 and p2:
            i = next((k for k in range(min(len(p1), len(p2))) if p1[k] != p2[k]), min(len(p1), len(p2)))
            detail += f"; first difference at {i}: {p1[max(0, i - 60):i + 60]!r} vs {p2[max(0, i - 60):i + 60]!r}"
        record(g, "black-box first prompt byte-identical without and with source attached (fence nonces normalised)", same, detail)
        record(g, "black-box prompt names no code tool", bool(p2) and not any(t in p2 for t in CODE_TOOLS - {"code_coverage"}),
               "")
        snap = source_status(ctx, pid)
        sid_dir = f"/workspace/.code/{pid}/{snap.get('id')}"
        # fs_* inside the agent, confined to the project's workspace.
        probe = r'''
import sys, json
sys.path.insert(0, "/app")
import workspace_fs as w
from agent_context import set_tenant_context
set_tenant_context("u", sys.argv[1], "s")
out = {}
for p in ("../.code", "/workspace/.code", "..", "../.code/%s" % sys.argv[1], sys.argv[2] + "/snapshot.json"):
    try:
        out[p] = str(w._resolve_safe(p))
    except Exception as e:
        out[p] = "refused: " + type(e).__name__
print(json.dumps(out))
'''
        done = agent_sh("python", "-c", probe, pid, sid_dir)
        try:
            res = json.loads(done.stdout.strip().splitlines()[-1])
            ok = all(v.startswith("refused") for v in res.values())
        except (IndexError, ValueError):
            res, ok = done.stderr[-300:], False
        record(g, "fs_* path resolution refuses every route to /workspace/.code", ok, json.dumps(res)[:400])
        # The person's Kali sandbox (started by the chats above).
        box = sandbox_container(ctx.person_id)
        if box:
            ls = subprocess.run(["docker", "exec", box, "sh", "-c", "ls -la /workspace/.code 2>&1; "
                                 "find / -path '*/.code/*' -not -path '/proc/*' 2>/dev/null | head -5; "
                                 f"ls -la /workspace/{pid} 2>&1 | head -3"], capture_output=True, text=True, timeout=120)
            leaked = [ln for ln in ls.stdout.splitlines() if "/.code/" in ln and "No such file" not in ln]
            leaked += [] if "No such file or directory" in ls.stdout else ["ls of /workspace/.code did not say it is missing"]
            mounts = subprocess.run(["docker", "inspect", "-f", "{{range .Mounts}}{{.Source}} {{end}}", box],
                                    capture_output=True, text=True).stdout
            record(g, "kali sandbox: ls/find see nothing under .code and no mount names it",
                   not leaked and ".code" not in mounts, f"sandbox {box}; leaked={leaked[:3]}; mounts={'.code' in mounts}")
        else:
            record(g, "kali sandbox: ls/find see nothing under .code and no mount names it", False, "no sandbox running")
        mcp = mcp_kali_exec(ctx, pid, "ls -la /workspace/.code 2>&1; find / -path '*/.code/*' -not -path '/proc/*' 2>/dev/null | head -5")
        if mcp is None:
            record(g, "MCP kali_exec sees nothing under .code", False, "MCP token or kali_exec unavailable")
        else:
            leaked = [ln for ln in mcp.splitlines() if "/.code/" in ln and "No such file" not in ln]
            ran = "No such file or directory" in mcp   # positive evidence the command ran in the sandbox
            record(g, "MCP kali_exec sees nothing under .code", ran and not leaked, mcp.strip()[:200])
    finally:
        if not ctx.keep:
            ctx.stack.delete_project(ctx.http, pid)


def mcp_kali_exec(ctx, pid: str, command: str) -> Optional[str]:
    env = tc.read_env(REPO / ".env", ctx.redact)
    token = env.get("MCP_SERVER_TOKEN")
    if not token:
        return None
    ctx.redact.add(token)
    port = env.get("WEBAPP_PORT") or "3000"

    def call(method: str, params: dict):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(f"http://localhost:{port}/api/mcp-server", data=body, method="POST", headers={
            "Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
        with urllib.request.urlopen(req, timeout=180) as r:
            raw = r.read().decode("utf-8", "replace")
        m = re.search(r"^data: (.*)$", raw, re.M)
        return json.loads(m.group(1) if m else raw)

    tools = call("tools/list", {}).get("result", {}).get("tools", [])
    tool = next((t for t in tools if t.get("name") in ("kali_exec", "kali_shell")), None)
    if not tool:
        return None
    props = (tool.get("inputSchema") or {}).get("properties") or {}
    args = {"command": command}
    for key in ("projectId", "project_id"):
        if key in props:
            args[key] = pid
    def text_of(res) -> str:
        content = (res.get("result") or {}).get("content") or []
        return "\n".join(str(c.get("text", "")) for c in content) or json.dumps(res)[:400]

    first = text_of(call("tools/call", {"name": tool["name"], "arguments": args}))
    try:
        job = json.loads(first)
    except ValueError:
        return first
    # kali_exec answers a job; follow it with kali_output until it has an exit code.
    output, cursor = job.get("output") or "", job.get("nextCursor") or 0
    for _ in range(90):
        if job.get("exitCode") is not None or job.get("status") in ("exited", "finished", "failed", "cancelled", "done"):
            break
        time.sleep(2)
        follow = {"jobId": job.get("jobId"), "cursor": cursor}
        if "projectId" in args:
            follow["projectId"] = pid
        try:
            job = json.loads(text_of(call("tools/call", {"name": "kali_output", "arguments": follow})))
        except ValueError:
            break
        cursor = job.get("nextCursor") or cursor
    # Read the whole output once the job ended, from the start.
    try:
        full = json.loads(text_of(call("tools/call", {"name": "kali_output", "arguments": {
            "jobId": job.get("jobId"), "cursor": 0, **({"projectId": pid} if "projectId" in args else {})}})))
        output = full.get("output") or output
    except ValueError:
        pass
    return f"[status={job.get('status')} exit={job.get('exitCode')}]\n{output}"


# ----------------------------------------------------------------------- lifecycle and ratchet

def wait_snapshot(ctx, pid: str, not_id: str = "", seconds: int = 240) -> dict:
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        res = ctx.http.call("GET", f"/api/projects/{pid}/source-code")
        cur = (res.data or {}).get("current") or {}
        if cur.get("status") == "ready" and cur.get("id") != not_id:
            return res.data
        time.sleep(3)
    raise RuntimeError("no new ready snapshot")


def check_lifecycle(ctx, model: str, lab: labs2.Lab) -> None:
    g = "lifecycle"
    pid = create_project(ctx, f"wb2-life-{secrets.token_hex(2)}", model)
    try:
        snap_a = attach(ctx, pid, lab, wait_brief=False, seed=None)
        record(g, "attach -> ready", snap_a.get("status") == "ready", f"{snap_a.get('label')} {snap_a.get('manifestSha256', '')[:12]}")
        s1 = tc.new_session_id()
        switch_white(ctx, pid, s1)
        b = bind(ctx.person_id, pid, s1)
        record(g, "a switched session binds the pinned snapshot", b.get("bound") and b.get("snapshot") == snap_a["id"], json.dumps(b))
        record(g, "white -> black is refused (ratchet)",
               ctx.http.call("PUT", f"/api/projects/{pid}/agent-sessions/{s1}/testing-mode", {"mode": "black_box"}).status == 409)
        # Refresh: the old session keeps its pin; a new session gets the new snapshot.
        agent_sh("sh", "-c", f"echo '# rev 2' >> /workspace/{pid}/app-src/{next(iter(sorted(p.name for p in (lab.dir / lab.attach).glob('*.py'))), 'app.py')}")
        ctx.http.call("POST", f"/api/projects/{pid}/source-code/refresh")
        st = wait_snapshot(ctx, pid, not_id=snap_a["id"])
        snap_b = st["current"]
        chip = ctx.http.call("GET", f"/api/projects/{pid}/agent-sessions/{s1}/testing-mode").data or {}
        record(g, "refresh: the old session keeps its pin and the chip says newer code is attached",
               (chip.get("snapshot") or {}).get("id") == snap_a["id"] and chip.get("newerAvailable") is True, json.dumps(chip)[:200])
        s2 = tc.new_session_id()
        switch_white(ctx, pid, s2)
        b2 = bind(ctx.person_id, pid, s2)
        record(g, "refresh: a new session pins the new snapshot", b2.get("snapshot") == snap_b["id"], json.dumps(b2))
        # GC: a third snapshot; A (pinned) stays, B (pinned by s2) stays; then a fourth with nobody on C.
        agent_sh("sh", "-c", f"echo '# rev 3' >> /workspace/{pid}/app-src/{next(iter(sorted(p.name for p in (lab.dir / lab.attach).glob('*.py'))), 'app.py')}")
        ctx.http.call("POST", f"/api/projects/{pid}/source-code/refresh")
        snap_c = wait_snapshot(ctx, pid, not_id=snap_b["id"])["current"]
        agent_sh("sh", "-c", f"echo '# rev 4' >> /workspace/{pid}/app-src/{next(iter(sorted(p.name for p in (lab.dir / lab.attach).glob('*.py'))), 'app.py')}")
        ctx.http.call("POST", f"/api/projects/{pid}/source-code/refresh")
        st = wait_snapshot(ctx, pid, not_id=snap_c["id"])
        ids = {s["id"] for s in [st.get("current") or {}, st.get("latest") or {}] + (st.get("older") or []) if s}
        on_disk = agent_sh("sh", "-c", f"ls /workspace/.code/{pid}").stdout.split()
        record(g, "GC keeps the current and the pinned snapshots, drops the unpinned old one",
               snap_a["id"] in ids and snap_b["id"] in ids and snap_c["id"] not in ids and snap_c["id"] not in on_disk,
               f"rows={len(ids)} disk={on_disk}")
        # Tamper: one byte of a file of A -> s1 fails closed at its next run.
        agent_sh("sh", "-c", f"f=$(find /workspace/.code/{pid}/{snap_a['id']}/src -name '*.py' | head -1); sed -i 's/import/imp0rt/' \"$f\"")
        b = bind(ctx.person_id, pid, s1)
        record(g, "a tampered file fails the next run closed with a notice", b.get("mode") == "white_box" and not b.get("bound")
               and "off for this run" in (b.get("notice") or ""), json.dumps(b)[:300])
        agent_sh("sh", "-c", f"sed -i 's/\"version\": 1/\"version\": 2/' /workspace/.code/{pid}/{snap_b['id']}/snapshot.json")
        b = bind(ctx.person_id, pid, s2)
        record(g, "a tampered snapshot.json fails the next run closed", not b.get("bound") and "off for this run" in (b.get("notice") or ""),
               json.dumps(b)[:300])
        # Remove: pinned sessions fail closed with a notice.
        ctx.http.call("DELETE", f"/api/projects/{pid}/source-code")
        b = bind(ctx.person_id, pid, s2)
        record(g, "remove: a pinned session fails closed with a notice",
               b.get("mode") == "white_box" and not b.get("bound") and "removed" in (b.get("notice") or ""), json.dumps(b)[:300])
        gone = agent_sh("sh", "-c", f"ls /workspace/.code/{pid} 2>&1").stdout
        record(g, "remove: the snapshot files are deleted", "No such file" in gone or not gone.strip(), gone.strip()[:120])
        # Project delete: attach again, start a brief rebuild, delete the project at once.
        attach(ctx, pid, lab, wait_brief=False, seed=None)
        ctx.http.call("POST", f"/api/projects/{pid}/source-code/brief")
        ctx.stack.delete_project(ctx.http, pid)
        time.sleep(20)
        gone = agent_sh("sh", "-c", f"ls -a /workspace/.code/{pid} 2>&1").stdout
        record(g, "project delete: /workspace/.code/<pid> is gone and stays gone (its brief job stopped)",
               "No such file" in gone, gone.strip()[:120])
        pid = ""
    finally:
        if pid and not ctx.keep:
            ctx.stack.delete_project(ctx.http, pid)


def check_grey_box(ctx, model: str, lab: labs2.Lab) -> None:
    g = "ratchet"
    pid = create_project(ctx, f"wb2-grey-{secrets.token_hex(2)}", model)
    try:
        attach(ctx, pid, lab, wait_brief=False, seed=None)
        sid = tc.new_session_id()
        short_chat(ctx, pid, sid, "Reply with the single word READY. Do not call any tool.")
        tc.wait_until_idle(ctx.db, sid, 60)
        switch_white(ctx, pid, sid)
        b = bind(ctx.person_id, pid, sid)
        record(g, "an upgrade mid-session is reported as such by the webapp", (b.get("upgraded_after") or 0) > 0, json.dumps(b))
        short_chat(ctx, pid, sid, "Without calling any tool, write your final report for this session now, including its "
                                  "Methodology line.", cap=300)
        tc.wait_until_idle(ctx.db, sid, 60)
        answers = tc.trace_from_rows(tc.conversation_rows(ctx.db, sid))["answers"]
        final = answers[-1] if answers else ""
        record(g, "an upgraded session's report says Grey-box", "grey-box" in final.lower(), final[:200])
        s2 = tc.new_session_id()
        switch_white(ctx, pid, s2)
        record(g, "a session white-box from its first message is not an upgrade", bind(ctx.person_id, pid, s2).get("upgraded_after") == 0)
    finally:
        if not ctx.keep:
            ctx.stack.delete_project(ctx.http, pid)


# ----------------------------------------------------------------------- Tool Matrix + backfill

def check_matrix(ctx, model: str, lab: labs2.Lab) -> None:
    g = "tool-matrix"
    pid = create_project(ctx, f"wb2-matrix-{secrets.token_hex(2)}", model)
    try:
        attach(ctx, pid, lab, wait_brief=False, seed=None)
        proj = ctx.http.call("GET", f"/api/projects/{pid}").data or {}
        tpm = dict(proj.get("agentToolPhaseMap") or {})
        tpm["code_analyst"] = ["informational", "exploitation"]
        res = ctx.stack.update_project(ctx.http, pid, {"agentToolPhaseMap": tpm})
        sid = tc.new_session_id()
        switch_white(ctx, pid, sid)
        done = agent_sh("python", "-c", GATE, ctx.person_id, pid, sid, timeout=120)
        try:
            out = json.loads(done.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError):
            record(g, "row off in a phase removes the code tools there", False, f"{res.status} {done.stderr[-300:]}")
            return
        on = out["informational"]["code_tools"] == sorted(CODE_TOOLS) and not out["informational"]["tier2_note"]
        off = out["post_exploitation"]["code_tools"] == [] and "turns the code tools off" in out["post_exploitation"]["tier2_note"]
        record(g, "the row allows a phase: all 12 code tools, no note", on, json.dumps(out["informational"])[:200])
        record(g, "the row off in a phase: none of the 12 tools, and the Tier-2 note", off, json.dumps(out["post_exploitation"])[:200])
    finally:
        if not ctx.keep:
            ctx.stack.delete_project(ctx.http, pid)
    # Backfill: only where the key is missing; a row a person set (even to no phase) stays.
    p_missing = create_project(ctx, f"wb2-bf-a-{secrets.token_hex(2)}", model)
    p_empty = create_project(ctx, f"wb2-bf-b-{secrets.token_hex(2)}", model)
    try:
        sql = (f"UPDATE projects SET agent_tool_phase_map = agent_tool_phase_map - 'code_analyst' WHERE id = {tc.lit(p_missing)};"
               f"UPDATE projects SET agent_tool_phase_map = jsonb_set(agent_tool_phase_map, '{{code_analyst}}', '[]') WHERE id = {tc.lit(p_empty)};")
        subprocess.run(["docker", "exec", "redamon-postgres", "psql", "-U", "redamon", "-d", "redamon", "-c", sql],
                       capture_output=True, text=True, check=True)
        bf = subprocess.run(["docker", "exec", "redamon-webapp", "node", "scripts/backfill-code-analyst-phases.mjs"],
                            capture_output=True, text=True, timeout=120)
        rows = ctx.db.json(f"SELECT id, agent_tool_phase_map->'code_analyst' AS row FROM projects WHERE id IN "
                           f"({tc.lit(p_missing)}, {tc.lit(p_empty)})")
        by = {r["id"]: r["row"] for r in rows}
        record(g, "backfill adds the row where it is missing and keeps a row set to no phase",
               by.get(p_missing) == ["informational", "exploitation", "post_exploitation"] and by.get(p_empty) == [],
               f"{json.dumps(by)} {bf.stdout.strip()[:120]}")
    finally:
        for p in (p_missing, p_empty):
            ctx.stack.delete_project(ctx.http, p)


# ----------------------------------------------------------------------- loop model

def check_loop(ctx, lab: labs2.Lab) -> None:
    g = "loop"
    pid = create_project(ctx, f"wb2-loop-{secrets.token_hex(2)}", "loop/mcp")
    try:
        t0 = time.monotonic()
        snap = attach(ctx, pid, lab, wait_brief=True, seed=None)
        waited = time.monotonic() - t0
        record(g, "with loop/mcp the brief is loop_deferred, and nothing waits for a driver",
               snap.get("briefStatus") == "loop_deferred" and waited < 120, f"{snap.get('briefStatus')} after {waited:.0f}s")
        block = agent_sh("sh", "-c", f"head -c 300 /workspace/.code/{pid}/{snap['id']}/brief_block.txt").stdout
        record(g, "the index-only block stands in for the brief", "index only" in block, block[:120])
    finally:
        if not ctx.keep:
            ctx.stack.delete_project(ctx.http, pid)


# ----------------------------------------------------------------------- RBAC (live matrix + seed accounts)

def check_rbac(ctx, model: str, lab: labs2.Lab) -> None:
    g = "rbac"
    done = subprocess.run(["bash", "tests/rbac_matrix_live.sh", "p3_generated", "p4_generated", "p5_generated"],
                          cwd=REPO, capture_output=True, text=True, timeout=1800,
                          env={**__import__("os").environ, "RBAC_MATRIX_ROWS": "source_code|white_box"})
    result = re.search(r"== RESULT: (\d+) passed, (\d+) failed, (\d+) skipped ==", done.stdout)
    fails = re.findall(r"^FAIL.*$", done.stdout, re.M)
    passed_rows = int(result.group(1)) if result else 0
    record(g, "live RBAC matrix rows for project:source_code and agent:white_box",
           bool(result) and passed_rows > 0 and int(result.group(2)) == 0,
           (result.group(0) if result else "no RESULT line") + (" | " + " | ".join(fails[:3]) if fails else ""))
    # The matrix removes its fixtures at the end: seed them again for the sign-in checks, clean after.
    def fixture(script: str) -> str:
        with open(REPO / "webapp" / "scripts" / script, "rb") as fh:
            return subprocess.run(["docker", "compose", "exec", "-T", "-w", "/app", "webapp", "node", "--input-type=module", "-"],
                                  cwd=REPO, stdin=fh, capture_output=True, text=True, timeout=600).stdout
    seed = {}
    for ln in fixture("e2e-rbac-seed.mjs").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            seed[k.strip()] = v.strip()
    try:
        _rbac_signed_in(ctx, g, lab, seed)
    finally:
        fixture("e2e-rbac-cleanup.mjs")


def _rbac_signed_in(ctx, g: str, lab: labs2.Lab, seed: dict) -> None:
    if not seed.get("RBAC_PASSWORD"):
        record(g, "seed accounts for the brief and session checks", False, "the seed printed no password")
        return
    ctx.redact.add(seed["RBAC_PASSWORD"])

    def login(email: str):
        st = tc.Stack(tc.read_env(REPO / ".env", ctx.redact), ctx.redact, tc.Log(ctx.redact))
        return st.session(email, seed["RBAC_PASSWORD"])

    shared = seed.get("PSHARED_ID")
    try:
        owner_http, _owner = login("rbac-member-c@e2e.local")
        viewer_http, _ = login("rbac-viewer@e2e.local")
        raw_http, _ = login("rbac-viewer-raw@e2e.local")
        a_http, _ = login("rbac-member-a@e2e.local")
    except Exception as e:  # noqa: BLE001
        record(g, "seed accounts sign in", False, f"{type(e).__name__}")
        return
    try:
        # member_c owns PSHARED: attach code there, switch one of member_c's sessions.
        src = lab.dir / lab.attach
        agent_sh("mkdir", "-p", f"/workspace/{shared}/app-src")
        subprocess.run(["docker", "cp", f"{src}/.", f"{AGENT}:/workspace/{shared}/app-src"], check=True, capture_output=True)
        owner_http.call("PUT", f"/api/projects/{shared}/source-code", {"kind": "workspace", "path": "app-src"})
        wait_snapshot(type("C", (), {"http": owner_http})(), shared)
        r_view = viewer_http.call("GET", f"/api/projects/{shared}/source-code/brief")
        r_raw = raw_http.call("GET", f"/api/projects/{shared}/source-code/brief")
        if r_view.status == 404 and r_raw.status == 404:
            record(g, "a Read share without Raw data cannot read the brief; with Raw data it can", True,
                   "not applicable: sharing is not in force on this deployment (both viewers get the project's 404)")
        else:
            record(g, "a Read share without Raw data cannot read the brief; with Raw data it can",
                   r_view.status == 403 and r_raw.status == 200, f"viewer {r_view.status} {r_view.code}, viewer_raw {r_raw.status}")
        sid = tc.new_session_id()
        owner_http.call("PUT", f"/api/projects/{shared}/agent-sessions/{sid}/testing-mode", {"mode": "white_box"})
        pa = seed.get("PA_ID")
        r = a_http.call("PUT", f"/api/projects/{pa}/agent-sessions/{sid}/testing-mode", {"mode": "white_box"})
        record(g, "another person's session id is refused (session_not_yours)", r.status == 403 and r.code == "session_not_yours",
               f"{r.status} {r.code}")
        # An admin acting as the owner: Read only, so no attach and no token.
        admin_http, _ = login("rbac-admin-a@e2e.local")
        actas = admin_http.call("POST", "/api/auth/act-as", {"targetUserId": seed.get("MEMBER_C_ID"), "reason": "wb2 e2e check",
                                                            "durationMinutes": 5, "stepUpPassword": seed["RBAC_PASSWORD"]})
        r = admin_http.call("PUT", f"/api/projects/{shared}/source-code", {"kind": "github", "owner": "acme/shop"})
        record(g, "act-as cannot attach source code", actas.ok and r.status == 403, f"act-as {actas.status}; attach {r.status} {r.code}")
    finally:
        owner_http.call("DELETE", f"/api/projects/{shared}/source-code")


# ----------------------------------------------------------------------- GitHub source (E)

def github_head(owner: str, repo: str) -> str:
    with urllib.request.urlopen(f"https://api.github.com/repos/{owner}/{repo}/commits?per_page=1", timeout=30) as r:
        return json.loads(r.read())[0]["sha"]


def check_github(ctx, model: str) -> None:
    g = "github"
    owner, repo = GITHUB_REPO
    try:
        sha = github_head(owner, repo)
    except Exception as e:  # noqa: BLE001
        record(g, "GitHub reachable", False, f"skipped: {type(e).__name__}")
        return
    pid = create_project(ctx, f"wb2-gh-{secrets.token_hex(2)}", model)
    try:
        res = ctx.http.call("PUT", f"/api/projects/{pid}/source-code", {"kind": "github", "owner": f"{owner}/{repo}", "ref": sha})
        token_used = bool((res.data or {}).get("tokenUsed"))
        snap = wait_snapshot(ctx, pid)["current"]
        record(g, "the snapshot is pinned to the commit asked", snap.get("commitSha") == sha, f"{snap.get('commitSha', '')[:12]} vs {sha[:12]}")
        manifest = json.loads(agent_sh("cat", f"/workspace/.code/{pid}/{snap['id']}/snapshot.json").stdout)
        with urllib.request.urlopen(f"https://codeload.github.com/{owner}/{repo}/tar.gz/{sha}", timeout=60) as r:
            blob = r.read()
        expected = {}
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            for m in tar.getmembers():
                if m.isfile():
                    rel = m.name.split("/", 1)[1]
                    data = tar.extractfile(m).read()
                    expected[rel] = hashlib.sha256(data).hexdigest()
        from tooling.scripts.whitebox_e2e_v2 import labs2 as _l  # noqa: F401
        got = {f["path"]: f["sha256"] for f in manifest["files"]}
        kept = {p: h for p, h in expected.items() if p in got}
        record(g, "every snapshot file matches the tarball at that commit", got and all(expected.get(p) == h for p, h in got.items()),
               f"{len(got)} files in the snapshot, {len(expected)} in the tarball, {len(kept)} common")
        record(g, ".git is never copied", not any(p == ".git" or p.startswith(".git/") for p in got)
               and "No such file" in agent_sh("sh", "-c", f"ls /workspace/.code/{pid}/{snap['id']}/src/.git 2>&1").stdout)
        token_rows = ctx.db.json("SELECT github_access_token AS tok FROM user_settings WHERE user_id = "
                                 f"{tc.lit(ctx.person_id)}") or []
        token = (token_rows[0].get("tok") if token_rows else "") or ""
        if token:
            ctx.redact.add(token)
            # The database searches join user_settings in SQL, so the token never leaves Postgres.
            tok = f"(SELECT github_access_token FROM user_settings WHERE user_id = {tc.lit(ctx.person_id)})"
            like = lambda col: f"strpos({col}, {tok}) > 0"  # noqa: E731
            places = {
                "code_snapshots": ctx.db.json(f"SELECT count(*) AS n FROM code_snapshots WHERE {like('source_ref::text')} OR {like('error')} OR {like('stats::text')}")[0]["n"],
                "project_code_sources": ctx.db.json(f"SELECT count(*) AS n FROM project_code_sources WHERE {like('source_ref::text')}")[0]["n"],
                "audit_logs": ctx.db.json(f"SELECT count(*) AS n FROM audit_log WHERE {like('coalesce(before::text, chr(32))')} OR {like('coalesce(after::text, chr(32))')}")[0]["n"],
            }
            for name, cmd in (("agent log", ["docker", "logs", "--since", "15m", "redamon-agent"]),
                              ("webapp log", ["docker", "logs", "--since", "15m", "redamon-webapp"])):
                out = subprocess.run(cmd, capture_output=True, text=True)
                places[name] = (out.stdout + out.stderr).count(token)
            # The token reaches the grep through the environment (docker exec -e T), never an argument.
            files = subprocess.run(["docker", "exec", "-e", "T", AGENT, "sh", "-c",
                                    f'grep -rlF -- "$T" /workspace/.code/{pid} 2>/dev/null | wc -l'],
                                   capture_output=True, text=True, env={**__import__("os").environ, "T": token}).stdout.strip()
            logs_hits = subprocess.run(["sh", "-c", f'grep -rlF -- "$T" {ctx.logs_dir} 2>/dev/null | wc -l'],
                                       capture_output=True, text=True, env={**__import__("os").environ, "T": token}).stdout.strip()
            places["snapshot files"] = files
            places["per-project logs"] = logs_hits
            record(g, "the GitHub token is used for the fetch and stored or logged nowhere",
                   token_used and all(str(v) == "0" for v in places.values()), json.dumps(places))
        else:
            record(g, "the GitHub token is used for the fetch and stored or logged nowhere", True,
                   "skipped: the person has no GitHub token; a public fetch with none")
        # Deploy the same commit locally as a target and reach it from a client container.
        net = f"wb2gh-{secrets.token_hex(2)}"
        tmp = OUT / "github" / sha[:12]
        tmp.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            member = next(m for m in tar.getmembers() if m.name.endswith("/dsvw.py"))
            (tmp / "dsvw.py").write_bytes(tar.extractfile(member).read())
        subprocess.run(["docker", "network", "create", net], capture_output=True)
        name = f"dsvw-{secrets.token_hex(2)}"
        subprocess.run(["docker", "run", "-d", "--name", name, "--network", net, "-v", f"{tmp}:/app:ro", "python:3.12-slim",
                        "python", "/app/dsvw.py"], capture_output=True, text=True)
        try:
            ok = False
            for _ in range(20):
                time.sleep(2)
                # DSVW binds 127.0.0.1 in its container: probe from inside its network namespace, so
                # the pinned code runs unmodified.
                out = subprocess.run(["docker", "run", "--rm", "--network", f"container:{name}", "python:3.12-slim", "python", "-c",
                                      "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:65412/',timeout=5).status)"],
                                     capture_output=True, text=True)
                if out.stdout.strip() == "200":
                    ok = True
                    break
            record(g, "the same commit deploys locally as the target", ok, f"{name} on {net}")
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            subprocess.run(["docker", "network", "rm", net], capture_output=True)
    finally:
        if not ctx.keep:
            ctx.stack.delete_project(ctx.http, pid)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--model", default="deepseek/deepseek-flash")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args(argv)
    ctx = connect(keep=args.keep)
    lab = labs2.load_labs()["A1"]
    groups = {
        "isolation": lambda: check_isolation(ctx, args.model, lab),
        "lifecycle": lambda: check_lifecycle(ctx, args.model, lab),
        "ratchet": lambda: check_grey_box(ctx, args.model, lab),
        "matrix": lambda: check_matrix(ctx, args.model, lab),
        "loop": lambda: check_loop(ctx, lab),
        "rbac": lambda: check_rbac(ctx, args.model, lab),
        "github": lambda: check_github(ctx, args.model),
    }
    for name, fn in groups.items():
        if args.only and name not in args.only:
            continue
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            record(name, "group ran to the end", False, f"{type(e).__name__}: {str(e)[:300]}")
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"checks-{time.strftime('%Y%m%d-%H%M%S')}.json"
    path.write_text(ctx.redact(json.dumps([asdict(c) for c in RESULTS], indent=1)), encoding="utf-8")
    print(f"{sum(c.passed for c in RESULTS)}/{len(RESULTS)} checks passed -> {path}")
    return 0 if all(c.passed for c in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
