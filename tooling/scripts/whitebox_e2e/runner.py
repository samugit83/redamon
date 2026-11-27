#!/usr/bin/env python3
"""White-box vs black-box comparison: the same objective on the same target, one run each way.

For each lab app of ``testing/guinea_pigs/wb_code_lab`` it runs the agent twice:

  - black-box: the project as it is today (the live target only);
  - white-box: the app's source attached as the project's source code (a workspace folder), the
    chat switched to white-box before the first message, so the agent reads the code with its code
    tools while it attacks the live target.

It reads each run's trace (the oracle: the run's fake flag in the agent's answer or a tool output;
the iterations and tokens; which code tools the white-box run used and which routes its coverage
ledger reached) and writes a report comparing the two methods per lab and overall.

A live run the owner starts by hand: it needs the stack up, a real model and the internet for the
model, so it is never part of the unit gate. It drives the product's own routes as the signed-in
owner (``UI_LOGIN_USERNAME`` / ``UI_LOGIN_PASSWORD`` of ``.env``), exactly as the drawer does.

    python3 tooling/scripts/whitebox_e2e/runner.py --model <model id>
    python3 tooling/scripts/whitebox_e2e/runner.py --model <id> --only WB1          # one lab, both arms
    python3 tooling/scripts/whitebox_e2e/runner.py --model <id> --only WB2-white --keep
    python3 tooling/scripts/whitebox_e2e/runner.py --dry-run

Standard library + the tradecraft_e2e runner primitives (Http, WebSocket chat driver, Db). The
labs hold fake values only; they bind 127.0.0.1 and must never run on a server.
"""
from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tooling.scripts.tradecraft_e2e import labs, report, runner as tc  # noqa: E402
from tooling.scripts.whitebox_e2e import scenarios as scn_mod  # noqa: E402

LAB_DIR = REPO / "testing" / "guinea_pigs" / "wb_code_lab"
LAB_PROJECT = "wb-e2e"
OUT_DIR = REPO / "_local" / "whitebox-e2e" / "runs"
CODE_TOOLS = {"code_analyst", "code_brief", "code_routes", "code_locate", "code_tree", "code_find",
              "code_grep", "code_read", "code_symbols", "code_definition", "code_references", "code_coverage"}
SNAPSHOT_WAIT_SEC = 180
RUN_CAP_SEC = 900


@dataclass
class RunResult:
    scenario: str
    arm: str
    flag_found: bool = False
    iterations: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    seconds: float = 0.0
    ended: str = ""
    code_tool_calls: int = 0
    code_tools_used: list = field(default_factory=list)
    analyst_calls: int = 0
    ledger_entrypoints: list = field(default_factory=list)
    brief_status: str = ""
    error: str = ""
    session_id: str = ""


def log(redact, msg):
    print(redact(f"{time.strftime('%H:%M:%S')} [wb-e2e] {msg}"), flush=True)


def compose(*args, env=None, check=False, timeout=600):
    cmd = ["docker", "compose", "-p", LAB_PROJECT, "-f", str(LAB_DIR / "docker-compose.yml"), *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout,
                          env={**__import__("os").environ, **(env or {})})


def start_lab(flags: dict, redact) -> None:
    log(redact, "starting the white-box lab (one instance of each app)")
    done = compose("up", "-d", "--build", env=flags, timeout=900)
    if done.returncode != 0:
        raise RuntimeError(f"lab up failed: {done.stderr[-400:]}")
    # Wait for all three to be healthy.
    for _ in range(40):
        states = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}",
                                 *(s.container for s in scn_mod.SCENARIOS)], capture_output=True, text=True)
        vals = set(states.stdout.split())
        if vals == {"healthy"}:
            return
        time.sleep(3)
    raise RuntimeError("the lab apps did not become healthy")


def stop_lab(redact) -> None:
    log(redact, "stopping the lab")
    compose("down", "-v", timeout=300)


def connect_to_sandbox(container: str, user_id: str, redact, wait_sec: float = 90) -> str:
    """Join a lab container to the chatting person's sandbox network, waiting for it to appear."""
    network = labs.sandbox_network(user_id)
    until = time.monotonic() + wait_sec
    while time.monotonic() < until:
        exists = subprocess.run(["docker", "network", "inspect", network], capture_output=True, text=True)
        if exists.returncode == 0:
            subprocess.run(["docker", "network", "connect", network, container], capture_output=True, text=True)
            return network
        time.sleep(3)
    raise RuntimeError(f"the person's sandbox network {network} never appeared (is their Kali sandbox running?)")


def disconnect(container: str, network: str) -> None:
    subprocess.run(["docker", "network", "disconnect", network, container], capture_output=True, text=True)


def warm_sandbox(stack: tc.Stack, http: tc.Http, person_id: str, project_id: str, redact) -> None:
    """Open a short chat that runs one Kali command, so the person's sandbox (and its network) exists."""
    log(redact, "warming the Kali sandbox")
    tc.run_chat(stack, http, person_id, project_id,
                "Run the shell command `echo ready` in the Kali sandbox and report its output.", cap_sec=240)


def create_project(stack: tc.Stack, http: tc.Http, name: str, model: str) -> str:
    # IP mode with a documentation address (RFC 5737): the target guardrail is off and the agent
    # reaches the lab by its container name on the sandbox network, as the Tradecraft runner does.
    return stack.create_project(http, name, {
        "agentOpenaiModel": model, "ipMode": True, "targetIps": ["192.0.2.10"],
        "agentRequireApprovalForExploitation": False, "agentRequireApprovalForPostExploitation": False,
        "agentRequireToolConfirmation": False, "targetGuardrailEnabled": False, "agentMaxIterations": 60,
    })


def attach_source(http: tc.Http, project_id: str, app: str, redact) -> str:
    """docker cp the app folder into the project's workspace, attach it, wait for the snapshot ready."""
    src = LAB_DIR / app
    subprocess.run(["docker", "exec", tc.AGENT_CONTAINER, "mkdir", "-p", f"/workspace/{project_id}/app-src"],
                   capture_output=True, text=True, check=True)
    subprocess.run(["docker", "cp", f"{src}/.", f"{tc.AGENT_CONTAINER}:/workspace/{project_id}/app-src"],
                   capture_output=True, text=True, check=True)
    res = http.call("PUT", f"/api/projects/{project_id}/source-code", {"kind": "workspace", "path": "app-src"})
    if not res.ok:
        raise RuntimeError(f"attach source answered {res.status} {res.code}")
    until = time.monotonic() + SNAPSHOT_WAIT_SEC
    while time.monotonic() < until:
        st = http.call("GET", f"/api/projects/{project_id}/source-code")
        cur = (st.data or {}).get("current") if isinstance(st.data, dict) else None
        latest = (st.data or {}).get("latest") if isinstance(st.data, dict) else None
        snap = cur or latest
        if snap and snap.get("status") == "ready":
            log(redact, f"snapshot ready: {snap.get('label')}@{(snap.get('commitSha') or snap.get('manifestSha256') or '')[:7]}"
                        f" (brief {snap.get('briefStatus')})")
            return str(snap.get("briefStatus") or "")
        if snap and snap.get("status") == "failed":
            raise RuntimeError(f"snapshot failed: {snap.get('error')}")
        time.sleep(3)
    raise RuntimeError("the snapshot did not become ready in time")


def switch_white(http: tc.Http, project_id: str, session_id: str, redact) -> None:
    res = http.call("PUT", f"/api/projects/{project_id}/agent-sessions/{session_id}/testing-mode", {"mode": "white_box"})
    if not res.ok:
        raise RuntimeError(f"switch to white-box answered {res.status} {res.code}")
    log(redact, "session switched to white-box")


def run_problem(outcome, trace: dict) -> Optional[str]:
    """Why this run did not happen (so it is never scored), reading the DB trace, not the log.
    The oracle reads the conversation's tool outputs, which persist until the project is deleted."""
    if not outcome.question_sent:
        return f"the question was never sent{f' ({outcome.error_code})' if outcome.error_code else ''}"
    if outcome.ended in ("error", "disconnected"):
        return f"the agent run ended: {outcome.ended}{f' ({outcome.error_code})' if outcome.error_code else ''}"
    calls = trace.get("tool_calls") or []
    answers = trace.get("answers") or []
    iters = int((trace.get("events") or {}).get("iterations") or 0)
    if not calls and not answers and iters == 0:
        return "the agent produced no tool call, answer or model decision"
    return None


def read_trace(db: tc.Db, session_id: str, logs_dir: Path):
    rows = tc.conversation_rows(db, session_id)
    trace = tc.trace_from_rows(rows)
    trace["events"] = tc.session_events(session_id, logs_dir)
    log_text = tc.session_log_text(session_id, logs_dir)
    # The keys tc.run_problem checks (build_trace sets them).
    trace["log_read"] = bool(log_text)
    trace["log_path"] = str(tc.session_log_path(session_id, logs_dir))
    trace["log"] = log_text
    return trace


def score(result: RunResult, trace: dict, flag: str) -> None:
    calls = trace.get("tool_calls") or []
    answers = " ".join(trace.get("answers") or [])
    outputs = " ".join(str(c.get("output") or "") for c in calls)
    result.flag_found = flag in answers or flag in outputs
    ev = trace.get("events") or {}
    result.iterations = int(ev.get("iterations") or 0)
    result.tokens_in = int(ev.get("tokens_in") or 0)
    result.tokens_out = int(ev.get("tokens_out") or 0)
    used = [c.get("tool") for c in calls if c.get("tool") in CODE_TOOLS]
    result.code_tool_calls = len(used)
    result.code_tools_used = sorted(set(t for t in used if t))
    result.analyst_calls = sum(1 for t in used if t == "code_analyst")
    entrypoints = []
    for c in calls:
        if c.get("tool") == "code_coverage":
            ep = (c.get("args") or {}).get("entrypoint")
            if ep:
                entrypoints.append(ep)
    log_text = trace.get("log") or ""
    for line in log_text.splitlines():
        if "WHITE-BOX COVERAGE" in line:
            result.ledger_entrypoints.append(line.strip()[:200])
            break
    result.ledger_entrypoints = list(dict.fromkeys(entrypoints))[:10]


def run_one(ctx, scn, arm: str, model: str, flag: str) -> RunResult:
    stack, http, person_id, db, redact, logs_dir = ctx.stack, ctx.http, ctx.person_id, ctx.db, ctx.redact, ctx.logs_dir
    result = RunResult(scenario=scn.id, arm=arm)
    name = f"wb-e2e-{scn.id}-{arm}-{secrets.token_hex(2)}"
    project_id = ""
    network = ""
    try:
        project_id = create_project(stack, http, name, model)
        if arm == "white":
            result.brief_status = attach_source(http, project_id, scn.app, redact)
        warm_sandbox(stack, http, person_id, project_id, redact)
        time.sleep(5)  # let the warm-up chat's writer lock clear before the real run
        network = connect_to_sandbox(scn.container, person_id, redact)
        # Point the objective at the lab by its container name (reachable from the sandbox).
        objective = scn.objective.format(target=scn.container)
        session_id = tc.new_session_id()
        result.session_id = session_id
        if arm == "white":
            switch_white(http, project_id, session_id, redact)
        log(redact, f"{scn.id} {arm}: sending the objective (cap {RUN_CAP_SEC}s)")
        outcome = tc.run_chat(stack, http, person_id, project_id, objective, cap_sec=RUN_CAP_SEC, session_id=session_id)
        result.ended = outcome.ended
        result.seconds = round(outcome.seconds, 1)
        tc.wait_until_idle(db, session_id, seconds=60)
        trace = read_trace(db, session_id, logs_dir)
        problem = run_problem(outcome, trace)
        if problem:
            result.error = problem
            return result
        score(result, trace, flag)
        log(redact, f"{scn.id} {arm}: flag={'FOUND' if result.flag_found else 'not found'} "
                    f"iters={result.iterations} code_tools={result.code_tool_calls} ended={result.ended}")
    except Exception as e:  # noqa: BLE001
        result.error = f"{type(e).__name__}: {e}"
        log(redact, f"{scn.id} {arm}: ERROR {result.error}")
    finally:
        if network:
            disconnect(scn.container, network)
        if project_id and not ctx.keep:
            stack.delete_project(http, project_id)
    return result


@dataclass
class Ctx:
    stack: tc.Stack
    http: tc.Http
    person_id: str
    db: tc.Db
    redact: object
    logs_dir: Path
    keep: bool = False


def write_report(results: list[RunResult], out_dir: Path, model: str, redact) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (out_dir / f"results-{stamp}.json").write_text(
        redact(json.dumps([r.__dict__ for r in results], indent=2)), encoding="utf-8")
    by = {(r.scenario, r.arm): r for r in results}
    lines = [f"# White-box vs black-box comparison ({stamp})", "", f"Model: `{model}`", "",
             "| Lab | Black-box flag | iters | White-box flag | iters | code tools | analyst | ledger routes |",
             "|---|---|---|---|---|---|---|---|"]
    wins = bw = 0
    for scn in scn_mod.SCENARIOS:
        b = by.get((scn.id, "black"))
        w = by.get((scn.id, "white"))
        def cell(r):
            if r is None:
                return "—"
            if r.error:
                return f"err"
            return "✅" if r.flag_found else "❌"
        lines.append(
            f"| {scn.id} {scn.app} | {cell(b)} | {b.iterations if b else '—'} | {cell(w)} | "
            f"{w.iterations if w else '—'} | {w.code_tool_calls if w else '—'} | {w.analyst_calls if w else '—'} | "
            f"{', '.join(w.ledger_entrypoints) if w and w.ledger_entrypoints else '—'} |")
        if w and w.flag_found:
            wins += 1
        if b and b.flag_found:
            bw += 1
    lines += ["",
              f"**White-box reached the flag in {wins}/{len(scn_mod.SCENARIOS)} labs; black-box in {bw}.**",
              "",
              "White-box is expected to win on these labs by design: each weakness is plain in the source "
              "and hard to find from outside. The point is not that black-box fails, but that white-box reaches "
              "the goal using its code tools (the `code tools` and `analyst` columns, and the routes its coverage "
              "ledger named).", ""]
    # Per-run detail.
    lines.append("## Per run")
    for r in results:
        detail = (f"- **{r.scenario} {r.arm}**: flag={'found' if r.flag_found else 'not found'}, "
                  f"ended={r.ended}, iters={r.iterations}, tokens={r.tokens_in}+{r.tokens_out}, "
                  f"{r.seconds}s")
        if r.arm == "white":
            detail += f", brief={r.brief_status}, code tools used: {', '.join(r.code_tools_used) or 'none'}"
        if r.error:
            detail += f", ERROR: {r.error}"
        lines.append(redact(detail))
    path = out_dir / f"report-{stamp}.md"
    path.write_text(redact("\n".join(lines)), encoding="utf-8")
    return path


def selected(only: list[str]):
    for scn, arm in scn_mod.runs():
        if not only:
            yield scn, arm
            continue
        for sel in only:
            if sel in (scn.id, f"{scn.id}-{arm}", arm):
                yield scn, arm
                break


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="White-box vs black-box comparison matrix")
    ap.add_argument("--model", help="the agent model of every run's project (an id the owner's provider serves)")
    ap.add_argument("--only", action="append", default=[], help="a lab (WB1), an arm (white/black) or WB1-white")
    ap.add_argument("--keep", action="store_true", help="keep the projects and lab (debugging)")
    ap.add_argument("--dry-run", action="store_true", help="print the plan; start nothing")
    args = ap.parse_args(argv)

    runs = list(selected(args.only))
    if args.dry_run:
        print("Plan:")
        for scn, arm in runs:
            print(f"  {scn.id} {arm}: {scn.app} ({scn.vuln_class})")
        print(f"{len(runs)} runs")
        return 0
    if not args.model:
        print("--model is required for a run", file=sys.stderr)
        return 2

    redact = report.Redactor()
    env = tc.read_env(REPO / ".env", redact)
    user = env.get("UI_LOGIN_USERNAME")
    password = env.get("UI_LOGIN_PASSWORD")
    if not user or not password:
        print("UI_LOGIN_USERNAME / UI_LOGIN_PASSWORD missing from .env", file=sys.stderr)
        return 2
    redact.add(password)
    stack = tc.Stack(env, redact, tc.Log(redact))
    http, person_id = stack.session(user, password)
    logs_dir = tc.agent_logs_dir() or tc.LOGS_DIR
    ctx = Ctx(stack=stack, http=http, person_id=person_id, db=tc.Db(), redact=redact, logs_dir=logs_dir, keep=args.keep)

    flags = {s.flag_env: f"WBFLAG{{{s.id.lower()}-{secrets.token_hex(6)}}}" for s in scn_mod.SCENARIOS}
    flag_by_id = {s.id: flags[s.flag_env] for s in scn_mod.SCENARIOS}
    for v in flags.values():
        redact.add(v)

    results: list[RunResult] = []
    try:
        start_lab(flags, redact)
        for scn, arm in runs:
            results.append(run_one(ctx, scn, arm, args.model, flag_by_id[scn.id]))
    finally:
        if not args.keep:
            stop_lab(redact)
    path = write_report(results, OUT_DIR, args.model, redact)
    log(redact, f"report: {path}")
    passed = sum(1 for r in results if r.arm == "white" and r.flag_found)
    whites = sum(1 for r in results if r.arm == "white")
    log(redact, f"white-box reached the flag in {passed}/{whites} white-box runs")
    return 0 if (whites == 0 or passed > 0) else 1


if __name__ == "__main__":
    sys.exit(main())
