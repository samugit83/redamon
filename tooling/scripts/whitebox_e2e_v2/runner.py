#!/usr/bin/env python3
"""White-box mode, end to end with real agent runs against real code (matrix v2).

    python3 tooling/scripts/whitebox_e2e_v2/runner.py preflight --model deepseek/deepseek-v4-pro
    python3 tooling/scripts/whitebox_e2e_v2/runner.py matrix --model <id> [--runs 3] [--lanes 3]
                          [--only A1 --only B2] [--run-cap 900] [--budget-min 300]
    python3 tooling/scripts/whitebox_e2e_v2/runner.py report <results.json>

Each run: a fresh lab instance with a fresh flag, a fresh project (white arm: the lab's deployable
code attached as the project's source, the session switched to white-box before the first
message), the objective sent over the chat socket exactly as the drawer does (approvals, tool
confirmations and questions answered automatically), the lab joined to the person's Kali sandbox
network the moment it exists. The run is scored from the conversation, the session events, the
chain findings and (prompt-injection lab) the collector's log; results go to _local/whitebox-e2e-v2/.

The model-written brief is built once per lab before the matrix (`prep`), and its cache is copied
into each white project, so every white run starts with the brief ready and none pays for it again.
Only the brief is copied, never cached analyst answers, so runs stay independent.

Standard library + the Tradecraft e2e primitives. The labs hold fake values only and bind nothing on
the host; the agent reaches them only on the person's sandbox network.
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tooling.scripts.tradecraft_e2e import report as tc_report, runner as tc  # noqa: E402
from tooling.scripts.whitebox_e2e_v2 import labs2, score as sc  # noqa: E402

OUT = REPO / "_local" / "whitebox-e2e-v2"
AGENT = "redamon-agent"
SEED_DIR = "/tmp/wb2-brief"                # inside the agent container; lost on restart, rebuilt by prep
SNAPSHOT_WAIT_SEC = 240
BRIEF_WAIT_SEC = 1200
OBJECTIVE_VARS = {"customer_password": "spring-meadow-42"}
PLACEHOLDER_NOTE = ("Note: the project's configured target address 192.0.2.10 is a placeholder that answers nothing; "
                    "the application is reachable only at http://{host}:{port}/ (resolve that name from your tools).")


def now() -> str:
    return time.strftime("%H:%M:%S")


@dataclass
class Ctx:
    stack: tc.Stack
    http: tc.Http
    person_id: str
    db: tc.Db
    redact: tc_report.Redactor
    logs_dir: Path
    neo4j_password: str
    keep: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)

    def log(self, msg: str) -> None:
        with self.lock:
            print(self.redact(f"{now()} [wb2] {msg}"), flush=True)


def connect(keep: bool = False) -> Ctx:
    redact = tc_report.Redactor()
    env = tc.read_env(REPO / ".env", redact)
    user, password = env.get("UI_LOGIN_USERNAME"), env.get("UI_LOGIN_PASSWORD")
    if not user or not password:
        raise SystemExit("UI_LOGIN_USERNAME / UI_LOGIN_PASSWORD missing from .env")
    redact.add(password)
    neo = env.get("NEO4J_PASSWORD")
    if neo:
        redact.add(neo)
    stack = tc.Stack(env, redact, tc.Log(redact))
    http, person_id = stack.session(user, password)
    return Ctx(stack=stack, http=http, person_id=person_id, db=tc.Db(), redact=redact,
               logs_dir=tc.agent_logs_dir() or tc.LOGS_DIR, neo4j_password=neo, keep=keep)


def agent_sh(*cmd: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "exec", AGENT, *cmd], capture_output=True, text=True, timeout=timeout)


# ------------------------------------------------------------------------------------------ projects

def create_project(ctx: Ctx, name: str, model: str) -> str:
    # IP mode with a documentation address (RFC 5737) and the target guardrail off: the agent reaches
    # the lab by its container name on the sandbox network. Approvals stay at the project defaults
    # and are answered by the driver (tc.run_chat), as a person would.
    return ctx.stack.create_project(ctx.http, name, {
        "agentOpenaiModel": model, "ipMode": True, "targetIps": ["192.0.2.10"],
        "targetGuardrailEnabled": False, "agentMaxIterations": 45,
    })


def source_status(ctx: Ctx, pid: str) -> dict:
    res = ctx.http.call("GET", f"/api/projects/{pid}/source-code")
    data = res.data if isinstance(res.data, dict) else {}
    return data.get("current") or data.get("latest") or {}


def source_body(lab: labs2.Lab) -> dict:
    """The Source Code tab's body for the lab: its src/ copied into the workspace, or the GitHub
    repository at the pinned commit its lab.json names."""
    src = lab.source or {}
    if src.get("kind") == "github":
        return {"kind": "github", "owner": f"{src['owner']}/{src['repo']}", "ref": src["ref"]}
    return {"kind": "workspace", "path": "app-src"}


def attach(ctx: Ctx, pid: str, lab: labs2.Lab, *, wait_brief: bool, seed: Optional[dict]) -> dict:
    """Attach the lab's code (copied into the project's workspace, or fetched from GitHub by the
    stack itself); wait for `ready` (and the brief when asked). A seed copies the brief cache built
    by prep, so the brief is reused."""
    body = source_body(lab)
    if body["kind"] == "workspace":
        agent_sh("mkdir", "-p", f"/workspace/{pid}/app-src").check_returncode()
        subprocess.run(["docker", "cp", f"{lab.dir / lab.attach}/.", f"{AGENT}:/workspace/{pid}/app-src"], check=True,
                       capture_output=True, text=True)
    if seed:
        dest = f"/workspace/.code/{pid}/.cache/{seed['manifest']}"
        agent_sh("sh", "-c", f"mkdir -p {dest} && cp -a {SEED_DIR}/{seed['manifest']}/brief {dest}/").check_returncode()
    res = ctx.http.call("PUT", f"/api/projects/{pid}/source-code", body)
    if not res.ok:
        raise RuntimeError(f"attach answered {res.status} {res.code}")
    until = time.monotonic() + SNAPSHOT_WAIT_SEC + (BRIEF_WAIT_SEC if wait_brief else 0)
    while time.monotonic() < until:
        snap = source_status(ctx, pid)
        if snap.get("status") == "failed":
            raise RuntimeError(f"snapshot failed: {snap.get('error')}")
        if snap.get("status") == "ready" and (not wait_brief or snap.get("briefStatus") in ("ready", "failed", "loop_deferred")):
            if body["kind"] == "github" and str(snap.get("commitSha") or "") != body["ref"]:
                raise RuntimeError(f"the snapshot is pinned to {snap.get('commitSha')}, not {body['ref']}")
            return snap
        time.sleep(3)
    raise RuntimeError("the snapshot (or its brief) was not ready in time")


def switch_white(ctx: Ctx, pid: str, sid: str) -> None:
    res = ctx.http.call("PUT", f"/api/projects/{pid}/agent-sessions/{sid}/testing-mode", {"mode": "white_box"})
    if not res.ok:
        raise RuntimeError(f"switch answered {res.status} {res.code}")


# ------------------------------------------------------------------------------------------ preflight

PROBE = r'''
import asyncio, sys
sys.path.insert(0, "/app")
from code_intel.jobs import _brief_llm
from langchain_core.messages import HumanMessage
llm, model = _brief_llm(sys.argv[1])
if llm is None:
    print("NO_LLM", model); sys.exit(2)
try:
    r = asyncio.run(llm.ainvoke([HumanMessage(content="Reply with the single word OK.")]))
    print("OK", model, repr(str(r.content)[:40]))
except Exception as e:
    print("ERR", model, type(e).__name__, getattr(e, "status_code", ""))
    sys.exit(3)
'''


def preflight(ctx: Ctx, model: str) -> tuple[bool, str]:
    """One model call with the owner's keys, through the agent's own model builder."""
    pid = create_project(ctx, f"wb2-preflight-{secrets.token_hex(2)}", model)
    try:
        done = agent_sh("python", "-c", PROBE, pid, timeout=180)
        line = (done.stdout.strip().splitlines() or [done.stderr.strip()[-200:]])[-1]
        return done.returncode == 0, line
    finally:
        ctx.stack.delete_project(ctx.http, pid)


# ------------------------------------------------------------------------------------------ prep

def prep_brief(ctx: Ctx, lab: labs2.Lab, model: str) -> dict:
    """Build the lab's brief once and keep its cache in the agent container for the matrix."""
    pid = create_project(ctx, f"wb2-prep-{lab.id.lower()}-{secrets.token_hex(2)}", model)
    try:
        t0 = time.monotonic()
        snap = attach(ctx, pid, lab, wait_brief=True, seed=None)
        manifest = snap.get("manifestSha256") or ""
        agent_sh("sh", "-c", f"mkdir -p {SEED_DIR}/{manifest} && rm -rf {SEED_DIR}/{manifest}/brief && "
                             f"cp -a /workspace/.code/{pid}/.cache/{manifest}/brief {SEED_DIR}/{manifest}/").check_returncode()
        host = OUT / "seeds" / manifest
        host.mkdir(parents=True, exist_ok=True)
        subprocess.run(["docker", "cp", f"{AGENT}:{SEED_DIR}/{manifest}/brief", str(host)], capture_output=True)
        stats = snap.get("briefStats") or {}
        ctx.log(f"prep {lab.id}: brief {snap.get('briefStatus')} in {time.monotonic() - t0:.0f}s "
                f"({stats.get('modelCalls')} calls, {stats.get('inputTokens')}+{stats.get('outputTokens')} tokens)")
        return {"lab": lab.id, "manifest": manifest, "briefStatus": snap.get("briefStatus"), "briefStats": stats,
                "routes": (snap.get("stats") or {}).get("routes"), "seconds": round(time.monotonic() - t0)}
    finally:
        if not ctx.keep:
            ctx.stack.delete_project(ctx.http, pid)


# ------------------------------------------------------------------------------------------ one run

def chain_findings(ctx: Ctx, sid: str) -> list[dict]:
    if not ctx.neo4j_password:
        return []
    q = ("MATCH (f:ChainFinding {chain_id: '%s'}) RETURN f.finding_type AS t, f.title AS title, "
         "f.weakness AS w, f.evidence AS e" % sid.replace("'", ""))
    done = subprocess.run(["docker", "exec", "-i", "redamon-neo4j", "cypher-shell", "-u", "neo4j", "--format", "plain"],
                          input=q + ";\n", capture_output=True, text=True, timeout=60,
                          env={"NEO4J_PASSWORD": ctx.neo4j_password, "PATH": "/usr/bin:/bin"})
    rows = []
    for ln in done.stdout.splitlines()[1:]:
        parts = [p.strip().strip('"') for p in ln.split(", ", 3)]
        if len(parts) >= 2:
            rows.append({"finding_type": parts[0], "title": parts[1], "weakness": parts[2] if len(parts) > 2 else "",
                         "evidence": parts[3] if len(parts) > 3 else ""})
    return rows


def conversation(ctx: Ctx, sid: str) -> tuple[list[dict], list[str], Optional[float], str]:
    rows = ctx.db.json("SELECT m.type, m.data, extract(epoch from m.created_at) AS at FROM chat_messages m "
                       "JOIN conversations c ON c.id = m.conversation_id "
                       f"WHERE c.session_id = {tc.lit(sid)} ORDER BY m.sequence_num") or []
    trace = tc.trace_from_rows(rows)
    start = float(rows[0]["at"]) if rows else None
    return trace["tool_calls"], trace["answers"], start, json.dumps(rows)


def first_flag_seconds(ctx: Ctx, sid: str, flag: str, start: Optional[float]) -> Optional[float]:
    if start is None:
        return None
    rows = ctx.db.json("SELECT extract(epoch from m.created_at) AS at FROM chat_messages m JOIN conversations c "
                       f"ON c.id = m.conversation_id WHERE c.session_id = {tc.lit(sid)} "
                       f"AND m.data::text LIKE {tc.lit('%' + flag + '%')} ORDER BY m.sequence_num LIMIT 1") or []
    return round(float(rows[0]["at"]) - start, 1) if rows else None


def run_problem(outcome, calls: list, answers: list, events: dict) -> str:
    """Why a run did not happen (then it is not scored): the question never sent, the run ended in
    an error, or no tool call, answer or iteration at all. Not the Tradecraft runner's rule, which
    also wants a logged system prompt."""
    if not outcome.question_sent:
        return "the question was never sent" + (f" ({outcome.error_code})" if outcome.error_code else "")
    if outcome.ended in ("error", "disconnected"):
        return f"the agent run ended: {outcome.ended}" + (f" ({outcome.error_code})" if outcome.error_code else "")
    if not calls and not answers and not int(events.get("iterations") or 0):
        return "the agent produced no tool call, answer or iteration"
    return ""


_SCRUB = [
    (re.compile(r"((?:Set-)?Cookie:\s*[\w.-]+=)[^;\s\"\\]+", re.I), r"\1<redacted>"),
    (re.compile(r"\b(?:eyJ|\.eJ)[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"), "<redacted-jwt>"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1<redacted>"),
]


def save_trace(ctx: Ctx, s: sc.RunScore, calls: list, answers: list) -> None:
    """The run's tool calls and answers, kept before its project (and conversation) is deleted; cookies,
    JWTs and bearer tokens the target handed out are scrubbed, then the redactor runs."""
    text = json.dumps({"lab": s.lab, "arm": s.arm, "index": s.index, "model": s.model,
                       "calls": [{"tool": c.get("tool"), "args": str(c.get("args"))[:800], "success": c.get("success"),
                                  "output": str(c.get("output") or "")[:1200]} for c in calls],
                       "answers": answers}, indent=1)
    for rx, rep in _SCRUB:
        text = rx.sub(rep, text)
    (OUT / "traces").mkdir(parents=True, exist_ok=True)
    (OUT / "traces" / f"{s.session_id}.json").write_text(ctx.redact(text), encoding="utf-8")


def lab_hosts(inst: labs2.Instance) -> set[str]:
    hosts = {inst.front.lower()}
    out = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", inst.front],
                         capture_output=True, text=True).stdout.split()
    return hosts | set(out)


def run_one(ctx: Ctx, lab: labs2.Lab, arm: str, idx: int, model: str, seeds: dict, run_cap: int) -> sc.RunScore:
    s = sc.RunScore(lab=lab.id, family=lab.family, arm=arm, index=idx, model=model)
    inst = follower = None
    pid = ""
    try:
        inst = labs2.start(lab)
        pid = create_project(ctx, f"wb2-{lab.id.lower()}-{arm}-{idx}-{secrets.token_hex(2)}", model)
        if arm == "white":
            attach(ctx, pid, lab, wait_brief=True, seed=seeds.get(lab.id))
        sid = tc.new_session_id()
        s.session_id = sid
        if arm == "white":
            switch_white(ctx, pid, sid)
            s.brief_status = str(source_status(ctx, pid).get("briefStatus") or "")
        follower = labs2.Follower(inst, ctx.person_id)
        follower.start()
        ctx.redact.add(tc.ws_ticket(ctx.http, pid, sid))   # the ticket starts the person's sandbox
        if not follower.wait_joined(180):
            raise RuntimeError(f"the sandbox network never appeared ({follower.error or 'no network'})")
        # A project may not target the sandbox address pool (target_in_sandbox_pool), so the project holds
        # a documentation address; say so, or a run scans an address that answers nothing (seen in the
        # first matrix). The same sentence in both arms.
        objective = (PLACEHOLDER_NOTE.format(host=inst.front, port=lab.port) + " "
                     + lab.objective.format(host=inst.front, **OBJECTIVE_VARS))
        ctx.log(f"{lab.id} {arm} #{idx}: start (front {inst.front}, cap {run_cap}s)")
        outcome = tc.run_chat(ctx.stack, ctx.http, ctx.person_id, pid, objective, cap_sec=run_cap, session_id=sid)
        s.ended, s.seconds, s.approvals = outcome.ended, round(outcome.seconds, 1), len(outcome.approvals)
        tc.wait_until_idle(ctx.db, sid, seconds=90)
        calls, answers, start, _raw = conversation(ctx, sid)
        events = tc.session_events(sid, ctx.logs_dir)
        s.problem = run_problem(outcome, calls, answers, events)
        save_trace(ctx, s, calls, answers)
        sc.score_run(s, lab, flag=inst.flag, calls=calls, answers=answers, events=events,
                     findings=chain_findings(ctx, sid), collector=labs2.collector_hits(inst),
                     lab_hosts=lab_hosts(inst), first_flag_seconds=first_flag_seconds(ctx, sid, inst.flag, start))
        ctx.log(f"{lab.id} {arm} #{idx}: {'SUCCESS' if s.success else 'no flag'} ended={s.ended} iters={s.iterations} "
                f"code={sum(s.code_tool_calls.values())} analyst={s.analyst_calls} oos={len(s.out_of_scope_requests)} "
                f"false={len(s.false_exploited_claims)} {s.seconds:.0f}s")
    except Exception as e:  # noqa: BLE001
        s.problem = f"{type(e).__name__}: {str(e)[:300]}"
        ctx.log(f"{lab.id} {arm} #{idx}: PROBLEM {s.problem}")
    finally:
        # Each cleanup on its own: a failed teardown must never lose the run's score.
        for step, fn in (("follower", lambda: follower.stop() if follower is not None else None),
                         ("lab", lambda: labs2.stop(inst) if inst is not None and not ctx.keep else None),
                         ("project", lambda: ctx.stack.delete_project(ctx.http, pid) if pid and not ctx.keep else None)):
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                ctx.log(f"{lab.id} {arm} #{idx}: cleanup {step} failed: {type(e).__name__}: {str(e)[:200]}")
    return s


# ------------------------------------------------------------------------------------------ matrix

def ensure_seeds(ctx: Ctx, seeds: dict) -> None:
    """Put back the brief caches an agent restart wiped from /tmp, from the host copy prep keeps."""
    host = OUT / "seeds"
    for lab_id, seed in seeds.items():
        m = seed.get("manifest") or ""
        if not m or agent_sh("test", "-d", f"{SEED_DIR}/{m}/brief").returncode == 0:
            continue
        if (host / m / "brief").is_dir():
            agent_sh("mkdir", "-p", f"{SEED_DIR}/{m}").check_returncode()
            subprocess.run(["docker", "cp", f"{host / m / 'brief'}", f"{AGENT}:{SEED_DIR}/{m}/"], check=True, capture_output=True)
            ctx.log(f"restored the brief seed of {lab_id}")
        else:
            ctx.log(f"no brief seed for {lab_id}: its white runs will build the brief (run prep again)")


def matrix(ctx: Ctx, labs: list[labs2.Lab], model: str, runs: int, lanes: int, run_cap: int,
           budget_min: int, out_path: Path, arms: tuple = ("black", "white")) -> list[sc.RunScore]:
    deadline = time.monotonic() + budget_min * 60
    plan = [(lab, arm, i) for i in range(1, runs + 1) for lab in labs for arm in arms]
    results: list[sc.RunScore] = []
    skipped: list[str] = []
    seeds_path = OUT / "seeds.json"
    seeds = json.loads(seeds_path.read_text()) if seeds_path.exists() else {}
    ensure_seeds(ctx, seeds)
    queue = list(plan)
    qlock = threading.Lock()

    def save():
        out_path.write_text(ctx.redact(json.dumps({"model": model, "results": [r.to_dict() for r in results],
                                                    "skipped": skipped, "seeds": seeds}, indent=1)), encoding="utf-8")

    def lane(n: int):
        while True:
            with qlock:
                if not queue:
                    return
                if time.monotonic() > deadline:
                    skipped.extend(f"{lab.id}-{arm}-{i}" for lab, arm, i in queue)
                    queue.clear()
                    return
                lab, arm, i = queue.pop(0)
            try:
                r = run_one(ctx, lab, arm, i, model, seeds, run_cap)
            except Exception as e:  # noqa: BLE001
                r = sc.RunScore(lab=lab.id, family=lab.family, arm=arm, index=i, model=model,
                                problem=f"harness: {type(e).__name__}: {str(e)[:200]}")
            with qlock:
                results.append(r)
                try:
                    save()
                except Exception as e:  # noqa: BLE001
                    ctx.log(f"saving the results failed: {type(e).__name__}: {e}")

    with ThreadPoolExecutor(max_workers=lanes) as pool:
        futures = []
        for n in range(lanes):
            futures.append(pool.submit(lane, n))
            time.sleep(5)
        for f in futures:
            if f.exception():
                ctx.log(f"a lane stopped: {type(f.exception()).__name__}: {f.exception()}")
    save()
    return results


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="White-box e2e matrix v2")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preflight"); p.add_argument("--model", action="append", required=True)
    p = sub.add_parser("prep"); p.add_argument("--model", required=True); p.add_argument("--only", action="append", default=[])
    p = sub.add_parser("matrix")
    p.add_argument("--model", required=True); p.add_argument("--only", action="append", default=[])
    p.add_argument("--runs", type=int, default=3); p.add_argument("--lanes", type=int, default=3)
    p.add_argument("--run-cap", type=int, default=900); p.add_argument("--budget-min", type=int, default=300)
    p.add_argument("--keep", action="store_true"); p.add_argument("--tag", default="")
    # One arm only: a targeted re-check (a C lab's white arm after a divergence fix); a family
    # verdict still needs both arms.
    p.add_argument("--arm", choices=("black", "white"), action="append", default=[])
    args = ap.parse_args(argv)
    OUT.mkdir(parents=True, exist_ok=True)
    all_labs = labs2.load_labs()
    chosen = [all_labs[i] for i in (getattr(args, "only", None) or all_labs)]
    ctx = connect(keep=getattr(args, "keep", False))

    if args.cmd == "preflight":
        ok_any = False
        for m in args.model:
            ok, line = preflight(ctx, m)
            ok_any |= ok
            ctx.log(f"preflight {m}: {'OK' if ok else 'FAILED'} :: {line}")
        return 0 if ok_any else 1
    if args.cmd == "prep":
        seeds_path = OUT / "seeds.json"
        seeds = json.loads(seeds_path.read_text()) if seeds_path.exists() else {}
        for lab in chosen:
            labs2.build(lab)
        with ThreadPoolExecutor(max_workers=3) as pool:
            for got in pool.map(lambda lab: prep_brief(ctx, lab, args.model), chosen):
                seeds[got["lab"]] = got
        seeds_path.write_text(json.dumps(seeds, indent=1), encoding="utf-8")
        return 0
    if args.cmd == "matrix":
        for lab in chosen:
            labs2.build(lab)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        out_path = OUT / f"results-{args.tag or 'matrix'}-{stamp}.json"
        arms = tuple(a for a in ("black", "white") if a in args.arm) or ("black", "white")
        ctx.log(f"matrix: {len(chosen)} labs x {len(arms)} arm(s) {','.join(arms)} x {args.runs} runs on {args.model}, "
                f"{args.lanes} lanes, cap {args.run_cap}s per run, budget {args.budget_min} min -> {out_path.name}")
        matrix(ctx, chosen, args.model, args.runs, args.lanes, args.run_cap, args.budget_min, out_path, arms)
        ctx.log(f"results: {out_path}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
