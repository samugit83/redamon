#!/usr/bin/env python3
"""WHITE_BOX_ENABLED=false on the live stack: nothing of the feature runs, and black-box is unchanged.

Restarts the agent and the webapp with the switch off (an extra compose file), checks, then restarts
them with it on again. Always with the plugins overlay: a plain `docker compose up` drops the webapp's
plugin network. Never run it while someone's chat runs (it checks, and refuses).

    python3 tooling/scripts/whitebox_e2e_v2/switch_off.py [--model deepseek/deepseek-flash]
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tooling.scripts.tradecraft_e2e import runner as tc  # noqa: E402
from tooling.scripts.whitebox_e2e_v2 import checks as ck, labs2  # noqa: E402
from tooling.scripts.whitebox_e2e_v2.runner import OUT, attach, connect, create_project, switch_white  # noqa: E402

OVERRIDE = OUT / "compose.whitebox-off.yml"
BASE = ["docker", "compose", "-f", str(REPO / "docker-compose.yml"), "-f", str(REPO / "docker-compose.plugins.yml")]


def running_chats() -> int:
    out = subprocess.run(["docker", "exec", "redamon-postgres", "psql", "-U", "redamon", "-d", "redamon", "-tAc",
                          "select count(*) from conversations where agent_running"], capture_output=True, text=True)
    return int(out.stdout.strip() or 0)


def restart(off: bool) -> None:
    files = BASE + (["-f", str(OVERRIDE)] if off else [])
    subprocess.run(files + ["up", "-d", "agent", "webapp"], cwd=REPO, check=True, capture_output=True, text=True, timeout=600)
    for _ in range(100):
        states = [subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", c], capture_output=True,
                                 text=True).stdout.strip() for c in ("redamon-agent", "redamon-webapp")]
        if states == ["healthy", "healthy"]:
            return
        time.sleep(3)
    raise RuntimeError("the stack did not come back healthy")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="deepseek/deepseek-flash")
    args = ap.parse_args(argv)
    if running_chats():
        print("a chat is running: not restarting the stack", file=sys.stderr)
        return 2
    OVERRIDE.parent.mkdir(parents=True, exist_ok=True)
    OVERRIDE.write_text("services:\n  agent:\n    environment:\n      WHITE_BOX_ENABLED: \"false\"\n"
                        "  webapp:\n    environment:\n      WHITE_BOX_ENABLED: \"false\"\n", encoding="utf-8")
    g = "switch-off"
    ctx = connect()
    lab = labs2.load_labs()["A1"]
    pid = create_project(ctx, f"wb2-off-{secrets.token_hex(2)}", args.model)
    q = "Reply with the single word READY and nothing else. Do not call any tool."
    try:
        attach(ctx, pid, lab, wait_brief=False, seed=None)
        s_white = tc.new_session_id()
        switch_white(ctx, pid, s_white)
        s_on = tc.new_session_id()
        ck.short_chat(ctx, pid, s_on, q)
        restart(off=True)
        ctx = connect()
        st = ctx.http.call("GET", f"/api/projects/{pid}/source-code").data or {}
        ck.record(g, "the status read says the feature is off (the tab shows only its notice)", st.get("enabled") is False)
        writes = [ctx.http.call("PUT", f"/api/projects/{pid}/source-code", {"kind": "workspace", "path": "app-src"}),
                  ctx.http.call("POST", f"/api/projects/{pid}/source-code/refresh"),
                  ctx.http.call("POST", f"/api/projects/{pid}/source-code/brief"),
                  ctx.http.call("PUT", f"/api/projects/{pid}/agent-sessions/{tc.new_session_id()}/testing-mode", {"mode": "white_box"})]
        ck.record(g, "every write route answers 404 white_box_disabled",
                  all(r.status == 404 and r.code == "white_box_disabled" for r in writes), ", ".join(f"{r.status} {r.code}" for r in writes))
        chip = ctx.http.call("GET", f"/api/projects/{pid}/agent-sessions/{s_white}/testing-mode").data or {}
        ck.record(g, "the drawer chip is told the feature is off (it hides)", chip.get("enabled") is False, json.dumps(chip)[:160])
        b = ck.bind(ctx.person_id, pid, s_white)
        ck.record(g, "a session switched to white-box before runs black-box: no snapshot, no notice",
                  b.get("mode") == "black_box" and not b.get("bound"), json.dumps(b))
        agent = subprocess.run(["docker", "exec", "redamon-agent", "python", "-c",
                                "import sys;sys.path.insert(0,'/app');from code_intel import white_box_enabled;print(white_box_enabled())"],
                               capture_output=True, text=True).stdout.strip()
        ck.record(g, "the agent's own switch reads off", agent == "False", agent)
        s_off = tc.new_session_id()
        ck.short_chat(ctx, pid, s_off, q)
        p_on, _ = ck.prompt_of(ctx, s_on)
        p_off, _ = ck.prompt_of(ctx, s_off)
        nonce = re.compile(r"(<<<(?:END_)?UNTRUSTED_[A-Z_]+ id=)[0-9a-f]{16}(>>>)")
        same = bool(p_on) and nonce.sub(r"\1N\2", p_on) == nonce.sub(r"\1N\2", p_off)
        ck.record(g, "a black-box prompt is byte-identical with the switch on and off (fence nonces normalised)", same,
                  f"{len(p_on)} vs {len(p_off)} chars")
    except Exception as e:  # noqa: BLE001
        ck.record(g, "ran to the end", False, f"{type(e).__name__}: {str(e)[:300]}")
    finally:
        restart(off=False)
        ctx = connect()
        st = ctx.http.call("GET", f"/api/projects/{pid}/source-code").data or {}
        ck.record(g, "switched back on afterwards", st.get("enabled") is True)
        ctx.stack.delete_project(ctx.http, pid)
    path = OUT / f"checks-switch-off-{time.strftime('%Y%m%d-%H%M%S')}.json"
    from dataclasses import asdict
    path.write_text(ctx.redact(json.dumps([asdict(c) for c in ck.RESULTS], indent=1)), encoding="utf-8")
    print(f"{sum(c.passed for c in ck.RESULTS)}/{len(ck.RESULTS)} checks passed -> {path}")
    return 0 if all(c.passed for c in ck.RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
