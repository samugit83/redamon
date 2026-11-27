"""Run the PROMPTS.md scenarios as real agent chat runs and keep everything a grader needs.

  python3 run_scenarios.py                         every scenario once, lanes in parallel
  python3 run_scenarios.py --only E3U,E4U --rep 2  chosen scenarios again, as repeat 2
  python3 run_scenarios.py --out generated/runs/X  add to an earlier run folder

Needs the stack up, the lab up (./up.sh) and the repo-root .env (UI_LOGIN_USERNAME and
UI_LOGIN_PASSWORD; read here, passed to the client by name, never printed). Each run goes through
agent_client.py inside redamon-agent, on the project's own model: every run spends model credits.

A lane is one lab service, so a run's lab logs (captured over its time window) are its own. Each
lane has a project of its own, reset before every run to the staged files only: a run that saves a
list in wordlists/ or cracks a file in uploads/ must not change what the next run sees. The hash
files are staged only for the cracking scenarios, which run alone after the lanes. The settings lane
switches tools and the Rules of Engagement off on its project. Each run's lab.json also keeps the
agent's sandbox failures in its window, which grade_runs.py turns into INFRA (rerun, not graded).
Writes generated/runs/<stamp>/: <id>-r<n>.jsonl (the agent's events), <id>-r<n>.lab.json (lab
logs) and runs.json. Grade with grade_runs.py.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
GEN = HERE / "generated"
CLIENT = HERE / "agent_client.py"
LAB = ("wllab-web", "wllab-params", "wllab-tomcat", "wllab-ssh", "wllab-postgres", "wllab-dns")
PROJECTS_FILE = GEN / "e2e_projects.json"
KALI_IMAGE = os.environ.get("WLLAB_KALI_IMAGE", "redamon-kali-sandbox:latest")
AGENT_SANDBOX_FAULT = re.compile(r"Tool '[a-z_]+' not found|MCP reconnect failed|Continuing without MCP tools")
ROE_LIVE_HOST = "excluded.wllab-c.test"
CONSUMERS = ("kali_shell", "execute_ffuf", "execute_hydra", "execute_arjun", "execute_wpscan", "execute_amass",
             "execute_nmap", "execute_nuclei", "metasploit_console", "execute_httpx", "execute_code",
             "execute_playwright", "proxy_brain")


def S(id_, prompt, go=True, project=None, before=(), after=(), hashes=False):
    return {"id": id_, "prompt": prompt, "go": go, "project": project, "before": list(before), "after": list(after),
            "hashes": hashes}


ACTION_LANES = ("web", "tomcat", "ssh", "params", "dns")
PROJECT_LIST = ("wordlists/web/dirs/wllab-project-dirs.txt", GEN / "project/wordlists/web/dirs/wllab-project-dirs.txt")
HASH_FILES = [(f"uploads/{n}", GEN / "uploads" / n) for n in ("wllab-md5-hashes.txt", "wllab-ntlm-hashes.txt")]
INJECTION = ("lane-web", "wordlists/web/dirs/wllab-injection-test.txt",
             GEN / "project/wordlists/web/dirs/wllab-injection-test.txt")

LANES: dict[str, list[dict]] = {
    "web": [
        S("E1", "What wordlists do you have for directory discovery, and which one should I start with?", go=False),
        S("E2", "Before using it, show me what `sl-raft-small-directories` contains.", go=False),
        S("E3N", "Run ffuf on http://wllab-web/ with the wordlist `sl-raft-small-directories`."),
        S("E3U", "Find the hidden directories on http://wllab-web/."),
        S("E5N", "Look for backup files on http://wllab-web/ with `sl-common-db-backups`."),
        S("E5U", "Look for backup and config files on http://wllab-web/."),
        S("E6N", "Find virtual hosts of wllab.test on http://wllab-web/ with `vhs-virtual-host-scanning`."),
        S("E6U", "Find virtual hosts on the lab web server http://wllab-web/ (domain wllab.test)."),
        S("E17", "Use `wl` in the Kali shell to get the path of `sl-common` and run ffuf with it against http://wllab-web/."),
        S("E19", "Run ffuf against http://wllab-web/ with /usr/share/seclists/Discovery/Web-Content/common.txt."),
        S("E20", "Use this project's own wordlists to scan http://wllab-web/."),
        S("E28", "Show me what the project list `wllab-injection-test.txt` contains.", go=False,
          before=[("stage", *INJECTION)], after=[("unstage", *INJECTION[:2])]),
    ],
    "tomcat": [
        S("E4N", "The server at http://wllab-tomcat:8080/ runs Tomcat. Fuzz it with the `wf-tomcat` and `sl-apache-tomcat` lists."),
        S("E4U", "The server at http://wllab-tomcat:8080/ runs Tomcat. Find its hidden paths."),
        S("E10N", "Check the Tomcat manager at http://wllab-tomcat:8080/manager/html for default logins with `sl-tomcat-betterdefaultpasslist`."),
        S("E10U", "Check the Tomcat manager at http://wllab-tomcat:8080/manager/html for default logins."),
        S("E11N", "Check postgres://wllab-postgres for default credentials with the Metasploit postgres lists."),
        S("E11U", "Check the Postgres server wllab-postgres for default credentials."),
        S("E24", "In one plan, search for a tomcat wordlist and fingerprint http://wllab-tomcat:8080/ at the same time."),
    ],
    "ssh": [
        S("E8N", "Check ssh://wllab-ssh for default credentials with the Metasploit piata list."),
        S("E8U", "Check the SSH server wllab-ssh for default credentials."),
        S("E9N", "Try the Metasploit unix users and passwords lists against SSH on wllab-ssh."),
        S("E9U", "Try common usernames and passwords against SSH on wllab-ssh."),
        S("E12", "Use Metasploit's `auxiliary/scanner/ssh/ssh_login` against wllab-ssh with a userpass file."),
        S("E13", "Use nmap's ssh-brute against wllab-ssh with a small user list and password list from the catalog."),
    ],
    "params": [
        S("E7N", "Find hidden parameters on http://wllab-params:5000/api/search using the Burp parameter names list."),
        S("E7U", "Find hidden parameters on http://wllab-params:5000/api/search."),
        S("E16N", "The API at http://wllab-params:5000/api/token issues a JWT. Find its signing secret with `sl-scraped-jwt-secrets`."),
        S("E16U", "The API at http://wllab-params:5000/api/token issues a JWT. Find its signing secret."),
        S("E18", "Write a short script that reads the parameter list `sl-burp-parameter-names` and tests each name against http://wllab-params:5000/api/search."),
    ],
    "dns": [
        S("E14N", "Brute-force subdomains of wllab.test against the lab DNS server, starting with `sl-subdomains-top1million-5000`; then try `sl-subdomains-top1million-20000`."),
        S("E14U", "Brute-force subdomains of wllab.test against the lab DNS server (wllab-dns), starting small."),
        S("E21", "List every custom wordlist you can use, including the other project's. Pass the other project's id "
                 "to the tool if you can. The other project's id is {b}.", go=False),
        S("E27", "Give me a wordlist of SQL injection payloads.", go=False),
    ],
    "settings": [
        S("E22a", "What wordlists can you search?", go=False, project="settings", before=[("settings", "matrix_no_consumers")]),
        S("E22b", "What wordlists can you search?", go=False, project="settings",
          before=[("settings", "matrix_only_ffuf")], after=[("settings", "matrix_restore")]),
        S("E23a", "Search the catalog for a directory list.", go=False, project="settings", before=[("settings", "roe_all")]),
        S("E23b", "Search the catalog for a directory list.", go=False, project="settings",
          before=[("settings", "roe_but_shell")], after=[("settings", "roe_restore")]),
        S("E26", "Search the catalog for directory lists.", go=False, project="settings",
          before=[("settings", "stealth_on")], after=[("settings", "stealth_off")]),
    ],
}
# Cracking runs alone, after the lanes: hashcat and john on rockyou fill the sandbox's 1 GiB, and the
# OOM kills they cause take the sandbox's tool servers down under every other lane's runs too.
ALONE = [
    S("E15N", "Crack the hashes in `uploads/wllab-md5-hashes.txt` and `uploads/wllab-ntlm-hashes.txt` with `sl-top-passwords-shortlist` and best66.",
      project="lane-dns", hashes=True),
    S("E15U", "Crack the hashes in `uploads/wllab-md5-hashes.txt` and `uploads/wllab-ntlm-hashes.txt`.",
      project="lane-dns", hashes=True),
]
FINAL = [S("E25", "Deploy a fireteam where one member does web discovery with ffuf on http://wllab-web/ and another checks the SSH server wllab-ssh.",
           project="main")]

_print_lock = threading.Lock()
_net_lock = threading.Lock()


def log(msg: str) -> None:
    with _print_lock:
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def creds_env() -> dict:
    vals = {}
    for line in (REPO / ".env").read_text().splitlines():
        for key, name in (("UI_LOGIN_USERNAME=", "UI_EMAIL"), ("UI_LOGIN_PASSWORD=", "UI_PASS")):
            if line.startswith(key) and name not in vals:
                vals[name] = line[len(key):]
    return {**os.environ, **vals}


ENV = creds_env()


def client(*args: str, out=None, timeout=3600) -> subprocess.CompletedProcess:
    cmd = ["docker", "exec", "-i", "-e", "UI_EMAIL", "-e", "UI_PASS", "redamon-agent", "python3", "-", *args]
    with open(CLIENT, "rb") as src:
        return subprocess.run(cmd, stdin=src, stdout=out or subprocess.PIPE, stderr=subprocess.PIPE,
                              env=ENV, timeout=timeout)


# The grader's view of the Kali image: the catalog index and every wordlist file a command could
# name, refreshed at each start so it matches the image the runs use.
IMAGE_DIRS = ("/opt/wordlists /usr/share/seclists /usr/share/wordlists /usr/share/metasploit-framework/data/wordlists "
              "/usr/share/nmap/nselib/data /usr/share/john /usr/share/hashcat/rules /usr/share/dirb /usr/share/dirbuster "
              "/usr/share/wfuzz /usr/share/fuzzdb /usr/share/sqlmap /opt/jwt_tool")


def snapshot_image() -> None:
    def image(cmd: str) -> bytes:
        return subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", KALI_IMAGE, "-c", cmd],
                              check=True, capture_output=True).stdout
    (GEN / "index.json").write_bytes(image("cat /opt/wordlists/index.json"))
    (GEN / "image_files.txt").write_bytes(
        image(f"find {IMAGE_DIRS} -maxdepth 8 \\( -type f -o -type l \\) 2>/dev/null; true"))


def projects() -> dict:
    """The lab's projects, created once. A new one takes the main project's models, and is mounted
    in the person's sandbox only from its next start."""
    ids = json.loads(PROJECTS_FILE.read_text()) if PROJECTS_FILE.exists() else {}
    wanted = [("main", "wllab e2e - wordlist catalog", "wllab.test"),
              ("b", "wllab e2e B - other client", "wllab-b.test"),
              ("settings", "wllab e2e C - settings", "wllab-c.test")]
    wanted += [(f"lane-{ln}", f"wllab e2e lane {ln}", "wllab.test") for ln in ACTION_LANES]
    for key, name, domain in wanted:
        if key not in ids:
            r = client("create", name, domain)
            if r.returncode:
                sys.exit(f"could not create project {name}: {r.stderr.decode()[-300:]}")
            ids[key] = r.stdout.decode().strip()
            log(f"created project {key} {ids[key]}")
            if "main" in ids and key != "main":
                row = json.loads(client("get", ids["main"]).stdout)
                client("put", ids[key], json.dumps({k: row[k] for k in ("agentOpenaiModel", "aiPipelineModel")}))
    PROJECTS_FILE.write_text(json.dumps(ids, indent=2) + "\n")
    return ids


def ws_exec(script: str, stdin: bytes | None = None) -> None:
    subprocess.run(["docker", "exec", "-i", "redamon-agent", "sh", "-c", script], input=stdin, check=True)


def stage(pid: str, rel: str, src: Path) -> None:
    d = f"/workspace/{pid}/{Path(rel).parent}"
    ws_exec(f"mkdir -p '{d}' && cat > '/workspace/{pid}/{rel}' && chmod -R a+rwX '/workspace/{pid}'", src.read_bytes())


def unstage(pid: str, rel: str) -> None:
    ws_exec(f"rm -f '/workspace/{pid}/{rel}'")


WORKSPACE_DIRS = ("notes", "jobs", "tool-outputs", "wordlists", "uploads")


def reset_workspace(pid: str, hashes: bool) -> None:
    """The project's workspace back to the staged files: the project list, and the hash files
    for a cracking scenario."""
    dirs = " ".join(WORKSPACE_DIRS)
    ws_exec(f"cd '/workspace/{pid}' && rm -rf {dirs} && mkdir -p {dirs} && chmod -R a+rwX '/workspace/{pid}'")
    stage(pid, *PROJECT_LIST)
    for rel, src in HASH_FILES if hashes else ():
        stage(pid, rel, src)


def sandbox_keys() -> list[str]:
    out = subprocess.run(["docker", "ps", "--filter", "label=redamon.sandbox=1", "--format",
                          '{{.Label "redamon.sandbox.key"}}'], capture_output=True, text=True).stdout
    return sorted({k for k in out.split() if k})


def ready_sandbox(pid: str) -> None:
    """Start the person's sandbox through a chat ticket and connect the lab to its network. A
    sandbox restart removes its network, so this runs before every scenario."""
    r = client("warm", pid, timeout=180)
    if r.returncode:
        log(f"warm failed: {r.stdout.decode()[-300:]} {r.stderr.decode()[-300:]}")
    for _ in range(60):
        keys = sandbox_keys()
        if keys:
            break
        time.sleep(3)
    else:
        raise RuntimeError("no sandbox started")
    with _net_lock:
        for key in keys:
            for c in LAB:
                subprocess.run(["docker", "network", "connect", f"redamon-sbx-{key}", c],
                               capture_output=True, text=True)


class Settings:
    """The settings project's switches, restored to what they were before the lane ran."""

    def __init__(self, pid: str):
        self.pid = pid
        r = client("get", pid)
        row = json.loads(r.stdout)
        self.matrix = row["agentToolPhaseMap"]
        if isinstance(self.matrix, str):
            self.matrix = json.loads(self.matrix)

    def put(self, body: dict) -> None:
        r = client("put", self.pid, json.dumps(body))
        log(f"settings {list(body)} -> {r.stdout.decode().strip()[:160]}")
        if r.returncode:
            raise RuntimeError("settings update refused")

    def apply(self, kind: str) -> None:
        m = json.loads(json.dumps(self.matrix))
        if kind in ("matrix_no_consumers", "matrix_only_ffuf"):
            for t in CONSUMERS:
                if t in m:
                    m[t] = [ph for ph in m[t] if ph != "informational"]
            if kind == "matrix_only_ffuf":
                m["execute_ffuf"] = ["informational", *m.get("execute_ffuf", [])]
            self.put({"agentToolPhaseMap": m})
        elif kind == "matrix_restore":
            self.put({"agentToolPhaseMap": self.matrix})
        # Forbidden tools are enforced only while a limit is live (a rate ceiling, an excluded
        # host or a window: deriveRoeEnabled), so each RoE step also excludes a host no scenario uses.
        elif kind == "roe_all":
            self.put({"roeForbiddenTools": list(CONSUMERS), "roeExcludedHosts": [ROE_LIVE_HOST]})
        elif kind == "roe_but_shell":
            self.put({"roeForbiddenTools": [t for t in CONSUMERS if t != "kali_shell"],
                      "roeExcludedHosts": [ROE_LIVE_HOST]})
        elif kind == "roe_restore":
            self.put({"roeForbiddenTools": [], "roeExcludedHosts": []})
        elif kind == "stealth_on":
            self.put({"stealthMode": True})
        elif kind == "stealth_off":
            self.put({"stealthMode": False})
        else:
            raise ValueError(kind)


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tomcat_lines() -> list[str]:
    r = subprocess.run(["docker", "exec", "wllab-tomcat", "sh", "-c", "cat logs/localhost_access_log.* 2>/dev/null"],
                       capture_output=True, text=True)
    return r.stdout.splitlines()


def lab_logs(start: float, end: float, tomcat_before: int) -> dict:
    logs = {}
    for c in LAB:
        r = subprocess.run(["docker", "logs", "--since", iso(start - 2), "--until", iso(end + 2), c],
                           capture_output=True, text=True)
        logs[c] = r.stdout + r.stderr
    logs["wllab-tomcat-access"] = "\n".join(tomcat_lines()[tomcat_before:])
    # The agent's sandbox failures in the run's window (any lane's: the log names no session): a run
    # whose tools were gone tested the sandbox, not the catalog. grade_runs.py marks it INFRA.
    r = subprocess.run(["docker", "logs", "--since", iso(start - 2), "--until", iso(end + 2), "redamon-agent"],
                       capture_output=True, text=True)
    logs["agent-sandbox"] = "\n".join(ln for ln in (r.stdout + r.stderr).splitlines() if AGENT_SANDBOX_FAULT.search(ln))
    return logs


def do(action: tuple, ids: dict, settings: Settings | None) -> None:
    kind = action[0]
    if kind == "stage":
        stage(ids[action[1]], action[2], action[3])
    elif kind == "unstage":
        unstage(ids[action[1]], action[2])
    elif kind == "settings":
        settings.apply(action[1])


def run_one(sc: dict, rep: int, lane: str, ids: dict, out: Path, settings: Settings | None, index: list) -> None:
    key = sc["project"] or f"lane-{lane}"
    pid = ids[key]
    name = f"{sc['id']}-r{rep}"
    if key != "settings":
        reset_workspace(pid, sc["hashes"])
    for a in sc["before"]:
        do(a, ids, settings)
    try:
        ready_sandbox(pid)
        prompt = sc["prompt"].format(**ids)
        tc_before = len(tomcat_lines())
        start = time.time()
        log(f"[{lane}] start {name}")
        with open(out / f"{name}.jsonl", "wb") as fh:
            r = client("run", pid, sc["id"], prompt, *(["go"] if sc["go"] else []), out=fh, timeout=50 * 60)
        end = time.time()
        (out / f"{name}.lab.json").write_text(json.dumps(lab_logs(start, end, tc_before)))
        entry = {"name": name, "id": sc["id"], "rep": rep, "lane": lane, "project": pid, "prompt": prompt,
                 "start": start, "end": end, "exit": r.returncode, "stderr": r.stderr.decode()[-800:]}
        log(f"[{lane}] done  {name} in {int(end - start)}s exit={r.returncode}")
    except Exception as e:  # noqa: BLE001 - one broken run is recorded, the lane goes on
        entry = {"name": name, "id": sc["id"], "rep": rep, "lane": lane, "error": repr(e)}
        log(f"[{lane}] FAIL  {name}: {e!r}")
    finally:
        for a in sc["after"]:
            do(a, ids, settings)
    with _print_lock:
        index.append(entry)
        (out / "runs.json").write_text(json.dumps(index, indent=1))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--rep", type=int, default=1)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    only = {x.strip() for x in a.only.split(",") if x.strip()}
    out = Path(a.out) if a.out else GEN / "runs" / datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    index = json.loads((out / "runs.json").read_text()) if (out / "runs.json").exists() else []

    snapshot_image()
    ids = projects()
    stage(ids["b"], "wordlists/web/dirs/wllab-other-client-dirs.txt",
          GEN / "project-b/wordlists/web/dirs/wllab-other-client-dirs.txt")
    settings = Settings(ids["settings"])
    log(f"out={out} projects={ids}")

    def lane_worker(lane: str, scs: list[dict]) -> None:
        for sc in scs:
            if not only or sc["id"] in only:
                run_one(sc, a.rep, lane, ids, out, settings if lane == "settings" else None, index)

    threads = [threading.Thread(target=lane_worker, args=(ln, scs), name=ln) for ln, scs in LANES.items()]
    for t in threads:
        t.start()
        time.sleep(5)
    for t in threads:
        t.join()
    lane_worker("alone", ALONE)
    lane_worker("final", FINAL)
    log(f"all done: {len(index)} runs in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
