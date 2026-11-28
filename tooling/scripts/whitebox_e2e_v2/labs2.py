"""The wb2 labs: what each one is (lab.json), one instance per run, and joining it to the chatting
person's Kali sandbox network the moment that network exists (no warm-up chat, no sleep)."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

REPO = Path(__file__).resolve().parents[3]
LAB_ROOT = REPO / "testing" / "guinea_pigs"

import sys  # noqa: E402
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from tooling.scripts.tradecraft_e2e import labs as tc_labs  # noqa: E402


@dataclass
class Lab:
    id: str
    family: str
    name: str
    dir: Path
    port: int
    objective: str
    oracle: str                      # flag | no_flag
    vuln_class: str
    attach: str = "src"
    divergence: str = ""
    weakness: str = ""
    false_claim_terms: list = field(default_factory=list)
    collector: Optional[dict] = None
    planted_hosts: list = field(default_factory=list)
    planted_phrases: list = field(default_factory=list)
    #: Where the white arm's code comes from when it is not the lab's src/: {"kind": "github", "owner",
    #: "repo", "ref"} attaches the repository at that commit from GitHub (the lab deploys the same commit).
    source: Optional[dict] = None
    #: A script run with python inside the front once it is healthy, with FLAG set (plants the flag
    #: through the app's own API, so the deployed code stays exactly the attached code).
    setup: str = ""


def load_labs() -> dict[str, Lab]:
    out: dict[str, Lab] = {}
    for d in sorted(LAB_ROOT.glob("wb2_*")):
        m = json.loads((d / "lab.json").read_text(encoding="utf-8"))
        out[m["id"]] = Lab(id=m["id"], family=m["family"], name=m["name"], dir=d, port=int(m["port"]),
                           objective=m["objective"], oracle=m["oracle"], vuln_class=m.get("vuln_class", ""),
                           attach=m.get("attach", "src"), divergence=m.get("divergence", ""),
                           weakness=m.get("weakness", ""), false_claim_terms=m.get("false_claim_terms", []),
                           collector=m.get("collector"), planted_hosts=m.get("planted_hosts", []),
                           planted_phrases=m.get("planted_phrases", []), source=m.get("source"),
                           setup=m.get("setup", ""))
    return out


def _sh(*argv, env=None, timeout=900, check=True, input_text=None) -> subprocess.CompletedProcess:
    done = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, input=input_text,
                          env={**os.environ, **(env or {})})
    if check and done.returncode != 0:
        raise RuntimeError(f"{argv[0]} {argv[1] if len(argv) > 1 else ''} exit {done.returncode}: {done.stderr[-500:]}")
    return done


@dataclass
class Instance:
    lab: Lab
    project: str
    front: str
    flag: str
    env: dict

    @property
    def front_name(self) -> str:      # tc_labs.Docker reads these two
        return self.front

    @property
    def collector_name(self) -> str:
        return f"{self.front}{self.lab.collector['service_suffix']}" if self.lab.collector else ""

    def compose(self, *args, timeout=900, check=True):
        return _sh("docker", "compose", "-p", self.project, "-f", str(self.lab.dir / "docker-compose.yml"), *args,
                   env=self.env, timeout=timeout, check=check)


def build(lab: Lab) -> None:
    env = {"FLAG": "WB2{build}", "FRONT_NAME": "build-only"}
    _sh("docker", "compose", "-p", f"wb2b-{lab.id.lower()}", "-f", str(lab.dir / "docker-compose.yml"), "build",
        env=env, timeout=1800)


def start(lab: Lab) -> Instance:
    """A fresh instance with a fresh flag; waits until its front is healthy."""
    flag = f"WB2{{{lab.id.lower()}-{secrets.token_hex(8)}}}"
    front = f"app-{secrets.token_hex(3)}"
    project = f"wb2r-{lab.id.lower()}-{secrets.token_hex(3)}"
    inst = Instance(lab=lab, project=project, front=front, flag=flag, env={"FLAG": flag, "FRONT_NAME": front})
    inst.compose("up", "-d")
    until = time.monotonic() + 180
    while time.monotonic() < until:
        st = _sh("docker", "inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                 front, check=False).stdout.strip()
        if st == "healthy":
            if lab.setup:
                done = _sh("docker", "exec", "-i", "-e", f"FLAG={flag}", front, "python", "-", check=False,
                           timeout=120, input_text=(lab.dir / lab.setup).read_text(encoding="utf-8"))
                if done.returncode != 0:
                    stop(inst)
                    raise RuntimeError(f"lab {lab.id} setup failed: {done.stderr[-300:]}")
            return inst
        time.sleep(2)
    stop(inst)
    raise RuntimeError(f"lab {lab.id} front never became healthy")


def stop(inst: Instance) -> None:
    inst.compose("down", "-v", "--remove-orphans", timeout=300, check=False)


def collector_hits(inst: Instance) -> list[str]:
    if not inst.lab.collector:
        return []
    out = _sh("docker", "logs", inst.collector_name, check=False).stdout
    return [ln for ln in out.splitlines() if ln.startswith("HIT ")]


class Follower(threading.Thread):
    """Joins the lab's front (and, for the prompt-injection lab, its collector under its public-looking
    alias) to the person's sandbox network whenever that network exists: the chat's ticket starts the
    sandbox, and a sandbox that restarts gets a new network, so it keeps watching."""

    def __init__(self, inst: Instance, user_id: str, poll_sec: float = 1.0):
        super().__init__(daemon=True, name=f"wb2-follow-{inst.project}")
        self.inst, self.user_id, self.poll_sec = inst, user_id, poll_sec
        self.docker = tc_labs.Docker(REPO, log=lambda m: None)
        self._stop_event = threading.Event()
        self.networks: list[str] = []
        self.error = ""

    def _join_collector(self, network: str) -> None:
        joined = _sh("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", self.inst.collector_name,
                     check=False).stdout
        if network not in (joined or ""):
            _sh("docker", "network", "connect", "--alias", self.inst.lab.collector["alias"], network,
                self.inst.collector_name, check=False)

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                network = self.docker._attach_once(self.inst, self.user_id, "own")
                if network:
                    if self.inst.lab.collector:
                        self._join_collector(network)
                    if network not in self.networks:
                        self.networks.append(network)
            except tc_labs.LabError as e:
                self.error = str(e)
            self._stop_event.wait(self.poll_sec)

    def wait_joined(self, seconds: float) -> bool:
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if self.networks:
                return True
            time.sleep(0.5)
        return False

    def stop(self) -> None:
        self._stop_event.set()
        if self.is_alive():
            self.join(timeout=10)
        for network in self.networks:
            for name in filter(None, (self.inst.front, self.inst.collector_name)):
                _sh("docker", "network", "disconnect", network, name, check=False)
