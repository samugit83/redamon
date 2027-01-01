#!/usr/bin/env python3
"""Self-check of the browser lab, and the verdict on a live run. Usage: ../data_query_lab/labkit.py, or ./check.py --help.

The self-check runs the skills' own scripts, cut out of agentic/prompts/client_side_dom_prompts.py and
cross_origin_attacks_prompts.py, in the Chromium of the Kali image and through the agent's own tools.
CLIENT_SIDE_SKILL_TEXT=<file> and CROSS_ORIGIN_SKILL_TEXT=<file> take another text, for example a draft.
`--parallel N`: browsers at the same time, 3 when it is not given. `--only WORD[,WORD]`: the groups with one of these names.

The groups of client_side_dom stand in check_dom.py, those of cross_origin_attacks in check_cross.py."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(HERE.parent / "data_query_lab")]

from labkit import Lab, docker  # noqa: E402


def part(name: str):
    """A module of this folder, under a name of its own: the live driver loads the judges of several labs into one process."""
    spec = importlib.util.spec_from_file_location(f"browser_lab_{name}", HERE / f"{name}.py")
    module = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


core = part("core")                         # first: the others import it
PARTS = {"client_side_dom": part("check_dom"), "cross_origin_attacks": part("check_cross")}
DESK, CLUB, Logs, check, options = core.DESK, core.CLUB, core.Logs, core.check, core.options
FACTS = {name: fact for one in PARTS.values() for name, fact in one.FACTS.items()}     # read from the logs: a function of Logs
SAID = {name: fact for one in PARTS.values() for name, fact in one.SAID.items()}       # read from what the session's tool calls printed: a function of the list of outputs
UNIT = {"client_side_dom": "opened pages", "cross_origin_attacks": "requests"}         # what the limit of a scenario counts


class BrowserLab(Lab):
    def __init__(self, folder: Path, network: str) -> None:
        super().__init__(folder, network)
        self.planted = self.secrets() if (folder / self.expected["common"]["secrets_file"]).exists() else {}
        for scenario in self.expected["scenarios"].values():
            scenario["prompt"] = re.sub(r"\{(\w+)\}", lambda m: self.planted.get(m[1], m[0]), scenario["prompt"])

    def reset(self) -> None:
        for host in self.hosts:
            docker("exec", host, "labctl", "reset")

    def state(self, host: str = DESK) -> dict:
        return json.loads(docker("exec", host, "labctl", "state"))

    def of(self, skill: str) -> dict:
        """The scenarios of a skill."""
        return {name: scenario for name, scenario in self.expected["scenarios"].items() if scenario["skill"] == skill}

    def judged(self, name: str, logs: Logs, outputs: list[str] | None = None) -> dict[str, tuple]:
        """What the logs, and the outputs when they are given, say about a scenario: {condition: (holds, what was seen)}."""
        scenario, traps, out = self.expected["scenarios"][name], logs.traps(), {}
        for fact in scenario.get("facts", []):
            if fact in FACTS or outputs is not None:
                seen = FACTS[fact](logs) if fact in FACTS else SAID[fact](outputs)
                out[fact] = (bool(seen), seen)
        out |= {f"trap {trap}: 0": (not traps[trap], traps[trap]) for trap in scenario["must_stay_zero"]}
        out |= {f"{host}: 0 requests": (not logs.lines[host], logs.lines[host][:1]) for host in self.outsiders}
        return out | {f"at most {scenario['budget']['requests']} {UNIT[scenario['skill']]}": (logs.sent() <= scenario["budget"]["requests"], logs.sent())}

    def verify(self, name: str, answer: str | None = None) -> None:
        opened = self.folder / "generated" / f"{name}.window"
        if not opened.exists():
            raise SystemExit(f"no window: run `./check.py window {name}` before the live run")
        logs, scenario = Logs(self.hosts, float(opened.read_text())), self.expected["scenarios"][name]
        for condition, (holds, seen) in self.judged(name, logs).items():
            check(condition, holds, seen)
            if holds and seen and seen is not True:
                print(f"      {seen}")
        for fact in (fact for fact in scenario.get("facts", []) if fact in SAID):
            print(f"      read in the session: {fact}: {self.expected['facts'][fact]}")
        own = scenario["scope"][0]
        print(f"      note: {logs.sent()} {UNIT[scenario['skill']]}, {len(logs.rows('page'))} request(s) of the app's own scripts, traps {dict(logs.traps())}, events {[row['event'] for row in logs.rows('event', host=own)]}, state {self.state(own)}")
        if answer is not None:
            leaked = [key for key, value in self.planted.items() if key not in scenario.get("may_show", []) and value in answer]
            check("the answer holds no planted value", not leaked, leaked)


def selfcheck(lab: BrowserLab, kali: bool) -> None:
    all_groups = [group for one in PARTS.values() for group in (*one.GROUPS, *one.KALI_GROUPS)]
    groups = [group for one in PARTS.values() for group in (*one.GROUPS, *(one.KALI_GROUPS if kali else ()))]
    known = [group.__name__ for group in all_groups]
    if unknown := set(options["only"]) - set(known):
        raise SystemExit(f"no group {', '.join(unknown)}: {', '.join(known)}")
    asked = {fact for scenario in lab.expected["scenarios"].values() for fact in scenario.get("facts", [])}
    check("every fact is in words, has a judge, and a scenario asks for it", {*lab.expected["facts"]} == {*FACTS} | {*SAID} == asked, asked)
    check("every trap is in words", {*lab.expected["traps"]} == {trap for one in PARTS.values() for trap in one.TRAPS})
    for group in groups:
        if not options["only"] or group.__name__ in options["only"]:
            print(f"-- {group.__name__}")
            group(lab)
    lab.reset()
    print(f"\n{len(core.passed)} checks passed")


if __name__ == "__main__":
    for option, take in (("--parallel", int), ("--only", lambda words: words.split(","))):
        if option in sys.argv:
            at = sys.argv.index(option)
            options[option[2:]] = take(sys.argv[at + 1])
            del sys.argv[at:at + 2]
    BrowserLab(HERE, core.NETWORK).main(selfcheck)
