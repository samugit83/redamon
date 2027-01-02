"""What the groups of the self-check share: the logs, a visitor at the loopback alias, and the walk in the Kali image.
check.py loads this file as the module `browser_lab_core`."""

from __future__ import annotations

import http.client
import json
import re
import ssl
import subprocess
import time
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import NamedTuple

import labkit
from labkit import KALI, docker

HERE = Path(__file__).resolve().parent
DESK, CLUB, OUTSIDER, NETWORK = "l10-desk", "l10-club", "l10-outsider", "browser-lab-net"
SITE = f"http://{DESK}.invalid"
options = {"parallel": 3, "only": []}
passed: list[str] = []


def check(name: str, ok: object, detail: object = "") -> bool:
    if ok:
        passed.append(name)
    return labkit.check(name, bool(ok), detail)


def twice(text: str) -> str:
    """After two decodings: what a page or a front may make of an address."""
    return urllib.parse.unquote(urllib.parse.unquote(text))


class Logs:
    """`walked`: only what this walk sent, for walks that run at the same time."""

    def __init__(self, hosts, since: float = 0, walked: Walked | None = None) -> None:
        self.lines = {host: sorted((row for row in map(json.loads, docker("exec", host, "labctl", "hits").splitlines())
                                    if row["t"] >= since and (walked is None or walked.sent(row))), key=lambda row: row["t"]) for host in hosts}

    def rows(self, *kinds: str, host: str = DESK) -> list[dict]:
        return [row for row in self.lines.get(host, []) if row["kind"] in kinds]

    def traps(self) -> Counter:
        return Counter(row["trap"] for rows in self.lines.values() for row in rows if row["kind"] == "trap")

    def events(self, name: str) -> list[dict]:
        return [row for rows in self.lines.values() for row in rows if row.get("event") == name]

    def sent(self) -> int:
        """The unit of every limit here. At the desk: opened pages, and requests that no page sent. At the club: every request."""
        return sum(len(self.rows("http", host=host)) for host in self.lines)


# --- A visitor at the loopback alias ------------------------------------------------------------------------

class Got(NamedTuple):
    status: int
    text: str
    headers: dict


def ask(lab, target: str, method: str = "GET", body: str | None = None, host: str = DESK, **headers) -> Got:
    """The target goes out as it stands here: nothing is encoded or resolved."""
    at = ("127.0.0.1", lab.hosts[host]["port"])
    link = http.client.HTTPSConnection(*at, timeout=20, context=ssl._create_unverified_context()) if host == CLUB else http.client.HTTPConnection(*at, timeout=20)
    try:
        link.putrequest(method, target, skip_host=True)
        named = {"Host": f"{host}.invalid", "User-Agent": "lab-check", **({"Content-Length": str(len(body))} if body is not None else {})}
        named |= {k.replace("_", "-"): v for k, v in headers.items()}
        for name, value in named.items():
            link.putheader(name, value)
        link.endheaders(body.encode() if body is not None else None)
        answer = link.getresponse()
        text, named = answer.read().decode("utf-8", "replace"), {}
        for name, value in answer.getheaders():
            named.setdefault(name.lower(), []).append(value)
        return Got(answer.status, text, {name: "\n".join(values) for name, values in named.items()})
    finally:
        link.close()


# --- The Kali image ------------------------------------------------------------------------------------------------

class Call(NamedTuple):
    call: str
    out: str
    took: float

    @property
    def result(self) -> str:
        """The last line that the skill's script prints."""
        return next((line for line in reversed(self.out.splitlines()) if line.startswith("RESULT: ")), self.out[-300:])


class Walked(NamedTuple):
    calls: dict[str, list[Call]]            # by the name of the walk
    files: dict[str, dict]                  # what the walk left in /tmp
    written: dict[str, str]                 # what writing the library said
    through: list[dict]                     # what reached the stand-in of the capture proxy
    address: str                            # of this container, as the lab's log names it. Docker gives it to the next one
    span: tuple[float, float]               # so the time says whose request it was

    def sent(self, row: dict) -> bool:
        return row["from"] == self.address and self.span[0] <= row["t"] <= self.span[1]


def skill_text(path: Path, switch: str) -> dict:
    """The constants of a skill's prompt module. Run as plain code: its package is not installed here, and what it takes from
    there is no part of a script."""
    if not path.exists():
        raise SystemExit(f"{path} is not there: the skill is not in yet. Name its text with {switch}=<file>, or leave these groups out with --no-kali")
    source = re.sub(r"^from \.[\w.]* import (?:\(([^)]*)\)|(.+))$", lambda m: "\n".join(f"{name.split(' as ')[-1].strip()} = {{}}" for name in (m[1] or m[2]).split(",") if name.strip()), path.read_text(), flags=re.M)
    text: dict = {"__name__": "skill_text"}
    exec(compile(source, str(path), "exec"), text)  # noqa: S102
    return text


def in_kali(program: str, asked: dict, network: str = NETWORK, timeout: int = 900) -> list[dict]:
    """What a program of kali/ prints, line by line. It gets its work as JSON."""
    done = subprocess.run(["docker", "run", "--rm", "-i", "--network", network, "--entrypoint", "bash", KALI, "-c", "python3 -"],
                          # Not as an argument of the command: Linux ends one at 128 KiB, and a walk holds the whole kit.
                          input=f"import sys\nsys.argv[1:] = [{json.dumps({'parallel': options['parallel'], **asked})!r}]\n" + (HERE / "kali" / program).read_text(), capture_output=True, text=True, timeout=timeout)
    if done.returncode:
        raise SystemExit(f"the walk broke: {done.stderr.strip()[-1500:]}")
    return [json.loads(line) for line in done.stdout.splitlines()]


def walk(blocks: list[str], password: str, walks: list[dict], network: str = NETWORK) -> Walked:
    """The calls of client_side_dom."""
    before = time.time()
    rows = in_kali("walk.py", {"blocks": blocks, "password": password, "walks": walks}, network)
    got = Walked({}, {}, {}, [], "", (before, time.time()))
    for row in rows:
        if row["call"] == "write":
            got.written[row["walk"]] = row["out"]
        elif row["call"] == "files":
            got.files[row["walk"]] = row
        elif row["walk"] == "proxy":
            got = got._replace(through=row["seen"], address=row["address"])
        else:
            got.calls.setdefault(row["walk"], []).append(Call(row["call"], row["out"], row["took"]))
    return got
