#!/usr/bin/env python3
"""The `bulk` service against its own expected answers, without the scanner and without Jev.

    python3 check_bulk.py        # needs the service on 127.0.0.1:9118

Each address field gets an address on `bulk`; its hit log says which ones the server opened.
The six bugs must answer a true and a false condition differently (or do arithmetic), and no
other field may react to a sign at all. Every error page must give `'` and `''` one sentence.
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "main"))
import bulk_pages as pages  # noqa: E402

SITE = "http://127.0.0.1:9118"
TRUTH = yaml.safe_load((HERE / "expected_results.yaml").read_text())["bulk"]


def get(path: str, name: str, value: str) -> tuple:
    try:
        with urllib.request.urlopen(f"{SITE}{path}?{urlencode({name: value})}", timeout=10) as answer:  # noqa: S310
            return answer.status, answer.read().decode()
    except urllib.error.HTTPError as answer:
        return answer.code, answer.read().decode()


def opened() -> set:
    for path, name, _value, _ in pages.SSRF:
        get(path, name, f"http://127.0.0.1:80/opened?by={path}")
        get(path, name, f"http://redamon-injection-bulk/opened?by={path}")
    log = subprocess.run(["docker", "exec", "redamon-injection-bulk", "cat", "/tmp/hits.jsonl"],
                         capture_output=True, text=True, check=True).stdout
    return {h["query"].split("by=")[1] for h in map(json.loads, log.splitlines()) if h["path"] == "/opened"}


def main() -> int:
    problems = []
    got = opened()
    if got != set(TRUTH["opened"]):
        problems.append(f"opened {sorted(got)}, expected {TRUTH['opened']}")
    for path, name, value, kind in pages.BUGS:
        if kind == "sql":
            real = get(path, name, value + "' and '1'='1") != get(path, name, value + "' and '1'='2")
        else:
            real = "7006652" in get(path, name, "{{1234*5678}}")[1]
        if not real:
            problems.append(f"the bug of {path} is not real")
    for path, name, value in pages.LOOKS + pages.HINTED:
        if len({get(path, name, value + sign) for sign in ("x", "'", "''", "{{7*7}}", "' or '1'='1", "(", "*")}) != 1:
            problems.append(f"{path} reacts to a sign")
    for path, name, value, status, _kind, sentence in pages.ERRORS:
        replies = {get(path, name, value + sign) for sign in ("'", "''", "{{7*7}}", "(", "*")}
        if len(replies) != 1 or next(iter(replies))[0] != status or sentence not in next(iter(replies))[1]:
            problems.append(f"{path} does not give one sentence")
        if get(path, name, value) in replies or get(path, name, value + "x") in replies:
            problems.append(f"{path} shows its sentence for a plain value")
    print("\n".join(problems) or f"ok: {len(got)} of {len(pages.SSRF)} address fields are opened, {len(pages.BUGS)} bugs are "
          f"real, {len(pages.LOOKS + pages.HINTED)} fields are safe, {len(pages.ERRORS)} error pages give one sentence")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
