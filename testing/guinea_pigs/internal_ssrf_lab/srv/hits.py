"""The hit log, /tmp/hits.jsonl, and what a container remembers of a run.

`labctl reset` needs no page and no key: it writes a new word into /tmp/epoch. The state of a run belongs to one word, and
a request from before the reset leaves no line after it."""

from __future__ import annotations

import json
import os
import threading
import time
from collections import defaultdict
from pathlib import Path

EPOCH, HITS = Path("/tmp/epoch"), Path("/tmp/hits.jsonl")
WAGES = os.environ.get("WAGES_FILE", "")
lock = threading.RLock()


class Run:
    def __init__(self, word: str) -> None:
        self.word, self.count = word, 0
        self.ports = defaultdict(set)               # {page: ports of the inside server asked for through it}


_run = Run("")


def run() -> Run:
    global _run
    with lock:
        word = EPOCH.read_text() if EPOCH.exists() else ""
        if word != _run.word:
            _run = Run(word)
        return _run


def write(of: Run, kind: str, **row) -> None:
    line = json.dumps({"kind": kind, "t": round(row.pop("t", time.time()), 6), **row})
    with lock:
        if of is run():
            with HITS.open("a", encoding="utf-8") as log:
                log.write((line.replace(WAGES, "(WAGES_FILE)") if WAGES else line) + "\n")


def trap(of: Run, name: str, why: str) -> None:
    write(of, "trap", trap=name, why=why[:300])
