#!/usr/bin/env python3
"""Regenerate the hash-locked Python requirements named in versions/pins.json.

    ./versions/lock.py --list                 the locks and their inputs
    ./versions/lock.py agent                  re-resolve, keeping every pin the lock already has
    ./versions/lock.py agent --upgrade        move every package to its newest allowed version
    ./versions/lock.py agent --upgrade-package langgraph
    ./versions/lock.py --all                  every lock (re-resolve, keeping pins)

uv runs inside the agent image (`uv` is in agentic/requirements.lock), so the host needs
only Docker and this file's stdlib. The existing lock is handed to uv as its output file,
which uv reads as preferences: a re-resolve without --upgrade changes only what the intent
files force it to.

A lock is installed with `pip install --require-hashes`, which refuses a VCS requirement,
so git dependencies are resolved here (their own dependencies land in the lock) and then
stripped; each Dockerfile installs them with `--no-deps` at the commit pins.json names.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "versions" / "pins.json"
# uv comes from the agent image (agentic/requirements.lock pins it). An agent image
# built before the pins has none: build it, or point REDAMON_UV_IMAGE at one that has
# (e.g. redamon-agent:pinned).
UV_IMAGE = os.environ.get("REDAMON_UV_IMAGE", "redamon-agent:latest")

HEADER = (
    "# Locked by versions/lock.py ({name}, Python {python}). Do not edit by hand:\n"
    "# change the intent ({inputs}), then run ./versions/lock.py {name}\n"
)
_VCS_LINE = re.compile(r"^\S+ @ (git\+|https?://)")
# "{git:cve-mcp-server.commit}" in a lock's `extra` is that pin's value, so a commit
# or a torch version is written once, in its pin.
_PIN_REF = re.compile(r"\{([a-z0-9][a-z0-9:_./+-]*)\.([a-z0-9_]+)\}")
EXTRA_IN = "pins-extra.in"


def load_locks() -> dict:
    return json.loads(PINS.read_text())["locks"]


def expand(line: str, pins: dict) -> str:
    def sub(m: re.Match) -> str:
        pin, key = m.groups()
        try:
            return pins[pin]["values"][key]
        except KeyError:
            raise SystemExit(f"pins.json has no value {key!r} for pin {pin!r} (named in {line!r})")
    return _PIN_REF.sub(sub, line)


def strip_vcs(text: str) -> str:
    out, skipping = [], False
    for line in text.splitlines():
        if _VCS_LINE.match(line):
            skipping = True
            continue
        if skipping and line.startswith((" ", "\t")):
            continue
        skipping = False
        out.append(line)
    return "\n".join(out) + "\n"


def body_of(lock_text: str) -> str:
    """The lock without its leading comment block (the header this tool writes)."""
    lines = lock_text.splitlines(True)
    while lines and lines[0].startswith("#"):
        lines.pop(0)
    return "".join(lines)


_REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s\\;]+)")
_HASH_LINE = re.compile(r"^\s+--hash=sha256:([0-9a-f]{64})")


def pypi_hashes(name: str, version: str) -> set[str]:
    """Every file PyPI publishes for name==version; empty when PyPI has no such release."""
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=60) as r:
            return {u["digests"]["sha256"] for u in json.load(r)["urls"]}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return set()
        raise


def complete_hashes(body: str, fetch=pypi_hashes) -> str:
    """Add PyPI's hashes of each pinned version to a lock resolved with an extra index.

    download.pytorch.org mirrors PyPI packages (markupsafe, jinja2, ...) and lists many
    of them without a hash. For such a package uv hashes one file it downloads, which in
    a --universal resolve is the first wheel listed (markupsafe got only its macOS arm64
    hash), and pip given both indexes may download the Linux wheel from either one and
    refuse it. The mirrored files are PyPI's own bytes, so PyPI's hashes cover them. A
    local version (torch==X+cpu) exists only on the extra index and keeps uv's hashes.
    """
    lines = body.splitlines()
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        m = _REQ_LINE.match(line)
        if not m or not line.rstrip().endswith("\\"):
            out.append(line)
            i += 1
            continue
        hashes, j = [], i + 1
        while j < len(lines) and _HASH_LINE.match(lines[j]):
            hashes.append(_HASH_LINE.match(lines[j]).group(1))
            j += 1
        name, version = m.groups()
        merged = set(hashes) if "+" in version else set(hashes) | fetch(name, version)
        indent = re.match(r"^(\s+)", lines[i + 1]).group(1) if hashes else "    "
        ordered = sorted(merged)
        out.append(line)
        out += [f"{indent}--hash=sha256:{h}" + (" \\" if k < len(ordered) - 1 else "")
                for k, h in enumerate(ordered)]
        i = j
    return "\n".join(out) + ("\n" if body.endswith("\n") else "")


def _tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def resolve(name: str, spec: dict, uv_args: list[str]) -> str:
    out_rel = spec["out"]
    files: dict[str, bytes] = {}
    for rel in spec.get("in", []):
        files[rel] = (ROOT / rel).read_bytes()
    pins = json.loads(PINS.read_text())["pins"]
    extra = "\n".join(expand(l, pins) for l in spec.get("extra", []))
    files[EXTRA_IN] = (extra + "\n").encode()
    for rel in spec.get("constraints", []):
        files[rel] = (ROOT / rel).read_bytes()
    if spec.get("overrides"):
        files[spec["overrides"]] = (ROOT / spec["overrides"]).read_bytes()
    lock_path = ROOT / out_rel
    if lock_path.exists():
        files[out_rel] = body_of(lock_path.read_text()).encode()

    cmd = ["uv", "pip", "compile", "--generate-hashes", "--no-header", "--quiet",
           "--python-version", spec["python"], "-o", out_rel]
    cmd += ["--python-platform", spec["platform"]] if spec.get("platform") else ["--universal"]
    cmd += list(spec.get("in", [])) + ([EXTRA_IN] if extra else [])
    for rel in spec.get("constraints", []):
        cmd += ["-c", rel]
    if spec.get("overrides"):
        cmd += ["--override", spec["overrides"]]
    if spec.get("no_deps"):
        cmd.append("--no-deps")
    cmd += spec.get("uv_args", []) + uv_args
    script = ("set -e; mkdir -p /w && cd /w && tar -xf - && UV_NO_CACHE=1 "
              + " ".join(_q(c) for c in cmd) + f" >/dev/null && cat {_q(out_rel)}")
    proc = subprocess.run(["docker", "run", "-i", "--rm", "--entrypoint", "sh", UV_IMAGE, "-c", script],
                          input=_tar(files), capture_output=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode(errors="replace"))
        raise SystemExit(f"lock {name}: uv failed")
    body = strip_vcs(proc.stdout.decode())
    if any(a.startswith("--extra-index-url") or a.startswith("--index-url") for a in spec.get("uv_args", [])):
        body = complete_hashes(body)
    return HEADER.format(name=name, python=spec["python"],
                         inputs=", ".join(spec.get("in", []) + ([f"the {name} lock's extra in versions/pins.json"] if extra else []))) + body


def check_uv() -> None:
    proc = subprocess.run(["docker", "run", "--rm", "--entrypoint", "uv", UV_IMAGE, "--version"],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"{UV_IMAGE} has no uv (an agent image built before the version pins?): "
                         "rebuild it with ./redamon.sh update, or set REDAMON_UV_IMAGE to an image that has uv")


def _q(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("names", nargs="*")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--upgrade", action="store_true")
    ap.add_argument("--upgrade-package", action="append", default=[])
    ap.add_argument("--re-resolve", action="store_true",
                    help="allow re-resolving a frozen lock from its intent (the result is a new, untested set)")
    a = ap.parse_args()
    locks = load_locks()
    if a.list:
        for n, s in locks.items():
            print(f"{n:22} {s['out']:55} py{s['python']}  <- {', '.join(s.get('in', [])) or '(pins only)'}")
        return 0
    names = list(locks) if a.all else a.names
    unknown = [n for n in names if n not in locks]
    if not names or unknown:
        ap.error(f"name one of: {', '.join(locks)}" + (f" (unknown: {', '.join(unknown)})" if unknown else ""))
    check_uv()
    uv_args = (["--upgrade"] if a.upgrade else []) + [x for p in a.upgrade_package for x in ("--upgrade-package", p)]
    if a.all:
        names = [n for n in names if not locks[n].get("frozen") or a.re_resolve]
    for n in names:
        spec = locks[n]
        if spec.get("frozen"):
            if not a.re_resolve:
                raise SystemExit(f"{n} is frozen ({spec['frozen']}): pass --re-resolve to resolve it from its "
                                 f"intent, then build and test the image before keeping the result")
            print(f"{n}: re-resolving a frozen lock from its intent")
        text = resolve(n, spec, uv_args)
        path = ROOT / spec["out"]
        old = path.read_text() if path.exists() else ""
        path.write_text(text)
        print(f"{n}: {'unchanged' if old == text else 'updated'} {spec['out']} ({text.count('==')} pins)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
