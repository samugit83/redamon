#!/usr/bin/env python3
"""Keep every copy of a pinned version equal to versions/pins.json.

    ./versions/sync.py            write each pin's values into every site it lists
    ./versions/sync.py --check    change nothing; exit 1 if a site is missing or differs

A pin names its values once ("digest", "version", "sha256_amd64", ...) and every
place they are written (`sites`): a file or glob and a `match` template, the
literal text around the value with `{name}` where a value goes. So a bump is an
edit of pins.json and one run of this script, and the unit gate runs --check so a
hand edit of one copy cannot leave the others behind.

Stdlib only, so the host's python3 runs it and the agent image's tests import it.
"""
from __future__ import annotations

import argparse
import glob
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "versions" / "pins.json"

# What each placeholder may match. A name not listed is a version-like token: it
# runs until whitespace, a quote or a delimiter, so the literal text after it in
# the template is what ends it.
_SHAPES = {
    "digest": r"sha256:[0-9a-f]{64}",
    "commit": r"[0-9a-f]{40}",
}
_DEFAULT_SHAPE = r"[^\s\"'@,;)\\]+"
# ${name} is a shell variable in the matched text, never a placeholder.
_PLACEHOLDER = re.compile(r"(?<!\$)\{([a-z][a-z0-9_]*)\}")


def _shape(name: str) -> str:
    if name in _SHAPES:
        return _SHAPES[name]
    if name.startswith("sha512"):
        return r"[0-9a-f]{128}"
    if name.startswith("sha256"):
        return r"[0-9a-f]{64}"
    if name.startswith("commit"):
        return r"[0-9a-f]{40}"
    return _DEFAULT_SHAPE


def compile_match(template: str) -> tuple[re.Pattern, list[str]]:
    """The template as a regex: literal text escaped, each placeholder a group
    (a repeated one a back-reference, so both copies must agree)."""
    out, names, pos = [], [], 0
    for m in _PLACEHOLDER.finditer(template):
        out.append(re.escape(template[pos:m.start()]))
        name = m.group(1)
        out.append(f"(?P={name})" if name in names else f"(?P<{name}>{_shape(name)})")
        if name not in names:
            names.append(name)
        pos = m.end()
    out.append(re.escape(template[pos:]))
    return re.compile("".join(out)), names


@dataclass
class Problem:
    pin: str
    where: str
    detail: str

    def __str__(self) -> str:
        return f"{self.pin}: {self.where}: {self.detail}"


def load(pins: Path = PINS) -> dict:
    return json.loads(pins.read_text())


def _files(site: dict, root: Path) -> list[Path]:
    pattern = site["file"]
    if any(c in pattern for c in "*?["):
        return sorted(Path(p) for p in glob.glob(str(root / pattern), recursive=True))
    return [root / pattern]


def run(write: bool, pins_file: Path = PINS, root: Path = ROOT) -> list[Problem]:
    problems: list[Problem] = []
    pins = load(pins_file)["pins"]
    edits: dict[Path, str] = {}
    for pin_id, pin in pins.items():
        values = pin.get("values", {})
        for site in pin.get("sites", []):
            regex, names = compile_match(site["match"])
            unknown = [n for n in names if n not in values]
            if unknown:
                problems.append(Problem(pin_id, site["file"], f"template names {unknown}, which the pin has no value for"))
                continue
            found = 0
            for path in _files(site, root):
                rel = path.relative_to(root).as_posix()
                if not path.exists():
                    problems.append(Problem(pin_id, rel, "file not found"))
                    continue
                text = edits.get(path, path.read_text())

                def fix(m: re.Match) -> str:
                    nonlocal found
                    found += 1
                    if all(m.group(n) == values[n] for n in names):
                        return m.group(0)
                    line = text.count("\n", 0, m.start()) + 1
                    got = {n: m.group(n) for n in names if m.group(n) != values[n]}
                    if not write:
                        problems.append(Problem(pin_id, f"{rel}:{line}", f"has {got}, pins.json says "
                                                f"{ {n: values[n] for n in got} }"))
                        return m.group(0)
                    out = site["match"]
                    for n in names:
                        out = out.replace("{" + n + "}", values[n])
                    return out

                new = regex.sub(fix, text)
                if new != text:
                    edits[path] = new
            want = site.get("count")
            if found == 0:
                problems.append(Problem(pin_id, site["file"], f"no line matches {site['match']!r}"))
            elif want is not None and found != want:
                problems.append(Problem(pin_id, site["file"], f"{found} matches of {site['match']!r}, expected {want}"))
    if write:
        for path, text in edits.items():
            path.write_text(text)
            print(f"updated {path.relative_to(ROOT).as_posix()}")
        changed = {path.relative_to(ROOT).as_posix() for path in edits}
        for hook in load().get("after_write", []):
            if hook["if_changed"] in changed:
                print(f"running {' '.join(hook['run'])}")
                subprocess.run(hook["run"], cwd=ROOT, check=True)
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="report differences, change nothing")
    a = ap.parse_args()
    problems = run(write=not a.check)
    if a.check and not problems:
        n = len(load()["pins"])
        print(f"pins: all sites of {n} pins match versions/pins.json")
    for p in problems:
        print(f"PIN MISMATCH {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
