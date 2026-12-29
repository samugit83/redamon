#!/usr/bin/env python3
"""Check that nothing of a private plugin is in this repository or in the wiki.

    python3 tooling/core_plugins/leak_check.py [--private <folder>] [--also <file>]...

Always: no file of a plugin is tracked, no code imports one, and no docs address names one. With the
private repository beside it (by default redamon-private-plugins/), also its leak lists: leak_list.txt
at its root and in each plugin's tests/. A line of a list is one of

    <words>                  must not appear, in any letter case, as whole words
    except <path>: <words>   may, in this one file: it means something else there
    since <commit>           also reads the messages of the commits after this one

It reads what git has, not the folder. --also reads one more text file, such as an image's file list.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WIKI = "redamon.wiki"
#: Where a plugin's files are put, on a server or by a maintainer. Never tracked.
_PLUGIN_FILE = re.compile(r"(?:redamon-private-plugins|webapp/src/core-plugins|webapp/core-plugin-docs)/|core-plugins/(?!README\.md$)|.*\(core-[^/]*\)/")
_IMPORT = r"""^[[:space:]]*(import|export|from)[[:space:]].*['"][^'"$]*(core-plugins|redamon-private-plugins)/[^'"$]*['"]"""
_DOCS_ADDRESS = re.compile(r"/plugin-docs/([a-z][a-z0-9-]+)")
#: RedAmon's own routes about plugins, in a folder of the same name.
_CORE_ROUTES = "/api/internal/core-plugins/"
#: The names tests give to plugins that are not there.
_MADE_UP = re.compile(r"(?:example|demo|other|sample|not)(?:-.*)?")


class LeakCheckError(Exception):
    pass


def _git(repo: Path, *args: str, found_none: int = 0) -> str:
    done = subprocess.run(["git", "-c", f"safe.directory={repo}", "-C", str(repo), *args], capture_output=True, text=True, errors="replace")
    if done.returncode not in (0, found_none):
        raise LeakCheckError(f"git {args[0]} in {repo.name}: {done.stderr.strip()[:300]}")
    return done.stdout


def _grep(repo: Path, *args: str) -> list[tuple[str, str, str]]:
    """(file, line number, text) of every match in what git tracks. Binary files are left out."""
    out = _git(repo, "grep", "--cached", "-I", "-n", "-z", *args, found_none=1)
    return [tuple(line.split("\0", 2)) for line in out.splitlines() if line.count("\0") >= 2]


def _trees(repo: Path) -> list[Path]:
    wiki = repo / WIKI
    return [repo, *([wiki] if (wiki / ".git").exists() else [])]


def public_problems(repo: Path) -> list[str]:
    out = [f"{path}: is a plugin's file, and is tracked" for path in _git(repo, "ls-files", "-z").split("\0") if path and _PLUGIN_FILE.match(path)]
    out += [f"{path}:{line}: imports a plugin's file" for path, line, text in _grep(repo, "-E", "-e", _IMPORT, "--", "*.py", "*.ts", "*.tsx", "*.js", "*.mjs")
            if _CORE_ROUTES not in text]
    for tree in _trees(repo):
        for path, line, text in _grep(tree, "-F", "-e", "/plugin-docs/"):
            for plugin_id in _DOCS_ADDRESS.findall(text):
                if not _MADE_UP.fullmatch(plugin_id):
                    out.append(f"{path}:{line}: names the docs of {plugin_id}")
    return out


class LeakList:
    def __init__(self, path: Path) -> None:
        self.words: list[str] = []
        self.excepted: set[tuple[str, str]] = set()
        self.since: list[str] = []
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kind, _, rest = line.partition(" ")
            if kind == "except" and ": " in rest:
                file, _, words = rest.partition(": ")
                self.excepted.add((file, words.strip().lower()))
            elif kind == "since" and re.fullmatch(r"[0-9a-f]{7,40}", rest):
                self.since.append(rest)
            elif kind in ("except", "since"):
                raise LeakCheckError(f"{path}, line {number}: cannot be read")
            else:
                self.words.append(line)


def private_problems(repo: Path, private: Path, also: list[Path]) -> tuple[list[str], int]:
    """What the leak lists find, and how many lists there are."""
    lists = [LeakList(p) for p in (private / "leak_list.txt", *sorted(private.glob("*/tests/leak_list.txt"))) if p.is_file()]
    words = sorted({w for one in lists for w in one.words})
    excepted = {e for one in lists for e in one.excepted}
    out = []
    for word in words:
        # The list is private: a finding says where, and the reader has the list.
        for tree in _trees(repo):
            for path, line, _ in _grep(tree, "-i", "-w", "-F", "-e", word):
                where = path if tree == repo else f"{tree.name}/{path}"
                if (where, word.lower()) not in excepted:
                    out.append(f"{where}:{line}: {word}")
        whole = re.compile(rf"(?<!\w){re.escape(word)}(?!\w)", re.I)
        for path in _git(repo, "ls-files", "-z").split("\0"):
            if whole.search(path):
                out.append(f"{path}: its name: {word}")
        for commit in sorted({c for one in lists for c in one.since}):
            for message in _git(repo, "log", "--format=%h %B%x00", f"{commit}..HEAD").split("\0"):
                if whole.search(message):
                    out.append(f"commit {message.split()[0]}: {word}")
        for path in also:
            out += [f"{path}:{n}: {word}" for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1) if whole.search(line)]
    return out, len(lists)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--private", type=Path, help="the private repository (default: redamon-private-plugins/ when it is there)")
    ap.add_argument("--also", type=Path, action="append", default=[], help="one more text file to read")
    args = ap.parse_args(argv)
    private = args.private or REPO / "redamon-private-plugins"
    try:
        if args.private and not private.is_dir():
            raise LeakCheckError(f"{private} is not a folder")
        found = public_problems(REPO)
        more, lists = private_problems(REPO, private, args.also) if private.is_dir() else ([], 0)
    except (LeakCheckError, OSError, UnicodeDecodeError) as e:
        print(f"leak_check: {e}", file=sys.stderr)
        return 2
    for line in found + more:
        print(line)
    what = f"with {lists} leak list(s)" if lists else "without a leak list"
    print(f"leaks: {len(found + more)} problem(s), {what}" if found or more else f"leaks: none, {what}")
    return 1 if found or more else 0


if __name__ == "__main__":
    sys.exit(main())
