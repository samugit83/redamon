#!/usr/bin/env python3
"""wl: the wordlist catalog from the Kali shell.

  wl tree [category]                       categories with counts, or one category's lists
  wl search <category> [--tech T] [--query Q] [--max-lines N] [--format F] [--pack core] [--limit 8]
  wl info <id|path>                        stats, format, warnings and the first lines
  wl path <id>                             only the path, for $(wl path sl-common) in a command
  --project <projectId>                    add that project's own lists (never guessed)
  --json                                   machine-readable output

Not the Kali `wordlists` command (/usr/bin/wordlists), which only lists /usr/share/wordlists.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

# /usr/local/bin/wl is a link to this file: import the library that sits beside the real file.
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

import wordlists_lib as wl  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    # Accepted before or after the subcommand. SUPPRESS keeps a subparser from resetting a value
    # given before it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--project", default=argparse.SUPPRESS,
                        help="include this project's own lists (/workspace/<id>/wordlists/)")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="machine-readable output")
    ap = argparse.ArgumentParser(prog="wl", description="Search the wordlist catalog of /opt/wordlists.",
                                 parents=[common])
    ap.add_argument("--index", default=None, help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tree", parents=[common])
    t.add_argument("category", nargs="?")
    s = sub.add_parser("search", parents=[common])
    s.add_argument("category")
    s.add_argument("--tech")
    s.add_argument("--query")
    s.add_argument("--max-lines", type=int)
    s.add_argument("--format", dest="fmt")
    s.add_argument("--pack")
    s.add_argument("--limit", type=int, default=wl.DEFAULT_LIMIT)
    s.add_argument("--permutation", action="store_true", help="include permutation words (altdns, dnsgen)")
    i = sub.add_parser("info", parents=[common])
    i.add_argument("ref")
    p = sub.add_parser("path", parents=[common])
    p.add_argument("ref")
    a = ap.parse_args(argv)
    project, as_json = getattr(a, "project", ""), getattr(a, "json", False)

    try:
        index = wl.load_index(a.index)
        pid = None
        if project:
            pid = wl.resolve_project(project)
            if not pid:
                raise wl.WordlistError(f"project {project!r} is not mounted in this sandbox")
        cat = wl.Catalog(index, pid)
        if a.cmd == "tree":
            res = cat.tree(a.category)
            text = wl.format_tree(res)
        elif a.cmd == "search":
            res = cat.search(a.category, a.tech, a.query, a.max_lines, a.fmt, a.pack, a.limit, a.permutation)
            text = wl.format_search(res)
        elif a.cmd == "info":
            res = cat.info(a.ref)
            text = wl.format_info(res)
        else:
            res = {"path": cat.path(a.ref)}
            text = res["path"]
    except wl.WordlistError as ex:
        print(f"wl: {ex}", file=sys.stderr)
        return 2
    if as_json:
        json.dump(res, sys.stdout, indent=1, default=str)
        sys.stdout.write("\n")
    else:
        print(text)
    return 0


def run(argv: list[str] | None = None) -> int:
    try:
        return main(argv)
    except BrokenPipeError:
        # `wl search ... | head` closed the pipe early: not an error. stdout goes to /dev/null so
        # the interpreter's final flush does not raise again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    sys.exit(run())
