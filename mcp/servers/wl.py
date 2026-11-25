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
    ap = argparse.ArgumentParser(prog="wl", description="Search the wordlist catalog of /opt/wordlists.")
    ap.add_argument("--project", default="", help="include this project's own lists (/workspace/<id>/wordlists/)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--index", default=None, help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tree")
    t.add_argument("category", nargs="?")
    s = sub.add_parser("search")
    s.add_argument("category")
    s.add_argument("--tech")
    s.add_argument("--query")
    s.add_argument("--max-lines", type=int)
    s.add_argument("--format", dest="fmt")
    s.add_argument("--pack")
    s.add_argument("--limit", type=int, default=wl.DEFAULT_LIMIT)
    s.add_argument("--permutation", action="store_true", help="include permutation words (altdns, dnsgen)")
    i = sub.add_parser("info")
    i.add_argument("ref")
    p = sub.add_parser("path")
    p.add_argument("ref")
    a = ap.parse_args(argv)

    try:
        index = wl.load_index(a.index)
        pid = None
        if a.project:
            pid = wl.resolve_project(a.project)
            if not pid:
                raise wl.WordlistError(f"project {a.project!r} is not mounted in this sandbox")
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
    if a.json:
        json.dump(res, sys.stdout, indent=1, default=str)
        sys.stdout.write("\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
