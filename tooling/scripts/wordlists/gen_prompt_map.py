#!/usr/bin/env python3
"""Generate agentic/prompts/wordlists_map.json, the data of the wordlist map the `wordlists`
tool's description carries, from mcp/kali-sandbox/wordlists/catalog.yaml.

The agent image cannot read the Kali build context, so the map travels as this small generated
file; a 24,000-line catalog copy would be waste. Run it after any catalog change:

  python3 tooling/scripts/wordlists/gen_prompt_map.py           # write
  python3 tooling/scripts/wordlists/gen_prompt_map.py --check   # exit 1 when stale (a unit test runs it)
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import yaml

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
CATALOG = os.path.join(REPO, "mcp", "kali-sandbox", "wordlists", "catalog.yaml")
OUT = os.path.join(REPO, "agentic", "prompts", "wordlists_map.json")
ROOT = "/opt/wordlists"
LINK_EXTS = (".txt", ".lst", ".rule", ".hcmask", ".csv", ".conf")

# One short line of what a category holds, where the name alone does not say it.
HINTS = {
    "web/files": "file names by extension (bak, conf, sql...), extensions",
    "web/params": "parameter, header and GraphQL names",
    "dns/subdomains": "labels (permutation words only if asked)",
    "creds/combos": "user:pass for hydra -C: search with tech=<service> (ssh, tomcat, postgres...)",
    "cracking/rules": "hashcat/john rules, masks",
}


def _link(e: dict, target: str) -> str:
    ext = os.path.splitext(target)[1].lower()
    return f"{ROOT}/{e['category']}/{e['id']}{ext if ext in LINK_EXTS else '.txt'}"


def stable_path(e: dict) -> str:
    """A start's path that also works on an image older than the catalog: its
    /usr/share/... package path or alias when it has one, else the /opt/wordlists link."""
    if (e.get("package_path") or "").startswith("/usr/share/"):
        return e["package_path"]
    for a in e.get("aliases", []):
        if a.startswith("/usr/share/"):
            return a
    return _link(e, e.get("file") or e.get("package_path") or e.get("package_resolve") or "")


def build_map(catalog: dict) -> dict:
    shipped = [e for e in catalog["files"] if e.get("pack") == "core"]
    image = [e for e in catalog["image"] if "volume" not in (e.get("origin") or "")]
    cats = []
    for c in catalog["categories"]:
        es = [e for e in shipped + image if e["category"] == c]
        # The same count as the tool's tree: lists that also fit this category count here too.
        also = sum(1 for e in shipped + image if c in (e.get("also") or []))
        count = len(es) + also + (sum(1 for e in image if e.get("derive_colon")) if c == "creds/combos" else 0)
        start = next((e for e in es if e.get("start")), None)
        row = {"category": c, "lists": count, "start": stable_path(start) if start else None}
        if c == "creds/passwords":
            off = next((e for e in es if e.get("offline_start")), None)
            row["offline_start"] = stable_path(off) if off else None
        if c in HINTS:
            row["hint"] = HINTS[c]
        cats.append(row)
    return {"schema_version": 1, "generated_from": "mcp/kali-sandbox/wordlists/catalog.yaml",
            "generator": "tooling/scripts/wordlists/gen_prompt_map.py", "categories": cats}


def render(m: dict) -> str:
    return json.dumps(m, indent=1, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 when the committed map is stale")
    ap.add_argument("--catalog", default=CATALOG)
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args(argv)
    text = render(build_map(yaml.safe_load(open(a.catalog, encoding="utf-8"))))
    if a.check:
        current = open(a.out, encoding="utf-8").read() if os.path.exists(a.out) else ""
        if current != text:
            print(f"{os.path.relpath(a.out, REPO)} is stale: run tooling/scripts/wordlists/gen_prompt_map.py", file=sys.stderr)
            return 1
        return 0
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
