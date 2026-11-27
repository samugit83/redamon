#!/usr/bin/env python3
"""Build /opt/wordlists: links, derived colon files and index.json, from catalog.yaml.

Runs at image build time with no network (mcp/kali-sandbox/Dockerfile), AFTER the Metasploit
refresh layer, so the index describes the package files the image really ships. The list
files themselves are COPYed into /opt/wordlists/files/ earlier; this step only adds links, the
`derived/` folder and the index, so no file is stored twice in the image.

It fails the build on: a missing committed file of the shipped pack, a sha256 or size mismatch,
a missing licence file, a category outside the nine, a missing description, a duplicate id, or a
missing required package file. A missing non-required package file is logged and left out.

Stdlib + PyYAML. Usage: python3 build_index.py [--root /opt/wordlists]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import io
import json
import os
import sys

import yaml

SCHEMA_VERSION = 1
CATEGORIES = (
    "web/dirs", "web/files", "web/params", "web/vhosts", "dns/subdomains",
    "creds/users", "creds/passwords", "creds/combos", "cracking/rules",
)
LINK_EXTS = (".txt", ".lst", ".rule", ".hcmask", ".csv", ".conf")
SMALL, MEDIUM = 5_000, 50_000
# Profiling is streamed; reading a whole list happens only below this size (rockyou has 14M lines).
DUP_CHECK_MAX_BYTES = 20 * 1024 * 1024
HEAD_LINES = 2000


class BuildError(Exception):
    pass


# --------------------------------------------------------------------------- colon derivation


def colon_from_space(line: str) -> str:
    """`user pass` -> `user:pass`, split on the FIRST space (passwords hold spaces); a one-field
    line is a user with an empty password."""
    user, sep, password = line.partition(" ")
    return f"{user}:{password}" if sep else f"{line}:"


def colon_from_slash(line: str) -> str:
    user, sep, password = line.partition("/")
    return f"{user}:{password}" if sep else f"{line}:"


def derive_colon(raw: bytes, rule) -> bytes:
    """The user:pass copy of a default-login file in another layout. Blank lines are skipped and
    the result always ends with LF (Metasploit's http_default_userpass.txt has no final one)."""
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n")
    out: list[str] = []
    if rule in (True, "space", "slash"):
        conv = colon_from_slash if rule == "slash" else colon_from_space
        for line in text.split("\n"):
            if not line.strip():
                continue
            if rule == "slash" and line.startswith("#"):
                continue  # nmap's `#!comment:` header lines
            out.append(conv(line))
    elif isinstance(rule, str) and rule.startswith("csv:"):
        _, u, p = rule.split(":")
        u, p = int(u), int(p)
        for row in csv.reader(io.StringIO(text)):
            if len(row) <= max(u, p):
                continue
            user, password = row[u].strip(), row[p].strip()
            if (not user and not password) or ":" in user:
                continue
            out.append(f"{user}:{password}")
    else:
        raise BuildError(f"unknown derive_colon rule {rule!r}")
    seen: set[str] = set()
    uniq = [x for x in out if not (x in seen or seen.add(x))]
    return ("\n".join(uniq) + "\n").encode("utf-8") if uniq else b""


# --------------------------------------------------------------------------- profiling


def tier(lines: int | None) -> str | None:
    if lines is None:
        return None
    return "small" if lines <= SMALL else "medium" if lines <= MEDIUM else "large"


def profile(path: str) -> dict:
    """Bounded: lines are counted by streaming, the format is read from the first lines, and
    duplicates are counted only for files under DUP_CHECK_MAX_BYTES."""
    size = os.path.getsize(path)
    lines = 0
    head: list[str] = []
    last = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            lines += chunk.count(b"\n")
            if len(head) < HEAD_LINES:
                head.extend(chunk.decode("utf-8", "replace").split("\n")[: HEAD_LINES - len(head)])
            last = chunk[-1:]
    if size and last != b"\n":
        lines += 1
    out = {"lines": lines, "bytes": size, "head": head}
    if size <= DUP_CHECK_MAX_BYTES:
        with open(path, "rb") as fh:
            body = [x for x in fh.read().split(b"\n") if x.strip()]
        out["duplicates"] = len(body) - len(set(body))
    return out


def detect_format(head: list[str], category: str) -> str:
    s = [x for x in head if x.strip() and not x.startswith("#")]
    if not s:
        return "empty"
    if category == "cracking/rules":
        return "mask" if sum(1 for x in s if x.startswith("?")) > len(s) / 2 else "rule"
    if category == "creds/combos":
        return "combos" if sum(1 for x in s if ":" in x) / len(s) > 0.9 else "pairs"
    if category.startswith("creds/"):
        return "words"
    if sum(1 for x in s if x.startswith("/")) / len(s) > 0.5:
        return "paths"
    return "words"


# --------------------------------------------------------------------------- resolution


def resolve_package(entry: dict) -> str | None:
    """A package file's path today: `package_path`, or `package_resolve` (`python:arjun/db/x.txt`:
    the module's folder through importlib, since the venv's Python version is in the path)."""
    if entry.get("package_path"):
        return entry["package_path"]
    spec_s = entry.get("package_resolve") or ""
    if not spec_s.startswith("python:"):
        return None
    module, _, rest = spec_s[len("python:"):].partition("/")
    try:
        spec = importlib.util.find_spec(module)
    except (ImportError, ValueError):
        return None
    if spec is None:
        return None
    base = list(spec.submodule_search_locations or [])[:1] or ([os.path.dirname(spec.origin)] if spec.origin else [])
    return os.path.join(base[0], rest) if base else None


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def link_name(entry_id: str, target: str) -> str:
    ext = os.path.splitext(target)[1].lower()
    return entry_id + (ext if ext in LINK_EXTS else ".txt")


def place_link(link: str, target: str) -> None:
    os.makedirs(os.path.dirname(link), exist_ok=True)
    if os.path.lexists(link):
        os.remove(link)
    os.symlink(target, link)


def place_remembered_links(e: dict, target: str, allowed: set, log) -> None:
    """An entry's `links`: paths a model remembers (SecLists' layout, hashcat's rules folder),
    linked to the list. A real file already at the path is a package's own and stays."""
    for link in e.get("links", []):
        if os.path.lexists(link) and not os.path.islink(link):
            log(f"[wordlists] {e['id']}: {link} is a real file, left as it is")
            continue
        place_link(link, target)
        allowed.add(link)


# --------------------------------------------------------------------------- build


INDEX_FIELDS = ("also", "tech", "description", "source", "licence", "format", "tier", "pack", "warnings",
                "start", "offline_start", "recommended", "required", "curated_rank", "use", "source_tree",
                "aliases", "links", "note", "attribution")


def build(root: str, log=print) -> dict:
    catalog = yaml.safe_load(open(os.path.join(root, "catalog.yaml"), encoding="utf-8"))
    if catalog.get("schema_version") != SCHEMA_VERSION:
        raise BuildError(f"catalog.yaml schema_version {catalog.get('schema_version')!r}, expected {SCHEMA_VERSION}")
    if tuple(catalog.get("categories", ())) != CATEGORIES:
        raise BuildError("catalog.yaml categories differ from the nine this build knows")
    aliases_path = os.path.join(root, "tech-aliases.json")
    tech_aliases = json.load(open(aliases_path, encoding="utf-8"))["aliases"] if os.path.exists(aliases_path) else {}

    errors: list[str] = []
    entries: list[dict] = []
    allowed: set[str] = set()
    seen: set[str] = set()

    def base_checks(e: dict) -> bool:
        ok = True
        if e.get("id") in seen:
            errors.append(f"duplicate id {e.get('id')}")
            ok = False
        seen.add(e.get("id"))
        if e.get("category") not in CATEGORIES:
            errors.append(f"{e.get('id')}: category {e.get('category')!r} is not one of the nine")
            ok = False
        if not (e.get("description") or "").strip():
            errors.append(f"{e.get('id')}: no description")
            ok = False
        return ok

    def record(e: dict, kind: str, target: str, prof: dict | None) -> dict:
        link = os.path.join(root, e["category"], link_name(e["id"], target))
        place_link(link, target)
        for extra in e.get("also") or []:
            if extra in CATEGORIES:
                place_link(os.path.join(root, extra, link_name(e["id"], target)), target)
        out = {"id": e["id"], "category": e["category"], "kind": kind, "path": link, "target": target}
        out.update({k: e[k] for k in INDEX_FIELDS if e.get(k) not in (None, [], False)})
        if prof:
            out["lines"], out["bytes"] = prof["lines"], prof["bytes"]
            out.setdefault("format", detect_format(prof["head"], e["category"]))
            out["tier"] = out.get("tier") or tier(prof["lines"])
            if prof.get("duplicates"):
                out["duplicates"] = prof["duplicates"]
            if out.get("format") == "paths" and not any("leading slash" in w for w in out.get("warnings", [])):
                out.setdefault("warnings", []).append("leading slash: with ffuf use -u http://target immediately followed by FUZZ")
        entries.append(out)
        return out

    # Committed library files.
    for e in catalog.get("files", []):
        if not base_checks(e):
            continue
        path = os.path.join(root, e["file"])
        licence = os.path.join(root, e.get("licence_file") or "")
        if not e.get("licence_file") or not os.path.isfile(licence):
            errors.append(f"{e['id']}: licence file {e.get('licence_file')!r} missing")
        if not os.path.isfile(path):
            if e.get("pack") == "core" or e.get("required") or e.get("start"):
                errors.append(f"{e['id']}: committed file {e['file']} missing")
            continue  # an extended-pack list this image does not ship
        if os.path.getsize(path) != e.get("bytes") or sha256_of(path) != e.get("sha256"):
            errors.append(f"{e['id']}: {e['file']} does not match its sha256 and size in catalog.yaml")
            continue
        out = record(e, "library", path, None)
        out["lines"], out["bytes"] = e["lines"], e["bytes"]
        # Each alias, a /usr/share path that prompts name, links to this copy.
        for alias in e.get("aliases", []):
            place_link(alias, path)
            allowed.add(alias)
        place_remembered_links(e, path, allowed, log)

    # Lists the image's packages ship.
    for e in catalog.get("image", []):
        if not base_checks(e):
            continue
        target = resolve_package(e)
        volume = "volume" in (e.get("origin") or "")
        if volume:
            # Mounted at run time (nuclei templates): indexed now, offered only while present.
            out = record(e, "image", target, None)
            out["volume"] = True
            allowed.add(target)
            continue
        if not target or not os.path.isfile(target):
            if e.get("required"):
                errors.append(f"{e['id']}: required package file {target or e.get('package_resolve')} missing")
            else:
                log(f"[wordlists] skip {e['id']}: {target or e.get('package_resolve')} not in this image")
            continue
        for alias in e.get("aliases", []):
            if not os.path.exists(alias):
                (errors.append if e.get("required") else log)(f"{e['id']}: alias {alias} missing")
            else:
                allowed.add(alias)
        place_remembered_links(e, target, allowed, log)
        allowed.add(target)
        record(e, "image", target, profile(target))
        if e.get("derive_colon"):
            dest = os.path.join(root, "derived", f"{e['id']}-colon.txt")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            body = derive_colon(open(target, "rb").read(), e["derive_colon"])
            if not body:
                errors.append(f"{e['id']}: its colon copy is empty")
                continue
            with open(dest, "wb") as fh:
                fh.write(body)
            d = {"id": f"{e['id']}-colon", "category": "creds/combos", "tech": e.get("tech", []),
                 "description": e["description"].replace(" (space-separated pairs)", "").rstrip(".")
                 + " (user:pass copy derived for hydra -C)",
                 "source": e.get("source"), "format": "combos", "required": bool(e.get("required"))}
            if d["id"] in seen:
                errors.append(f"duplicate id {d['id']}")
                continue
            seen.add(d["id"])
            out = record(d, "derived", dest, profile(dest))
            out["parent"] = e["id"]

    if errors:
        raise BuildError("wordlist catalog check failed:\n  " + "\n  ".join(errors))

    index = {
        "schema_version": SCHEMA_VERSION,
        "root": root,
        "categories": list(CATEGORIES),
        "tech_aliases": tech_aliases,
        "allowed_files": sorted(allowed),
        "entries": sorted(entries, key=lambda x: (CATEGORIES.index(x["category"]), x["id"])),
    }
    tmp = os.path.join(root, ".index.json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(index, fh, indent=None, separators=(",", ":"), ensure_ascii=False)
    os.replace(tmp, os.path.join(root, "index.json"))
    return index


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=os.path.dirname(os.path.abspath(__file__)))
    a = ap.parse_args(argv)
    try:
        index = build(a.root)
    except BuildError as ex:
        print(f"[wordlists] {ex}", file=sys.stderr)
        return 1
    by_kind: dict[str, int] = {}
    for e in index["entries"]:
        by_kind[e["kind"]] = by_kind.get(e["kind"], 0) + 1
    print(f"[wordlists] index.json: {len(index['entries'])} entries {by_kind}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
