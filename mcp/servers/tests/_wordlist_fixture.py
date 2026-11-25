"""A synthetic /opt/wordlists for the wordlist tests: a catalog.yaml with committed files,
package files (in a fake package tree under the same temp folder) and the edge cases the build
and the library must handle. Synthetic words only.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import textwrap
from pathlib import Path

import yaml

SERVERS = Path(__file__).resolve().parents[1]
KALI_WORDLISTS = SERVERS.parent / "kali-sandbox" / "wordlists"
for p in (str(SERVERS), str(KALI_WORDLISTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

CATEGORIES = ["web/dirs", "web/files", "web/params", "web/vhosts", "dns/subdomains",
              "creds/users", "creds/passwords", "creds/combos", "cracking/rules"]


def _write(path: Path, body: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    return path


def _lines(words) -> bytes:
    return ("\n".join(words) + "\n").encode()


class Tree:
    """root: the /opt/wordlists stand-in; pkg: package files; ws: /workspace stand-in."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.root = tmp / "opt-wordlists"
        self.pkg = tmp / "pkg"
        self.ws = tmp / "workspace"
        self.files: list[dict] = []
        self.image: list[dict] = []

    # ---- committed files

    def add_file(self, id_, category, words, *, tech=(), pack="core", write=True, **extra) -> dict:
        rel = f"files/src/{category.replace('/', '_')}/{id_}.txt"
        body = _lines(words)
        if write:
            _write(self.root / rel, body)
        e = {"id": id_, "category": category, "tech": list(tech), "description": f"Synthetic list {id_}",
             "source": "src", "licence": "MIT", "licence_file": "LICENSES/src.txt", "file": rel,
             "sha256": hashlib.sha256(body).hexdigest(), "lines": len(words), "bytes": len(body),
             "format": extra.pop("format", "words"), "tier": "small", "pack": pack}
        e.update(extra)
        self.files.append(e)
        return e

    # ---- package (image) files

    def add_image(self, id_, category, rel, body: bytes | None, *, tech=(), **extra) -> dict:
        path = self.pkg / rel
        if body is not None:
            _write(path, body)
        e = {"id": id_, "category": category, "tech": list(tech), "description": f"Synthetic package list {id_}",
             "source": "pkg", "package_path": str(path)}
        e.update(extra)
        self.image.append(e)
        return e

    def write(self, *, aliases=None, schema_version=1) -> Path:
        _write(self.root / "LICENSES" / "src.txt", b"MIT License (synthetic)\n")
        catalog = {"schema_version": schema_version, "categories": CATEGORIES, "sources": {},
                   "files": self.files, "image": self.image, "ignored": []}
        (self.root / "catalog.yaml").write_text(yaml.safe_dump(catalog, sort_keys=False))
        (self.root / "tech-aliases.json").write_text(json.dumps({"schema_version": 1, "aliases": aliases or {
            "tomcat": "tomcat", "apache tomcat": "tomcat", "apache-tomcat": "tomcat", "ssh": "ssh", "jwt": "jwt"}}))
        return self.root


def standard_tree(tmp: Path) -> Tree:
    """Every category with a start, plus the ranking and derivation cases."""
    t = Tree(tmp)
    alias = tmp / "usr-share" / "seclists" / "common.txt"
    t.add_file("sl-common", "web/dirs", ["admin", "login", "backup", "images", "api"], start=True,
               required=True, recommended=True, aliases=[str(alias)], replaces_download=str(alias))
    t.add_file("tr-tomcat", "web/dirs", ["src/main/java/A.java", "manager/html", "x.java"], tech=["tomcat"],
               source_tree=True, warnings=["source-tree: mostly source files"])
    t.add_file("sl-tomcat", "web/dirs", ["manager/html", "host-manager/html", "manager/status", "examples"],
               tech=["tomcat"])
    t.add_file("sl-big", "web/dirs", [f"dir{i}" for i in range(6000)], recommended=True)
    t.add_file("sl-raft-small-files", "web/files", ["index.php", "config.php.bak", "web.config"], start=True,
               required=True, format="filenames")
    t.add_file("sl-burp-parameter-names", "web/params", ["id", "page", "q", "debug"], start=True, required=True)
    t.add_file("vhs-virtual-host-scanning", "web/vhosts", ["dev", "staging", "admin"], start=True, required=True,
               format="labels")
    t.add_file("sl-subdomains-top", "dns/subdomains", ["www", "mail", "dev", "api"], start=True, required=True,
               also=["web/vhosts"], format="labels")
    t.add_file("alt-words", "dns/subdomains", ["dev", "prod", "test"], use="permutation", format="labels")
    t.add_file("sl-top-usernames", "creds/users", ["root", "admin", "test"], start=True, required=True)
    t.add_file("sl-top-passwords", "creds/passwords", ["password", "123456", "admin"], start=True, required=True)
    t.add_file("sl-jwt-secrets", "creds/passwords", ["secret", "changeme", "jwtkey"], tech=["jwt"], recommended=True)
    t.add_file("dc-defaultcreds-combos", "creds/combos", ["admin:admin", "root:root", "user:user"], start=True,
               required=True, format="combos")
    t.add_file("sl-tomcat-betterdefaultpasslist", "creds/combos", ["tomcat:tomcat", "admin:admin", "both:tomcat"],
               tech=["tomcat"], recommended=True, format="combos")
    t.add_file("an-huge", "web/dirs", ["x", "y", "z"], pack="extended", write=False)
    # Package files: Metasploit-style space pairs (the R-16 cases), a CSV, a slash file.
    t.add_image("img-msf-piata-ssh-userpass", "creds/combos", "msf/piata_ssh_userpass.txt",
                b"root toor\nadmin admin pass\nuser\n\nguest guest", tech=["ssh"], derive_colon=True,
                required=True, format="pairs-space")
    t.add_image("img-msf-oracle-csv", "creds/combos", "msf/oracle_default_passwords.csv",
                b"Oracle,3,SCOTT,TIGER,HASH,note\nOracle,2,SYS,CHANGE_ON_INSTALL,HASH,x\nshort,row\n",
                tech=["oracle"], derive_colon="csv:2:3", format="csv")
    t.add_image("img-nmap-oracle-accounts", "creds/combos", "nmap/oracle-default-accounts.lst",
                b"#!comment: header\nAASH/AASH\nABM/ABM\nNOPASS\n", tech=["oracle"], derive_colon="slash")
    t.add_image("img-msf-unix-users", "creds/users", "msf/unix_users.txt", _lines(["root", "daemon", "bin"]),
                required=True)
    rock = t.add_image("img-kali-rockyou", "creds/passwords", "wordlists/rockyou.txt",
                       _lines(["123456", "password", "iloveyou"]), offline_start=True, recommended=True,
                       required=True)
    rock_alias = t.pkg / "seclists" / "rockyou.txt"
    rock_alias.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(rock["package_path"], rock_alias)
    rock["aliases"] = [str(rock_alias)]
    t.add_image("img-hashcat-best66", "cracking/rules", "hashcat/best66.rule", _lines([":", "c", "u", "$1"]),
                start=True, required=True, recommended=True, curated_rank=1)
    t.add_image("img-john-onerule", "cracking/rules", "john/OneRuleToRuleThemAll.rule",
                _lines([":", "r", "d", "c $1"] * 20), curated_rank=2, recommended=True)
    t.add_image("img-hashcat-dive", "cracking/rules", "hashcat/dive.rule", _lines(["$" + str(i) for i in range(50)]),
                curated_rank=3, recommended=True)
    t.add_image("img-hashcat-append-a", "cracking/rules", "hashcat/hybrid/append_a.rule", _lines(["$a", "$b", "$c"]))
    t.add_image("img-optional-missing", "web/dirs", "nowhere/missing.txt", None)
    t.add_image("img-nuclei-volume", "web/params", "nuclei/params.txt", None,
                origin="nuclei templates volume, mounted at run time: never required")
    # A package file beside an indexed one, that the index does NOT list.
    _write(t.pkg / "msf" / "not_indexed_secret.txt", b"kept out\n")
    return t


def build(tree: Tree, **write_kw) -> dict:
    import build_index
    tree.write(**write_kw)
    return build_index.build(str(tree.root), log=lambda *_: None)


def project(tree: Tree, pid: str, files: dict[str, bytes | str]) -> Path:
    """Files relative to /workspace/<pid>/ (a value starting with '->' makes a symlink)."""
    base = tree.ws / pid
    for rel, body in files.items():
        path = base / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, str) and body.startswith("->"):
            os.symlink(body[2:], path)
        else:
            path.write_bytes(body if isinstance(body, bytes) else textwrap.dedent(body).encode())
    return base
