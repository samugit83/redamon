"""Every wordlist path the agent is taught exists in the Kali image.

Scans all of agentic/ (Python and Markdown, tests excluded) and mcp/servers/*.py. A path under a
wordlist folder must be one of:
  - a catalogued package file marked `required` (the build fails without it), or an alias of one;
  - an old download path a committed copy replaced (O5 link, also required);
  - a folder the image catalog lists files in (/usr/share/john/rules/);
  - an /opt/wordlists link of a committed list or of a required image file, or the colon copy
    of a required one (an optional package file the image lacks is skipped at build time, link
    and copy included).
The bare file names of the hydra table resolve against its stated folder. The hydra `-C`
examples must name user:pass files: a derived colon copy or a combos list, never Metasploit's
space-separated originals.

Run: ./agentic/run_tests.sh tests/test_wordlist_paths_guard.py
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest
import yaml

_AGENTIC = Path(__file__).resolve().parents[1]
REPO = _AGENTIC.parent
if str(_AGENTIC) not in sys.path:
    sys.path.insert(0, str(_AGENTIC))

CATALOG_PATH = REPO / "mcp" / "kali-sandbox" / "wordlists" / "catalog.yaml"
if not CATALOG_PATH.exists():
    pytest.skip("needs the repository's mcp/kali-sandbox/wordlists (mounted at /repo in the gate)",
                allow_module_level=True)
CATALOG = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
MSF = "/usr/share/metasploit-framework/data/wordlists/"
LINK_EXTS = (".txt", ".lst", ".rule", ".hcmask", ".csv", ".conf")

REQUIRED = {e["package_path"] for e in CATALOG["image"] if e.get("required") and e.get("package_path")}
REQUIRED |= {a for e in CATALOG["image"] if e.get("required") for a in e.get("aliases", [])}
REQUIRED |= {a for e in CATALOG["files"] if e.get("required") for a in e.get("aliases", [])}
IMAGE_DIRS = {os.path.dirname(e["package_path"]) + "/" for e in CATALOG["image"] if e.get("package_path")}
WORDLIST_ROOTS = ("/usr/share/seclists/", "/usr/share/wordlists/", MSF, "/usr/share/hashcat/rules/",
                  "/usr/share/hashcat/masks/", "/usr/share/john/", "/usr/share/dnsrecon/", "/usr/share/nmap/nselib/data/")


def _link(e: dict, target: str) -> str:
    ext = os.path.splitext(target)[1].lower()
    return f"/opt/wordlists/{e['category']}/{e['id']}{ext if ext in LINK_EXTS else '.txt'}"


REQUIRED_IMAGE = [e for e in CATALOG["image"] if e.get("required")]
SHIPPED_LINKS = {_link(e, e["file"]) for e in CATALOG["files"] if e["pack"] == "core"}
SHIPPED_LINKS |= {_link(e, e.get("package_path") or e.get("package_resolve") or "") for e in REQUIRED_IMAGE}
DERIVED = {f"/opt/wordlists/derived/{e['id']}-colon.txt" for e in REQUIRED_IMAGE if e.get("derive_colon")}
SHIPPED_LINKS |= {f"/opt/wordlists/creds/combos/{e['id']}-colon.txt" for e in REQUIRED_IMAGE if e.get("derive_colon")}
COMBO_PATHS = DERIVED | {_link(e, e["file"]) for e in CATALOG["files"] if e["format"] == "combos" and e["pack"] == "core"}

PATH_RE = re.compile(r"(/usr/share/[A-Za-z0-9_.+/-]+|/opt/wordlists[A-Za-z0-9_.+/<>-]*)")


def _sources():
    for p in sorted(_AGENTIC.rglob("*")):
        rel = p.relative_to(_AGENTIC).parts
        if p.suffix not in (".py", ".md") or not p.is_file() or rel[0] in ("tests", "logs") or "node_modules" in rel:
            continue
        yield p
    yield from sorted((REPO / "mcp" / "servers").glob("*.py"))


def _named_paths():
    for p in _sources():
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in PATH_RE.finditer(text):
            path = m.group(1).rstrip(".,;:)")
            if path.startswith("/opt/wordlists") or path.startswith(WORDLIST_ROOTS):
                yield p.relative_to(REPO), path


def _verdict(path: str) -> bool:
    if "<" in path or path in ("/opt/wordlists", "/opt/wordlists/", "/opt/wordlists/derived/", "/opt/wordlists/index.json"):
        return True  # a placeholder in prose: /opt/wordlists/<category>/<id>.txt
    if path.startswith("/opt/wordlists/"):
        return path in SHIPPED_LINKS or path in DERIVED
    if path.endswith("/"):
        return path in IMAGE_DIRS or any(d.startswith(path) for d in IMAGE_DIRS)
    return path in REQUIRED


def test_the_scan_sees_the_known_prompt_paths():
    named = {p for _, p in _named_paths()}
    assert "/usr/share/wordlists/rockyou.txt" in named
    assert "/opt/wordlists/derived/img-metasploit-piata-ssh-userpass-colon.txt" in named
    assert len(REQUIRED) >= 35


def test_an_optional_image_files_link_or_colon_copy_is_refused():
    optional = [e for e in CATALOG["image"] if not e.get("required")]
    colon = next(e for e in optional if e.get("derive_colon"))
    assert not _verdict(f"/opt/wordlists/derived/{colon['id']}-colon.txt")
    assert not _verdict(f"/opt/wordlists/creds/combos/{colon['id']}-colon.txt")
    linked = next(e for e in optional if e.get("package_path"))
    assert not _verdict(_link(linked, linked["package_path"]))


def test_every_named_wordlist_path_exists_in_the_image():
    bad = sorted({f"{f}: {p}" for f, p in _named_paths() if not _verdict(p)})
    assert not bad, "a prompt names a wordlist path the image may not have:\n" + "\n".join(bad)


def test_the_hydra_table_bare_names_are_required_metasploit_files():
    from prompts.brute_force_credential_guess_prompts import HYDRA_WORDLIST_GUIDANCE
    assert MSF in HYDRA_WORDLIST_GUIDANCE, "the table states its folder"
    names = re.findall(r"`([A-Za-z0-9_.-]+\.(?:txt|lst))`", HYDRA_WORDLIST_GUIDANCE)
    assert len(names) >= 15
    for n in names:
        assert MSF + n in REQUIRED, n


def test_no_owa_paths_as_passwords():
    from prompts.brute_force_credential_guess_prompts import HYDRA_WORDLIST_GUIDANCE
    assert "http_owa_common" not in HYDRA_WORDLIST_GUIDANCE


def test_hydra_combo_examples_name_user_pass_files():
    from prompts import brute_force_credential_guess_prompts as bf
    texts = [getattr(bf, n) for n in dir(bf) if n.isupper() and isinstance(getattr(bf, n), str)]
    texts.append((REPO / "mcp" / "servers" / "network_recon_server.py").read_text())
    found = []
    for t in texts:
        for m in re.finditer(r"-C\s+(/\S+)", t):
            found.append(m.group(1).strip("'\"`"))
    assert found, "the -C examples are still there"
    for path in found:
        assert path in COMBO_PATHS, f"hydra -C needs user:pass lines; {path} is not a combos file"
        assert not path.startswith(MSF), path


def test_the_old_hardcoded_wordlist_blocks_are_gone():
    from prompts.tool_registry import TOOL_REGISTRY
    for tool in ("kali_shell", "execute_ffuf"):
        desc = TOOL_REGISTRY[tool]["description"]
        assert "`wordlists` tool" in desc
        for gone in ("big.txt", "raft-medium-directories.txt", "xato-net-10-million-usernames", "10k-most-common",
                     "/usr/share/john/rules/"):
            assert gone not in desc, f"{tool} still hardcodes {gone}"
    assert "**Wordlists:**" in TOOL_REGISTRY["kali_shell"]["description"]


def test_the_map_names_stable_starts_and_every_category():
    from prompts.tool_registry import TOOL_REGISTRY
    desc = TOOL_REGISTRY["wordlists"]["description"]
    for c in CATALOG["categories"]:
        assert f"     {c}" in desc, c
    assert "/usr/share/seclists/Discovery/Web-Content/common.txt" in desc
    assert "/usr/share/wordlists/rockyou.txt" in desc and "/usr/share/hashcat/rules/best66.rule" in desc
    assert "not the Kali `wordlists` command" in desc
    assert "max_lines=5000" in desc


def test_the_prompt_map_is_current():
    sys.path.insert(0, str(REPO / "tooling" / "scripts" / "wordlists"))
    import gen_prompt_map
    assert gen_prompt_map.main(["--check"]) == 0, "run tooling/scripts/wordlists/gen_prompt_map.py"
