"""The committed wordlist library (mcp/kali-sandbox/wordlists/) and how the Kali image uses it.

PLAN.md section 14: the catalog schema, the committed files (sha256, size, lines, LF, BOM,
orphans, combos), licences and notices, the lists that must never be committed
(pending sources, named-breach corpora), the Dockerfile order, and
tech-aliases.json. The agent's prompt map is checked in agentic/tests/test_wordlist_paths_guard.py.
The line-by-line content scans are in test_wordlist_library_content.py.

Run (root-agent section): python -m pytest tests/test_wordlist_catalog.py -q
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
LIB = REPO / "mcp" / "kali-sandbox" / "wordlists"
DOCKERFILE = REPO / "mcp" / "kali-sandbox" / "Dockerfile"
TOOLING = REPO / "tooling" / "scripts" / "wordlists"
VOCAB = REPO / "agentic" / "tradecraft" / "vocab.json"
sys.path.insert(0, str(TOOLING))

CATEGORIES = ["web/dirs", "web/files", "web/params", "web/vhosts", "dns/subdomains",
              "creds/users", "creds/passwords", "creds/combos", "cracking/rules"]
CATALOG = yaml.safe_load((LIB / "catalog.yaml").read_text(encoding="utf-8"))
FILES = CATALOG["files"]
IMAGE = CATALOG["image"]
SHIPPED = [e for e in FILES if e["pack"] == "core"]


# --------------------------------------------------------------------------- schema


def test_the_nine_categories_and_no_payload_category():
    assert CATALOG["schema_version"] == 1
    assert CATALOG["categories"] == CATEGORIES
    for e in FILES + IMAGE:
        assert e["category"] in CATEGORIES, e["id"]
        assert not any(w in e["category"] for w in ("payload", "fuzz", "attack")), e["id"]


def test_ids_are_unique_and_descriptions_present():
    ids = [e["id"] for e in FILES + IMAGE]
    assert len(ids) == len(set(ids))
    for e in FILES + IMAGE:
        assert re.fullmatch(r"[a-z0-9][a-z0-9_-]*", e["id"]), e["id"]  # image ids keep a package name (jwt_tool)
        assert e["description"].strip(), e["id"]
    descs = [e["description"] for e in FILES]
    assert len(descs) == len(set(descs)), "library descriptions are unique"


def test_every_committed_entry_has_source_licence_and_licence_file():
    for e in FILES:
        assert e["source"] in CATALOG["sources"], e["id"]
        assert e["licence"], e["id"]
        assert (LIB / e["licence_file"]).is_file(), e["id"]
        assert re.fullmatch(r"[0-9a-f]{64}", e["sha256"]), e["id"]


def test_tech_ids_are_in_vocab_or_tech_local():
    vocab = {t["id"] for t in json.loads(VOCAB.read_text())["technologies"]}
    local = {t["id"] for t in yaml.safe_load((LIB / "tech-local.yaml").read_text())["technologies"]}
    for e in FILES + IMAGE:
        for t in e["tech"]:
            assert t in vocab or t in local, (e["id"], t)


def test_one_start_per_category_always_required_and_shipped():
    starts: dict[str, list[str]] = {}
    for e in FILES + IMAGE:
        if e.get("start"):
            starts.setdefault(e["category"], []).append(e["id"])
            assert e.get("required"), f"start {e['id']} must be required"
            if e in FILES:
                assert e["pack"] == "core", f"start {e['id']} must ship"
    assert {c: len(v) for c, v in starts.items()} == {c: 1 for c in CATEGORIES}, starts
    assert next(e for e in IMAGE if e.get("offline_start"))["package_path"] == "/usr/share/wordlists/rockyou.txt"


def test_recommended_lists_ship():
    for e in FILES:
        if e.get("recommended"):
            assert e["pack"] == "core", e["id"]
    assert next(e for e in FILES if e["id"] == "sl-scraped-jwt-secrets").get("recommended"), "the main JWT secret list"


def test_core_pack_is_decided_by_bytes():
    for e in FILES:
        small = e["bytes"] <= 1024 * 1024
        assert (e["pack"] == "core") == (small or bool(e.get("start")) or bool(e.get("recommended"))), e["id"]


def test_the_required_paths_prompts_name_are_all_catalogued():
    required = {e.get("package_path") for e in IMAGE if e.get("required")}
    required |= {a for e in FILES if e.get("required") for a in e.get("aliases", [])}
    required.discard(None)
    assert len(required) == 35, sorted(required)
    rock = next(e for e in IMAGE if e.get("package_path") == "/usr/share/wordlists/rockyou.txt")
    assert rock["aliases"] == ["/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt"]


def test_the_metasploit_pair_files_are_derived_to_colon_copies():
    derived = [e for e in IMAGE if e.get("derive_colon")]
    space = [e for e in derived if e["derive_colon"] is True
             and e["package_path"].startswith("/usr/share/metasploit-framework/data/wordlists/")]
    assert len(space) >= 15, "the 14 *_userpass / *_user_pass files plus sap_default"
    assert "img-metasploit-piata-ssh-userpass" in {e["id"] for e in derived}
    for e in derived:
        assert e["category"] == "creds/combos" and e["format"] in ("pairs-space", "pairs-slash", "csv"), e["id"]


def test_permutation_words_are_tagged_and_rules_curated():
    assert {e["id"] for e in FILES if e.get("use") == "permutation"} >= {"alt-words", "dg-words", "dmut-words"}
    ranks = sorted((e["curated_rank"], e["package_path"]) for e in IMAGE if e.get("curated_rank"))
    assert [p.rsplit("/", 1)[1] for _, p in ranks] == ["best66.rule", "OneRuleToRuleThemAll.rule", "dive.rule"]


# --------------------------------------------------------------------------- committed files


def test_committed_files_match_the_catalog_and_the_format_rules():
    for e in SHIPPED:
        raw = (LIB / e["file"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == e["sha256"], e["id"]
        assert len(raw) == e["bytes"], e["id"]
        assert len(raw) <= 5 * 1024 * 1024, e["id"]
        assert not raw.startswith(b"\xef\xbb\xbf") and b"\r" not in raw and raw.endswith(b"\n"), e["id"]
        lines = raw.decode("utf-8").split("\n")[:-1]
        assert len(lines) == e["lines"], e["id"]
        assert sum(1 for x in lines if x.strip()) >= 3, e["id"]
        if e["category"] == "creds/combos":
            assert all(":" in x for x in lines), f"{e['id']}: every combos line is user:pass"


def test_no_orphan_and_no_unshipped_file():
    listed = {str(LIB / e["file"]) for e in SHIPPED}
    on_disk = {str(p) for p in (LIB / "files").rglob("*") if p.is_file()}
    assert on_disk == listed


def test_dot_gitattributes_keeps_the_bytes_exact():
    assert "mcp/kali-sandbox/wordlists/files/** -text -diff linguist-vendored" in (REPO / ".gitattributes").read_text()


# --------------------------------------------------------------------------- licences and exclusions


def test_notice_covers_every_modified_file_with_a_date():
    notice = (LIB / "NOTICE.md").read_text()
    assert "not** covered by RedAmon's MIT licence" in notice
    for e in FILES:
        modified = e.get("upstream", {}).get("sha256") != e["sha256"]
        if modified:
            assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", e.get("modified", "")), e["id"]
            assert f"`{e['id']}`" in notice, e["id"]
        else:
            assert "modified" not in e, e["id"]


def test_agpl_lists_stay_byte_identical_to_upstream():
    agpl = [e for e in FILES if e["licence"].startswith("AGPL")]
    assert agpl
    for e in agpl:
        assert e["sha256"] == e["upstream"]["sha256"] and "modified" not in e, e["id"]


def test_fuzzdb_and_skipfish_licences_are_complete():
    assert CATALOG["sources"]["fuzzdb"]["licence"] == "BSD-3-Clause AND CC-BY-3.0"
    for i in ("fdb-wordlistskipfish", "sl-extensions-skipfish"):
        e = next(x for x in FILES if x["id"] == i)
        assert "Apache-2.0" in e["attribution"]


def test_no_pending_source_or_entry_is_committed():
    import select_lists
    pending = {s for s, v in select_lists.SOURCES.items() if v[4] != "redistributable"}
    assert pending, "the tooling lists the sources without a licence"
    for e in FILES:
        assert e.get("licence_status") != "pending-permission", e["id"]
        assert e["source"] not in pending, e["id"]
    assert not set(CATALOG["sources"]) & pending
    for p in (LIB / "files").iterdir():
        assert p.name not in pending, p


D21 = re.compile(r"Passwords/Leaked-Databases/(?!rockyou-\d+\.txt$|twitter-banned\.txt$)|jeanphorn/leaked/|"
                 r"faithwriters\.txt$|passwds/phpbb\.txt$")


def test_no_named_breach_corpus_is_committed():
    for e in FILES:
        for path in (e["file"], e.get("upstream", {}).get("path") or ""):
            assert not D21.search(path), e["id"]
    for p in (LIB / "files").rglob("*"):
        assert not D21.search(str(p.relative_to(LIB))), p


def test_third_party_licenses_names_the_bundled_wordlists():
    text = (REPO / "THIRD-PARTY-LICENSES.md").read_text()
    assert "### Bundled wordlists" in text
    assert "`mcp/kali-sandbox/wordlists/files/**`" in text and "not covered by its MIT License" in text
    for meta in CATALOG["sources"].values():
        assert meta["homepage"] in text, meta["homepage"]


# --------------------------------------------------------------------------- the Dockerfile


def _docker_lines():
    return DOCKERFILE.read_text().splitlines()


def test_copy_goes_to_the_runtime_path_before_the_refresh_and_the_build_after_it():
    lines = _docker_lines()
    copy = next(i for i, l in enumerate(lines) if l.startswith("COPY kali-sandbox/wordlists/"))
    assert lines[copy].split() == ["COPY", "kali-sandbox/wordlists/", "/opt/wordlists/"], "no src/ copy"
    arg = next(i for i, l in enumerate(lines) if l.startswith("ARG MSF_REFRESH_STAMP"))
    build = next(i for i, l in enumerate(lines) if "python3 /opt/wordlists/build_index.py" in l)
    assert copy < arg < build, "COPY early, the index after the Metasploit refresh"
    assert lines[build].startswith("RUN ")


def test_the_smoke_step_runs_wl_and_checks_the_size_budget():
    text = DOCKERFILE.read_text()
    for needle in ("wl tree", "wl search web/dirs --tech tomcat", "wl info img-metasploit-piata-ssh-userpass-colon",
                   "du -sm /opt/wordlists", "ln -sf /opt/mcp_servers/wl.py /usr/local/bin/wl"):
        assert needle in text, needle


def test_the_replaced_downloads_are_gone_and_xato_stays():
    text = DOCKERFILE.read_text()
    for f in ("Web-Content/common.txt", "Web-Content/big.txt", "Web-Content/raft-medium-directories.txt",
              "Common-Credentials/10k-most-common.txt"):
        assert not re.search(r"curl[^\n]*" + re.escape(f), text), f"{f} is a committed copy now"
    assert re.search(r"curl[^\n]*xato-net-10-million-usernames\.txt", text), "the documented exception"
    replaced = {e["replaces_download"] for e in FILES if e.get("replaces_download")}
    assert replaced == {"/usr/share/seclists/Discovery/Web-Content/common.txt",
                        "/usr/share/seclists/Discovery/Web-Content/big.txt",
                        "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
                        "/usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt"}
    for e in FILES:
        if e.get("replaces_download"):
            assert e["aliases"] == [e["replaces_download"]] and e["required"] and e["pack"] == "core"


def test_the_build_context_does_not_exclude_the_library():
    ignore = (REPO / "mcp" / ".dockerignore").read_text().splitlines()
    assert not any(l.strip().rstrip("/") in ("kali-sandbox", "kali-sandbox/wordlists", "wordlists") for l in ignore)


# --------------------------------------------------------------------------- generated files


def test_tech_aliases_json_is_current():
    from wl_common import tech_aliases
    tech = {t for e in FILES + IMAGE for t in e["tech"]}
    current = json.loads((LIB / "tech-aliases.json").read_text())
    assert tech_aliases(str(VOCAB), tech) == current, "regenerate it: tooling/scripts/wordlists/write_catalog.py"
    assert current["aliases"]["apache tomcat"] == "tomcat"
