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
        kept = bool(e.get("start")) or bool(e.get("recommended")) or bool(e.get("remembered"))
        assert (e["pack"] == "core") == (small or kept), e["id"]


def test_a_remembered_list_ships_at_the_path_models_type():
    remembered = [e for e in FILES if e.get("remembered")]
    assert [e["id"] for e in remembered] == ["sl-dirbuster-2007-directory-list-2-3-medium"]
    for e in remembered:
        assert not e.get("recommended"), "a large remembered list must not lead a search"
        assert (LIB / e["file"]).is_file(), e["id"]
    assert "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt" in remembered[0]["links"]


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


def test_copy_goes_to_the_runtime_path_and_the_build_runs_after_every_install():
    lines = _docker_lines()
    copy = next(i for i, l in enumerate(lines) if l.startswith("COPY kali-sandbox/wordlists/"))
    assert lines[copy].split() == ["COPY", "kali-sandbox/wordlists/", "/opt/wordlists/"], "no src/ copy"
    last_apt = max(i for i, l in enumerate(lines) if "apt-get install" in l and not l.lstrip().startswith("#"))
    drift = next(i for i, l in enumerate(lines) if "kali-apt-drift.txt" in l and not l.lstrip().startswith("#"))
    build = next(i for i, l in enumerate(lines) if "python3 /opt/wordlists/build_index.py" in l)
    assert copy < build, "the lists are copied before the index is built"
    assert last_apt < drift < build, "the index describes the packages the image really ships"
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


# --------------------------------------------------------------------------- links, tags, descriptions


def test_links_are_the_seclists_paths_of_shipped_lists_and_collide_with_nothing():
    # A model types SecLists' own paths from memory; each shipped SecLists list answers there.
    taken = {e.get("package_path") for e in IMAGE} | {a for e in FILES + IMAGE for a in e.get("aliases", [])}
    seen = set()
    for e in FILES:
        up = e.get("upstream", {}).get("path", "")
        # SecLists renamed directory-list-2.3-* to DirBuster-2007_directory-list-2.3-*: both names.
        old = up.replace("/DirBuster-2007_", "/")
        for link in e.get("links", []):
            assert e["source"] == "seclists" and e["pack"] == "core", e["id"]
            assert link in ("/usr/share/seclists/" + up, "/usr/share/seclists/" + old), e["id"]
            assert not {"pairs-to-colon", "pass-user-to-colon"} & set(e["cleaning"]), f"{e['id']}: rewritten, not that file"
            assert link not in taken and link not in seen, link
            seen.add(link)
    assert "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt" in seen
    assert "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt" in seen
    assert "/usr/share/seclists/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-small.txt" in seen
    assert len(seen) > 300


def test_image_links_give_johns_rule_files_a_hashcat_path():
    links = {e["id"]: e["links"] for e in IMAGE if e.get("links")}
    assert links["img-john-best64"] == ["/usr/share/hashcat/rules/best64.rule"]
    assert links["img-john-oneruletorulethemall"] == ["/usr/share/hashcat/rules/OneRuleToRuleThemAll.rule"]
    hashcat = {os.path.basename(p) for e in IMAGE for p in [e.get("package_path") or "", *e.get("aliases", [])]
               if p.startswith("/usr/share/hashcat/rules/")}
    for list_id, paths in links.items():
        for p in paths:
            assert p.startswith("/usr/share/hashcat/rules/") and os.path.basename(p) not in hashcat, (list_id, p)


def test_every_hand_written_description_names_a_catalogued_list():
    table = yaml.safe_load((TOOLING / "descriptions.yaml").read_text(encoding="utf-8"))["lists"]
    ids = {e["id"] for e in FILES + IMAGE}
    assert sorted(set(table) - ids) == [], "a description for a list the catalog no longer has"
    by = {e["id"]: e for e in FILES + IMAGE}
    for list_id, text in table.items():
        assert by[list_id]["description"].startswith(text.rstrip(")").rstrip()[:40]), list_id


def test_no_description_is_only_a_file_name():
    # "Metasploit list: password" (88,406 lines) and "large (lib)" told the agent nothing.
    weak = re.compile(r"^Metasploit list: |\((helpers|lib)\)$|^SVNDigger: |^[\w .-]+ \((hashcat|john)\)$")
    assert [e["id"] for e in FILES + IMAGE if weak.search(e["description"])] == []


def test_tags_are_unique_and_the_mis_filed_lists_are_where_they_belong():
    for e in FILES + IMAGE:
        assert len(e["tech"]) == len(set(e["tech"])), e["id"]
    by = {e["id"]: e for e in FILES + IMAGE}
    for list_id in ("sl-mirai-botnet", "sl-python-heralding-sep2019"):
        assert (by[list_id]["category"], by[list_id]["format"]) == ("creds/combos", "combos"), list_id
    assert "python" not in by["sl-python-heralding-sep2019"]["tech"], "the honeypot's language, not a target's"
    assert "fdb-readme" not in by, "fuzzdb's README is notes and links, not passwords"
    assert by["img-metasploit-namelist"]["category"] == "dns/subdomains", "enum_dns's host names, not passwords"


def test_the_tech_searches_an_agent_runs_find_their_own_lists():
    def tagged(category):
        return {t for e in FILES + IMAGE if e["category"] == category for t in e["tech"]}
    assert {"ssh", "tomcat", "postgresql", "mysql", "gitlab", "ubiquiti", "artifactory",
            "axis-camera"} <= tagged("creds/combos")
    assert "nextjs" not in tagged("creds/combos"), "NeXT workstations are not Next.js"
    assert "apache-axis" not in tagged("creds/combos"), "Axis cameras are not Apache Axis"
    assert {"git", "aspnet", "apache"} <= tagged("web/files")
    assert "iot" in tagged("creds/passwords")
