"""The wordlist build step (mcp/kali-sandbox/wordlists/build_index.py) on a synthetic tree.

It runs in the Kali image after the Metasploit refresh layer and must fail the build on a
broken catalog, never ship a half index. Covers PLAN.md section 14 "Build step": the failures,
skipped optional package files, package_resolve, aliases (O5 links), the colon derivation rule and bounded profiling.

Run (root-agent section, agent image):
  python -m pytest mcp/servers/tests/test_wordlists_build_index.py -q
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _wordlist_fixture as fx  # noqa: E402

import build_index  # noqa: E402  (fx put mcp/kali-sandbox/wordlists on sys.path)


@pytest.fixture
def tree(tmp_path):
    return fx.standard_tree(tmp_path)


def _entry(index, id_):
    return next(e for e in index["entries"] if e["id"] == id_)


# --------------------------------------------------------------------------- the happy path


def test_index_has_every_shipped_entry_and_its_schema_version(tree):
    index = fx.build(tree)
    assert index["schema_version"] == build_index.SCHEMA_VERSION == 1
    ids = {e["id"] for e in index["entries"]}
    assert "sl-common" in ids and "img-msf-piata-ssh-userpass" in ids
    assert "an-huge" not in ids, "an extended-pack list this image does not ship is left out"
    assert "img-optional-missing" not in ids, "a missing non-required package file is skipped"
    on_disk = json.loads((tree.root / "index.json").read_text())
    assert on_disk["entries"] == index["entries"]


def test_links_point_at_the_files_and_also_links_exist(tree):
    index = fx.build(tree)
    e = _entry(index, "sl-common")
    assert e["path"] == str(tree.root / "web/dirs/sl-common.txt")
    assert os.path.islink(e["path"]) and os.path.realpath(e["path"]) == str(tree.root / tree.files[0]["file"])
    sub = _entry(index, "sl-subdomains-top")
    assert os.path.islink(tree.root / "web/vhosts/sl-subdomains-top.txt"), "an also: category gets its own link"
    assert sub["also"] == ["web/vhosts"]


def test_o5_old_download_path_becomes_a_link_to_the_committed_copy(tree):
    fx.build(tree)
    alias = Path(tree.files[0]["aliases"][0])
    assert alias.is_symlink()
    assert alias.read_text().splitlines()[0] == "admin"


def test_the_volume_entry_is_indexed_but_flagged(tree):
    index = fx.build(tree)
    e = _entry(index, "img-nuclei-volume")
    assert e["volume"] is True and "lines" not in e


def test_package_resolve_finds_a_module_folder(tree, tmp_path, monkeypatch):
    pkg = tmp_path / "pymods" / "fakepkg_wl"
    (pkg / "db").mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "db" / "medium.txt").write_text("id\nq\npage\n")
    monkeypatch.syspath_prepend(str(tmp_path / "pymods"))
    tree.image.append({"id": "img-fakepkg-medium", "category": "web/params", "tech": [],
                       "description": "Synthetic resolved list", "source": "fakepkg",
                       "package_resolve": "python:fakepkg_wl/db/medium.txt", "required": True})
    index = fx.build(tree)
    e = _entry(index, "img-fakepkg-medium")
    assert e["target"] == str(pkg / "db" / "medium.txt") and e["lines"] == 3
    assert e["target"] in index["allowed_files"]


# --------------------------------------------------------------------------- colon derivation


def test_space_pairs_split_on_the_first_space_with_the_r16_cases(tree):
    fx.build(tree)
    body = (tree.root / "derived" / "img-msf-piata-ssh-userpass-colon.txt").read_bytes()
    # A password with a space keeps it; a one-field line is a user with an empty password; the
    # blank line goes; the source had no final LF, the copy ends with one.
    assert body == b"root:toor\nadmin:admin pass\nuser:\nguest:guest\n"


def test_csv_and_slash_files_get_colon_copies(tree):
    fx.build(tree)
    assert (tree.root / "derived" / "img-msf-oracle-csv-colon.txt").read_bytes() == b"SCOTT:TIGER\nSYS:CHANGE_ON_INSTALL\n"
    assert (tree.root / "derived" / "img-nmap-oracle-accounts-colon.txt").read_bytes() == b"AASH:AASH\nABM:ABM\nNOPASS:\n"


def test_the_derived_entry_is_a_required_combos_list_linked_in_creds_combos(tree):
    index = fx.build(tree)
    d = _entry(index, "img-msf-piata-ssh-userpass-colon")
    assert d["kind"] == "derived" and d["format"] == "combos" and d["category"] == "creds/combos"
    assert d["parent"] == "img-msf-piata-ssh-userpass" and d["required"] is True
    assert os.path.realpath(d["path"]) == str(tree.root / "derived" / "img-msf-piata-ssh-userpass-colon.txt")
    assert d["lines"] == 4


@pytest.mark.parametrize("raw,rule,expected", [
    (b"a b\n", True, b"a:b\n"),
    (b"a  b c\n", "space", b"a: b c\n"),          # only the first space splits
    (b"\n\nonly\n", True, b"only:\n"),
    (b"x y\r\nx y\n", True, b"x:y\n"),             # CRLF and duplicates
    (b"#!comment\nu/p/q\n", "slash", b"u:p/q\n"),
])
def test_derive_colon_rules(raw, rule, expected):
    assert build_index.derive_colon(raw, rule) == expected


def test_an_unknown_derive_rule_fails():
    with pytest.raises(build_index.BuildError):
        build_index.derive_colon(b"a b\n", "tab")


# --------------------------------------------------------------------------- failures


def _fails(tree, match):
    with pytest.raises(build_index.BuildError, match=match):
        fx.build(tree)


def test_a_hash_mismatch_fails(tree):
    tree.files[1]["sha256"] = "0" * 64
    _fails(tree, "does not match its sha256")


def test_a_missing_licence_file_fails(tree):
    tree.files[2]["licence_file"] = "LICENSES/none.txt"
    _fails(tree, "licence file")


def test_a_missing_committed_core_file_fails(tree):
    os.remove(tree.root / tree.files[3]["file"])
    _fails(tree, "committed file .* missing")


def test_a_missing_required_package_file_fails(tree):
    os.remove(tree.pkg / "msf" / "unix_users.txt")
    _fails(tree, "required package file")


def test_a_missing_required_alias_fails(tree):
    os.remove(tree.pkg / "seclists" / "rockyou.txt")
    _fails(tree, "alias .* missing")


def test_a_bad_category_fails(tree):
    tree.files[1]["category"] = "payloads/sqli"
    _fails(tree, "is not one of the nine")


def test_a_missing_description_fails(tree):
    tree.image[3]["description"] = "  "
    _fails(tree, "no description")


def test_a_duplicate_id_fails(tree):
    tree.files[2]["id"] = tree.files[1]["id"]
    _fails(tree, "duplicate id")


def test_an_unknown_schema_version_fails(tree):
    with pytest.raises(build_index.BuildError, match="schema_version"):
        fx.build(tree, schema_version=2)


def test_a_failed_build_writes_no_index(tree):
    tree.files[1]["sha256"] = "0" * 64
    with pytest.raises(build_index.BuildError):
        fx.build(tree)
    assert not (tree.root / "index.json").exists()


def test_main_exits_1_on_a_broken_catalog(tree, capsys):
    tree.files[1]["sha256"] = "0" * 64
    tree.write()
    assert build_index.main(["--root", str(tree.root)]) == 1
    assert "does not match" in capsys.readouterr().err


# --------------------------------------------------------------------------- bounded profiling


def test_profiling_counts_lines_by_streaming_and_skips_the_dup_check_above_the_cap(tmp_path, monkeypatch):
    big = tmp_path / "big.txt"
    big.write_bytes(b"a\nb\na\nc")  # no final LF: still 4 lines
    p = build_index.profile(str(big))
    assert p["lines"] == 4 and p["duplicates"] == 1
    monkeypatch.setattr(build_index, "DUP_CHECK_MAX_BYTES", 2)
    p = build_index.profile(str(big))
    assert p["lines"] == 4 and "duplicates" not in p


def test_profiling_reads_only_the_first_lines_for_the_format(tmp_path):
    f = tmp_path / "paths.txt"
    f.write_text("\n".join(f"/p{i}" for i in range(build_index.HEAD_LINES * 3)) + "\n")
    p = build_index.profile(str(f))
    assert len(p["head"]) <= build_index.HEAD_LINES
    assert build_index.detect_format(p["head"], "web/dirs") == "paths"
