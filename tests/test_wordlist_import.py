"""The wordlist import tooling (tooling/scripts/wordlists/), on synthetic input only.

No gate section collects tooling/, so its tests live here. They pin the cleaning
bugs the gate review found so they never return, the
category-aware rules, the colon rule, the CSV conversion, the stable dedupe sketch, the
selection rules and the guard that keeps pending and raw data out of git.

Run (root-agent section): python -m pytest tests/test_wordlist_import.py -q
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tooling" / "scripts" / "wordlists"))

import wl_common as w  # noqa: E402


def _kept(lines, category, **kw):
    return w.clean(lines, category, **kw)[0]


def _removed(lines, category, **kw):
    return dict(w.clean(lines, category, **kw)[1])


# --------------------------------------------------------------------------- header and comments


def test_a_bare_password_first_line_is_kept_r04():
    assert _kept(["password", "123456", "qwerty"], "creds/passwords")[0] == "password"
    assert _kept(["username", "admin"], "creds/users")[0] == "username"


def test_separator_headers_are_dropped():
    assert _kept(["username:password", "admin:admin", "root:toor"], "creds/combos") == ["admin:admin", "root:toor"]


def test_a_prose_comment_header_in_credential_lists_goes_but_hash_tokens_stay_r21():
    kept, removed, _ = w.clean(["# Top 500 weak passwords of 2019", "#hashtag", "password", "#1"], "creds/passwords")
    assert kept == ["#hashtag", "password", "#1"]
    assert removed == [("# Top 500 weak passwords of 2019", "comment-header")]


def test_every_combos_line_needs_a_colon_r21():
    kept, removed, _ = w.clean(["admin:admin", "just-a-word", "user:"], "creds/combos")
    assert kept == ["admin:admin", "user:"] and ("just-a-word", "not-a-pair") in removed


def test_credential_lines_keep_whitespace_and_hashes_web_lines_drop_comments():
    assert _kept(["  pass word ", "#x"], "creds/passwords") == ["  pass word ", "#x"]
    assert _kept(["  /admin  ", "# comment", "/login"], "web/dirs") == ["/admin", "/login"]


def test_rules_are_never_trimmed_or_reordered():
    rules = ["$ ", "c", ":", "c"]
    assert _kept(rules, "cracking/rules") == rules


def test_order_is_kept_and_duplicates_dropped():
    assert _kept(["b", "a", "b", "c"], "creds/passwords") == ["b", "a", "c"]


# --------------------------------------------------------------------------- real-world data


@pytest.mark.parametrize("line", ["someone@live.com", "someone@outlook.com", "first.last@gmail.com",
                                  "пїЅ@mail.ru", "x@library_art.com"])
def test_personal_addresses_are_removed_from_credential_lists(line):
    assert line not in _kept([line, "a", "b"], "creds/passwords")


def test_free_mail_is_removed_even_where_vendor_defaults_are_kept():
    kept = _kept(["admin@vendor-example.io", "someone@outlook.com", "x"], "creds/combos", vendor_defaults=True)
    assert "someone@outlook.com" not in kept


def test_an_address_under_an_unlisted_two_letter_tld_is_removed_and_retina_names_kept():
    assert w.real_data_reason("contact@firma.pl") == "email"
    assert w.real_data_reason("icon@2x.png") is None
    assert w.real_data_reason("x@2x.png", category="web/files") is None


def test_hotmail_is_a_password_but_a_host_in_web_lists():
    assert w.real_data_reason("hotmail.com", category="creds/passwords") is None
    assert w.real_data_reason("shop.somebrand.com", category="web/dirs") == "domain"


# --------------------------------------------------------------------------- payloads


@pytest.mark.parametrize("line", [
    "%2e%2e%2fetc", "%252e%252e%252f", "%c0%ae%c0%ae%c0%af", "%u002e%u002e%u002f", "foo%u200f.png",
    "1+union+select+1", "id=1'+and+1=1", "x%00.php", "a%0d%0aSet-Cookie:x", "&#x3c;script&#x3e;",
    ".p​hp", "new_srv EP-\xe5\x89\xaf.aspx", "cmd.exe?/c+dir",
])
def test_encoded_and_hidden_payloads_are_removed(line):
    assert w.junk_reason(line, "web/dirs") in ("payload", "control"), line


@pytest.mark.parametrize("line", ["/bin/shop.cgi", "?t=b&v=&dir=", "DeprecationError.php", "union_select.php",
                                  "trabajo..do", "admin", "wp-content/uploads"])
def test_known_false_positives_are_kept(line):
    assert w.junk_reason(line, "web/dirs") is None, line


def test_robots_wildcards_go_and_anchors_are_stripped_r22():
    kept, removed, ops = w.clean(["/private$", "/*.pdf$", "/search?q=", "/a/*/b"], "web/dirs", robots=True)
    assert kept == ["/private", "/search?q="]
    assert {r for _, r in removed} == {"robots-wildcard"} and "robots-anchors" in ops


def test_source_tree_lines_are_compiled_sources_not_test_folders():
    assert w.SOURCE_TREE_RE.search("src/main/java/org/A.java")
    assert w.SOURCE_TREE_RE.search("Nop.Web/Controllers/Home.cs")
    assert not w.SOURCE_TREE_RE.search("core/tests/bootstrap.php"), "a PHP site serves its tests/"
    assert not w.SOURCE_TREE_RE.search("admin/index.jsp"), "JSP pages are served"


# --------------------------------------------------------------------------- decoding


def test_latin1_credential_lines_are_transcoded_not_dropped():
    lines, stats = w.decode_lines("m\xfcller\nabc\n".encode("latin-1"), transcode=True)
    assert lines == ["müller", "abc"] and stats["transcoded"] == 1
    lines, stats = w.decode_lines("m\xfcller\nabc\n".encode("latin-1"))
    assert lines == ["abc"] and stats["invalid_utf8"] == 1


def test_bom_and_crlf_are_normalized():
    lines, stats = w.decode_lines(b"\xef\xbb\xbfa\r\nb\r\n")
    assert lines == ["a", "b"] and stats["bom"] and stats["crlf"] == 2


# --------------------------------------------------------------------------- conversions


@pytest.mark.parametrize("line,expected", [("root toor", "root:toor"), ("admin admin pass", "admin:admin pass"),
                                           ("user", "user:")])
def test_space_pairs_follow_the_r16_rule(line, expected):
    assert w.space_pair_to_colon(line) == expected


def test_csv_credentials_become_user_pass_with_their_product():
    raw = b"Vendor,Username,Password\nAcmeCam,admin,<blank>\nAcmeRouter,root,toor\nBad,a:b,x\nNone,,\n"
    lines, prods = w.csv_combos(raw)
    assert lines == ["admin:", "root:toor"] and prods == ["AcmeCam", "AcmeRouter"]


def test_the_dedupe_sketch_is_stable_across_processes():
    words = [f"word{i}" for i in range(1000)]
    here = w.sketch(words)
    code = (f"import sys; sys.path.insert(0, {str(REPO / 'tooling/scripts/wordlists')!r}); import wl_common as w; "
            "print(w.sketch([f'word{i}' for i in range(1000)]))")
    for seed in ("1", "2"):
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                             env={**os.environ, "PYTHONHASHSEED": seed}, check=True).stdout.strip()
        assert out == str(here)
    assert w.jaccard(here, here) == 1.0
    assert w.jaccard(here, w.sketch([f"other{i}" for i in range(1000)])) < 0.1
    assert w.norm_sha(["b", "a", "# c", "a "]) == w.norm_sha(["a", "b"])


# --------------------------------------------------------------------------- selection rules


@pytest.fixture
def select(monkeypatch):
    import select_lists as s
    s.entries.clear()
    monkeypatch.setattr(s, "VOCAB", {"tomcat": "tomcat", "wordpress": "wordpress"})
    return s


def _inv(*paths):
    return {"files": [{"path": p, "size": 10} for p in paths]}


def test_seclists_selection_excludes_breaches_payload_lists_and_bo0om_copies(select, monkeypatch):
    monkeypatch.setattr(select, "INV", {"danielmiessler__SecLists": _inv(
        "Passwords/Leaked-Databases/rockyou-10.txt", "Passwords/Leaked-Databases/twitter-banned.txt",
        "Passwords/Leaked-Databases/some-forum.txt", "Discovery/Web-Content/web-extensions-big.txt",
        "Discovery/Web-Content/common.txt", "Fuzzing/fuzz-Bo0oM.txt", "Fuzzing/extensions-skipfish.fuzz.txt",
        "Payloads/whatever.txt")})
    select.seclists()
    got = {e["path"] for e in select.entries if e["path"]}
    assert "Passwords/Leaked-Databases/rockyou-10.txt" in got and "Passwords/Leaked-Databases/twitter-banned.txt" in got
    assert "Passwords/Leaked-Databases/some-forum.txt" not in got, "a named breach"
    assert "Discovery/Web-Content/web-extensions-big.txt" not in got, "an upload-bypass list"
    assert "Fuzzing/fuzz-Bo0oM.txt" not in got, "only the original Bo0oM list ships"
    assert "Payloads/whatever.txt" not in got
    sk = next(e for e in select.entries if e["path"] == "Fuzzing/extensions-skipfish.fuzz.txt")
    assert "skipfish" in sk["tags"]


def test_trickest_lists_carry_their_robots_and_source_tags(select, monkeypatch):
    monkeypatch.setattr(select, "INV", {"trickest__wordlists": _inv("technologies/tomcat.txt", "robots/top-100.txt")})
    select.simple_git("trickest", select.r_trickest)
    tags = {e["path"]: e["tags"] for e in select.entries}
    assert tags == {"technologies/tomcat.txt": ["source-code"], "robots/top-100.txt": ["robots"]}
    assert next(e for e in select.entries if e["path"].startswith("technologies"))["tech"] == ["tomcat"]


def test_fuzzdb_named_breaches_are_never_selected(select):
    assert select.r_fuzzdb("wordlists-user-passwd/faithwriters.txt") is None
    assert select.r_fuzzdb("wordlists-user-passwd/passwds/phpbb.txt") is None
    assert select.SOURCES["fuzzdb"][1] == "BSD-3-Clause AND CC-BY-3.0"


def test_permutation_words_are_tagged(select):
    assert select.r_altdns("words.txt")[3]["tags"] == ["permutations"]
    assert select.r_permutation("dnsgen")("dnsgen/words.txt")[3]["tags"] == ["permutations"]


def test_one_rule_to_rule_them_still_is_not_selected_from_the_pending_source(select):
    assert "onerulestill" in select.SOURCES and select.SOURCES["onerulestill"][4] == "pending-permission"
    src = (REPO / "tooling/scripts/wordlists/select_lists.py").read_text()
    assert '("onerulestill", "OneRuleToRuleThemStill")' not in src


# --------------------------------------------------------------------------- the worktree guard


@pytest.fixture
def worktree(tmp_path):
    if not shutil.which("git"):
        pytest.skip("needs git")
    top = tmp_path / "repo"
    top.mkdir()
    subprocess.run(["git", "init", "-q", str(top)], check=True)
    (top / ".gitignore").write_text("/_local/\n")
    return top


def test_the_guard_refuses_a_committable_pending_or_work_path(worktree):
    import wl_paths
    assert wl_paths.committable(str(worktree / "library-pending"))
    assert wl_paths.committable(str(worktree / "deep" / "not" / "there"))
    with pytest.raises(SystemExit, match="could be committed"):
        wl_paths.guard(str(worktree / "removed"), "the work dir")


def test_the_guard_allows_ignored_and_outside_paths(worktree, tmp_path):
    import wl_paths
    assert not wl_paths.committable(str(worktree / "_local" / "pending"))
    assert not wl_paths.committable(str(tmp_path / "outside"))
    wl_paths.guard(str(worktree / "_local" / "raw"), "the work dir")


def test_the_scripts_refuse_a_pending_out_in_the_repository(worktree, monkeypatch):
    import wl_paths
    monkeypatch.chdir(worktree)
    with pytest.raises(SystemExit, match="could be committed"):
        wl_paths.parse("x", argv=["--work-dir", str(worktree / "_local" / "w"), "--pending-out", str(worktree / "pending")])


def test_assetnote_rows_cannot_write_outside_the_work_dir_or_read_local_files():
    import fetch_assetnote as fa
    out = "/work/raw/files/assetnote"
    ok = "https://wordlists-cdn.assetnote.io/data/manual/php.txt"
    assert fa.dest_for(out, "manual", "php.txt", ok) == f"{out}/manual/php.txt"
    for name in ("../../../.bashrc", "/etc/passwd", "a/b.txt", "..", ".", "", "a\\b.txt", "x\0.txt"):
        assert fa.dest_for(out, "manual", name, ok) is None, name
    for url in ("file:///etc/passwd", "http://example.test/x.txt", "ftp://example.test/x.txt"):
        assert fa.dest_for(out, "manual", "x.txt", url) is None, url
    assert fa.dest_for(out, "../x", "x.txt", ok) is None


def test_pair_converters_for_the_two_login_lists_filed_as_passwords():
    assert w.blank_password("root:(none)") == "root:"
    assert w.blank_password("root:xc3511") == "root:xc3511"
    assert w.pass_user_to_colon("!@#$%^&,ftpuser") == "ftpuser:!@#$%^&"
    assert w.pass_user_to_colon("$BLANKPASS,bacula") == "bacula:"
    assert w.pass_user_to_colon("a,b,c,admin") == "admin:a,b,c", "a password can hold commas, the user cannot"
