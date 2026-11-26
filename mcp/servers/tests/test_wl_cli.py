"""The `wl` CLI (mcp/servers/wl.py) over a synthetic index, and how it is committed.

At run time /opt/mcp_servers is the host's mcp/servers bind-mounted read-only, which hides the
image's chmod: wl.py must be executable in git itself, as redagraph.py is.

Run (root-agent section, agent image): python -m pytest mcp/servers/tests/test_wl_cli.py -q
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _wordlist_fixture as fx  # noqa: E402

import wl  # noqa: E402

WL_PY = fx.SERVERS / "wl.py"


@pytest.fixture
def index_path(tmp_path):
    t = fx.standard_tree(tmp_path)
    fx.build(t)
    return str(t.root / "index.json"), t


def _run(capsys, *argv):
    code = wl.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_tree_lists_the_nine_categories(index_path, capsys):
    path, _ = index_path
    code, out, _ = _run(capsys, "--index", path, "tree")
    assert code == 0
    for c in fx.CATEGORIES:
        assert c in out


def test_search_with_tech_and_json(index_path, capsys):
    path, _ = index_path
    code, out, _ = _run(capsys, "--index", path, "--json", "search", "web/dirs", "--tech", "tomcat")
    assert code == 0
    assert [e["id"] for e in json.loads(out)["results"]] == ["sl-tomcat", "tr-tomcat"]


def test_info_on_a_derived_colon_file(index_path, capsys):
    path, _ = index_path
    code, out, _ = _run(capsys, "--index", path, "info", "img-msf-piata-ssh-userpass-colon")
    assert code == 0 and "format: combos" in out and "root:toor" in out


def test_path_prints_only_the_path(index_path, capsys):
    path, t = index_path
    code, out, _ = _run(capsys, "--index", path, "path", "sl-common")
    assert code == 0 and out == f"{t.root}/web/dirs/sl-common.txt\n"


def test_errors_go_to_stderr_with_exit_2(index_path, capsys):
    path, _ = index_path
    code, out, err = _run(capsys, "--index", path, "path", "nope")
    assert code == 2 and out == "" and "no list" in err


def test_a_project_that_is_not_mounted_is_refused(index_path, capsys):
    path, _ = index_path
    code, _, err = _run(capsys, "--index", path, "--project", "../etc", "tree")
    assert code == 2 and "not mounted" in err


def test_a_missing_index_says_the_image_predates_the_catalog(tmp_path, capsys):
    code, _, err = _run(capsys, "--index", str(tmp_path / "none.json"), "tree")
    assert code == 2 and "predates the wordlist catalog" in err


def test_wl_py_is_committed_executable_with_a_shebang():
    assert WL_PY.read_text().startswith("#!/usr/bin/env python3\n")
    git = shutil.which("git")
    repo = fx.SERVERS.parents[1]
    if not git or not (repo / ".git").exists():
        pytest.skip("needs git and the repository's .git")
    out = subprocess.run([git, "-c", f"safe.directory={repo}", "-C", str(repo), "ls-files", "-s", "--", "mcp/servers/wl.py"],
                         capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip():
        pytest.skip("mcp/servers/wl.py is not in the git index yet")
    assert out.stdout.split()[0] == "100755"


def test_json_and_project_are_accepted_after_the_subcommand(index_path, capsys):
    path, _ = index_path
    code, out, _ = _run(capsys, "--index", path, "search", "web/dirs", "--tech", "tomcat", "--json")
    assert code == 0 and [e["id"] for e in json.loads(out)["results"]] == ["sl-tomcat", "tr-tomcat"]
    code, _, err = _run(capsys, "--index", path, "tree", "--project", "../etc")
    assert code == 2 and "not mounted" in err, "--project after the subcommand is parsed, then refused"
    code, out, _ = _run(capsys, "--index", path, "--json", "path", "sl-common")
    assert code == 0 and json.loads(out)["path"].endswith("/web/dirs/sl-common.txt"), "before it still works"


def test_a_pipe_closed_early_is_not_a_traceback(index_path, monkeypatch, tmp_path):
    path, _ = index_path
    sink = open(tmp_path / "sink", "w")

    class ClosedPipe:
        def write(self, _):
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self):
            pass

        def fileno(self):
            return sink.fileno()
    monkeypatch.setattr(sys, "stdout", ClosedPipe())
    assert wl.run(["--index", path, "--json", "search", "web/dirs"]) == 141
