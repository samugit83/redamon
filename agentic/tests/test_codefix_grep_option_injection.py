"""CodeFix github_grep must take its pattern as a pattern, never as a ripgrep option.

`--pre=sh` as the pattern made rg run `sh <file>` on every searched file, as root
in the agent (the same flaw fs_grep had before 7.10.0).
"""
import asyncio
import shutil
import types
from unittest import mock

import pytest

from cypherfix_codefix.tools import grep_tool
from cypherfix_codefix.tools.grep_tool import github_grep


def _state(repo):
    return types.SimpleNamespace(repo_path=str(repo))


def test_a_pattern_that_looks_like_an_option_runs_nothing(tmp_path):
    if not shutil.which("rg"):
        pytest.skip("ripgrep (rg) not installed")
    repo = tmp_path / "repo"
    repo.mkdir()
    marker = tmp_path / "marker"
    (repo / "x.sh").write_text(f"touch {marker}\n")

    asyncio.run(github_grep(_state(repo), pattern="--pre=sh"))

    assert not marker.exists(), "rg ran a repository file as a shell script"


def test_the_pattern_travels_behind_e_and_the_path_behind_the_end_of_options(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    done = types.SimpleNamespace(returncode=1, stdout="", stderr="")
    with mock.patch.object(grep_tool.subprocess, "run", return_value=done) as run:
        asyncio.run(github_grep(_state(repo), pattern="--pre=sh", glob="*.py"))

    cmd = run.call_args.args[0]
    assert cmd[:3] == ["rg", "-e", "--pre=sh"]
    assert cmd[-2:] == ["--", str(repo)]
    assert cmd.count("--pre=sh") == 1
