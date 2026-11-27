"""The CodeFix prompt lists only the tools the build sandbox has (CypherFix bug 6).

The prompt promised Go 1.22, Java 21 with Maven, Ruby 3.3, PHP 8.4 with
Composer, .NET 8, jq, wget, unzip, file and ssh, and the github_bash tool
description repeated most of it; the sandbox image is node:20-bookworm-slim with
Python 3, git, ripgrep, curl and build-essential. Runs spent iterations on
toolchains that do not exist. Now the image writes /etc/codefix/runtimes at build
(scanners/codefix_sandbox/list_runtimes.sh, one line per tool whose version
command ran), the run reads it once the sandbox is up, and the prompt renders
that list and nothing else. With no sandbox the prompt says builds are unavailable.

The built image itself is checked by tests/codefix_sandbox_runtimes_live.sh.

Run: ./agentic/run_tests.sh tests/test_codefix_runtimes.py
"""
import asyncio
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from codefix_fakes import Session  # noqa: E402
from cypherfix_codefix import sandbox_client  # noqa: E402
from cypherfix_codefix.prompts import system as prompt_module  # noqa: E402
from cypherfix_codefix.prompts.system import build_codefix_system_prompt  # noqa: E402
from cypherfix_codefix.state import CodeFixSettings  # noqa: E402
from cypherfix_codefix.tools import CODEFIX_TOOLS  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SANDBOX_DIR = REPO_ROOT / "scanners" / "codefix_sandbox"

#: Every toolchain or tool the old prompt named, as the prompt would spell it.
RUNTIME_WORDS = [
    r"\bnode(\.js)?\b", r"\bnpm\b", r"\bnpx\b", r"\byarn\b", r"\bpnpm\b", r"\bpython ?3", r"\bpip3?\b",
    r"\bgo (build|test|mod)\b", r"\bgo 1\.", r"\bgolang\b", r"\bjava\b", r"\bjavac\b", r"\bopenjdk\b",
    r"\bmvn\b", r"\bmaven\b", r"\bruby\b", r"\bgem\b", r"\bbundler?\b", r"\bphp\b", r"\bcomposer\b",
    r"\bdotnet\b", r"\.net\b", r"\bgcc\b", r"\bg\+\+", r"\bripgrep\b", r"\bjq\b", r"\bwget\b",
    r"\bunzip\b", r"\bssh\b", r"\bcurl\b",
]

REMEDIATION = {"title": "SQL injection in the login handler", "remediationType": "code_fix",
               "severity": "high", "description": "The handler concatenates input into a query.",
               "solution": "Use a parameterised query.", "evidence": "A quote breaks the query.",
               "cveIds": [], "affectedAssets": ["app.example.test"]}


def runtime_words_in(text):
    return sorted({p for p in RUNTIME_WORDS if re.search(p, text, re.IGNORECASE)})


def prompt(**kwargs):
    settings = CodeFixSettings(github_repo="acme/app", default_branch="main")
    return build_codefix_system_prompt(REMEDIATION, "app/\nREADME.md", settings, **kwargs)


class TestThePrompt:
    def test_it_renders_the_list_it_is_given_and_nothing_else(self):
        text = prompt(sandbox_ready=True, runtimes=[("python3", "Python 3.11.2"), ("git", "git version 2.39.5")])
        assert "- python3: Python 3.11.2\n- git: git version 2.39.5\n" in text
        assert "nothing else is installed" in text
        others = runtime_words_in(text.replace("python3: Python 3.11.2", ""))
        assert others == [], f"the prompt names tools the sandbox did not report: {others}"

    def test_without_a_sandbox_it_says_builds_are_unavailable(self):
        text = prompt(sandbox_ready=False, runtimes=None)
        assert "Build Sandbox: unavailable" in text
        assert "github_bash cannot run any command" in text
        assert runtime_words_in(text) == []

    def test_without_a_sandbox_the_command_rules_send_nobody_to_github_bash(self):
        text = prompt(sandbox_ready=False, runtimes=None)
        assert text.count("## Running Commands") == 1
        assert "do not call github_bash" in text
        assert "Use github_bash for" not in text
        assert "Install project dependencies" not in text

    @pytest.mark.parametrize("runtimes", [[("python3", "Python 3.11.2")], None])
    def test_with_a_sandbox_the_command_rules_use_github_bash(self, runtimes):
        text = prompt(sandbox_ready=True, runtimes=runtimes)
        assert text.count("## Running Commands") == 1
        assert "Use github_bash for: running tests" in text
        assert "do not call github_bash" not in text

    def test_its_default_is_no_sandbox(self):
        assert "Build Sandbox: unavailable" in prompt()

    def test_a_sandbox_that_reported_nothing_is_not_given_a_list(self):
        for runtimes in (None, []):
            text = prompt(sandbox_ready=True, runtimes=runtimes)
            assert "did not report" in text
            assert "command -v" in text
            assert runtime_words_in(text) == []

    def test_no_runtime_list_is_written_in_the_prompt_source(self):
        source = Path(prompt_module.__file__).read_text(encoding="utf-8")
        assert runtime_words_in(source) == []

    def test_the_github_bash_description_names_no_tool(self):
        (bash,) = [t for t in CODEFIX_TOOLS if t["name"] == "github_bash"]
        assert runtime_words_in(bash["description"]) == []
        assert "Build Sandbox section" in bash["description"]


class TestReadingTheList:
    def test_parse_keeps_tool_lines_and_skips_anything_else(self):
        text = ("node\tv20.20.2\n"
                "# a comment\n"
                "\n"
                "no tab here\n"
                "rm -rf /\tnot a command name\n"
                "git\tgit version 2.39.5\x1b[31m\n"
                "node\tv0.0.0 (a second line for node)\n"
                "curl\t" + "c" * 300 + "\n"
                "empty\t   \n")
        assert sandbox_client.parse_runtimes(text) == [
            ("node", "v20.20.2"), ("git", "git version 2.39.5 [31m"), ("curl", "c" * 120)]

    def test_parse_keeps_at_most_forty_tools(self):
        text = "".join(f"tool{i}\tv{i}\n" for i in range(100))
        assert len(sandbox_client.parse_runtimes(text)) == 40

    def test_read_cats_the_file_the_image_wrote(self):
        calls = []

        async def run_bash(job_id, command, timeout=600):
            calls.append((job_id, command, timeout))
            return {"output": "node\tv20.20.2\ngit\tgit version 2.39.5\n", "exit_code": 0}

        with mock.patch.object(sandbox_client, "run_bash", run_bash):
            got = asyncio.run(sandbox_client.read_runtimes("job-1"))
        assert got == [("node", "v20.20.2"), ("git", "git version 2.39.5")]
        assert calls == [("job-1", "cat /etc/codefix/runtimes", 30)]

    @pytest.mark.parametrize("answer", [
        {"output": "cat: /etc/codefix/runtimes: No such file or directory", "exit_code": 1},
        {"output": "Error: sandbox execution failed: timed out", "exit_code": 1},
        {"output": "", "exit_code": 0},
        {"output": "garbage without tabs", "exit_code": 0},
    ])
    def test_an_image_without_a_list_reads_as_none(self, answer):
        async def run_bash(job_id, command, timeout=600):
            return answer

        with mock.patch.object(sandbox_client, "run_bash", run_bash):
            assert asyncio.run(sandbox_client.read_runtimes("job-1")) is None

    @pytest.mark.parametrize("answer", [
        ["node\tv20.20.2"], "node\tv20.20.2", None, 0,
        {"output": ["node\tv20.20.2"], "exit_code": 0},
        {"output": None, "exit_code": 0},
        {"exit_code": 0},
    ])
    def test_an_answer_that_is_not_the_exec_object_reads_as_none(self, answer):
        """The webapp passthrough returns whatever JSON it got; anything but {output: str, exit_code: 0} is no list."""
        async def run_bash(job_id, command, timeout=600):
            return answer

        with mock.patch.object(sandbox_client, "run_bash", run_bash):
            assert asyncio.run(sandbox_client.read_runtimes("job-1")) is None


class TestTheRun:
    def test_the_prompt_gets_the_list_the_sandbox_reported(self):
        listed = [("node", "v20.20.2"), ("python3", "Python 3.11.2")]
        session = Session(["done"], sandbox=True, runtimes=listed).run()
        assert session.runtimes_read == session.spawned and len(session.spawned) == 1
        assert session.prompt_calls == [{"sandbox_ready": True, "runtimes": listed}]

    def test_with_no_sandbox_nothing_is_read_and_the_prompt_is_told(self):
        session = Session(["done"], sandbox=False).run()
        assert session.runtimes_read == []
        assert session.prompt_calls == [{"sandbox_ready": False, "runtimes": None}]


def _tool(directory, name, body):
    path = directory / name
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class TestTheProbeScript:
    """list_runtimes.sh prints a tool only when its version command ran."""

    def test_only_the_tools_that_answered_are_listed(self, tmp_path):
        sed = shutil.which("sed")
        if not sed or not Path("/bin/sh").exists():
            pytest.skip("needs /bin/sh and sed")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "sed").symlink_to(sed)
        _tool(bin_dir, "node", 'echo "v20.20.2"')
        _tool(bin_dir, "git", 'echo "git version 2.39.5"; echo "second line"')
        _tool(bin_dir, "java", 'echo "openjdk version \\"21\\"" >&2')
        _tool(bin_dir, "go", 'echo "go: not really installed" >&2; exit 1')
        _tool(bin_dir, "npm", 'exit 0')
        _tool(bin_dir, "rg", 'printf "\\n   ripgrep 13.0.0\\n"')
        done = subprocess.run(["/bin/sh", str(SANDBOX_DIR / "list_runtimes.sh")], capture_output=True,
                              text=True, env={"PATH": str(bin_dir)}, timeout=60)
        assert done.returncode == 0, done.stderr
        assert done.stdout == ("node\tv20.20.2\n"
                               "git\tgit version 2.39.5\n"
                               "rg\tripgrep 13.0.0\n"
                               'java\topenjdk version "21"\n')
        assert sandbox_client.parse_runtimes(done.stdout) == [
            ("node", "v20.20.2"), ("git", "git version 2.39.5"), ("rg", "ripgrep 13.0.0"),
            ("java", 'openjdk version "21"')]

    def test_an_image_with_none_of_the_tools_lists_nothing(self, tmp_path):
        if not Path("/bin/sh").exists():
            pytest.skip("needs /bin/sh")
        done = subprocess.run(["/bin/sh", str(SANDBOX_DIR / "list_runtimes.sh")], capture_output=True,
                              text=True, env={"PATH": str(tmp_path)}, timeout=60)
        assert (done.returncode, done.stdout) == (0, "")


class TestTheImage:
    """The Dockerfile writes the list after every layer that installs a tool, as root."""

    def test_the_list_is_written_by_the_last_build_step_and_before_the_user_switch(self):
        """Nothing that runs, copies or adds a file comes after the write, so nothing can add a tool unlisted."""
        lines = (SANDBOX_DIR / "Dockerfile").read_text(encoding="utf-8").splitlines()
        instructions = [(i, line.split()[0]) for i, line in enumerate(lines) if re.match(r"^[A-Z]+\s", line)]
        writes = [i for i, line in enumerate(lines) if "> /etc/codefix/runtimes" in line]
        assert len(writes) == 1
        (writing_run,) = [i for i, word in instructions if word == "RUN" and i <= writes[0]][-1:]
        after = [word for i, word in instructions if i > writing_run]
        assert not {"RUN", "COPY", "ADD"} & set(after), after
        assert after.count("USER") == 1
        copies = [lines[i] for i, word in instructions if word == "COPY"]
        assert copies[-1] == "COPY scanners/codefix_sandbox/list_runtimes.sh /usr/local/lib/codefix/list_runtimes.sh"
        assert "sh /usr/local/lib/codefix/list_runtimes.sh > /etc/codefix/runtimes" in lines[writes[0]]

    def test_an_image_without_node_python_or_git_fails_to_build(self):
        text = (SANDBOX_DIR / "Dockerfile").read_text(encoding="utf-8")
        assert "for tool in node python3 git; do" in text
        assert re.search(r'grep -qx "\$tool"\s*\\\s*\|\| \{ echo .*exit 1; \}', text)

    def test_the_reader_and_the_image_name_the_same_file(self):
        assert sandbox_client.RUNTIMES_FILE == "/etc/codefix/runtimes"
        assert sandbox_client.RUNTIMES_FILE in (SANDBOX_DIR / "Dockerfile").read_text(encoding="utf-8")
