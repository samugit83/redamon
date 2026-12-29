"""Which plugin folders git and the image builds see.

An installed Core plugin must reach the agent and recon builds and never a commit. A plugin
checkout must reach neither: it is another repository, and one of them is private.
"""
import fnmatch
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _rules(name: str) -> list[str]:
    lines = (ROOT / name).read_text().splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def _dropped(path: str, rules: list[str]) -> bool:
    """Docker's rule for these files: the last pattern matching the path or a parent decides."""
    dropped = False
    parts = path.split("/")
    prefixes = ["/".join(parts[: i + 1]) for i in range(len(parts))]
    for rule in rules:
        keep, pattern = rule.startswith("!"), rule.lstrip("!").rstrip("/")
        names = [pattern, pattern[3:]] if pattern.startswith("**/") else [pattern]
        if any(fnmatch.fnmatchcase(p, n) for p in prefixes for n in names if n.count("/") == p.count("/") or "**" in n):
            dropped = not keep
    return dropped


@pytest.mark.parametrize("path", [
    "redamon-plugins/plugins/x/plugin.json",
    "redamon-private-plugins/x/core-plugin.json",
    "redamon-private-plugins/.git/config",
    "webapp/src/core-plugins/x/index.ts",
    ".git/config",
    "core-plugins/x/.git/config",
])
def test_a_checkout_never_enters_a_root_build(path):
    assert _dropped(path, _rules(".dockerignore"))


@pytest.mark.parametrize("path", [
    "core-plugins/README.md",
    "core-plugins/installed.json",
    "core-plugins/x/python/agent/__init__.py",
    # Each of these is dropped elsewhere in the context, and the plugin's hash covers them.
    "core-plugins/x/images/worker/Dockerfile",
    "core-plugins/x/images/worker/.dockerignore",
    "core-plugins/x/docker-compose.lab.yml",
    "core-plugins/x/python/agent/env/a.py",
    "core-plugins/x/webapp/dist/a.js",
    "core_hooks/version.py",
])
def test_an_installed_core_plugin_enters_a_root_build(path):
    assert not _dropped(path, _rules(".dockerignore"))


def test_the_maintainers_copy_never_enters_the_webapp_build():
    assert _dropped("src/core-plugins/x/index.ts", _rules("webapp/.dockerignore"))
    assert not _dropped("src/lib/corePlugins/coreKeyring.ts", _rules("webapp/.dockerignore"))


@pytest.mark.parametrize("path,ignored", [
    ("core-plugins/installed.json", True),
    ("core-plugins/x/core-plugin.json", True),
    ("core-plugins/README.md", False),
    ("redamon-private-plugins/README.md", True),
    ("webapp/src/core-plugins/x/index.ts", True),
    ("webapp/src/lib/corePlugins/coreKeyring.ts", False),
])
def test_git_sees_only_the_readme(path, ignored):
    if shutil.which("git") is None or not (ROOT / ".git").exists():
        pytest.skip("needs git and a checkout")
    r = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(ROOT), "check-ignore", "-q", "--no-index", path])
    assert r.returncode == (0 if ignored else 1)
