"""tooling/core_plugins/leak_check.py: nothing of a private plugin gets into this repository."""
import importlib.util
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("leak_check", REPO / "tooling/core_plugins/leak_check.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

SECRET = "moonbeam scanner"
#: Not written out below in the forms the check looks for: it reads this file too.
NAME = "moonbeam"


def git(repo, *args):
    done = subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
                          capture_output=True, text=True, check=True)
    return done.stdout.strip()


def add(repo, files, message="a change"):
    for path, text in files.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_bytes(text if isinstance(text, bytes) else text.encode())
        git(repo, "add", "-f", path)
    git(repo, "commit", "-q", "-m", message)


@pytest.fixture
def repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "redamon.wiki").mkdir(parents=True)
    for one in (repo / "redamon.wiki", repo):
        git(one, "init", "-q")
    add(repo / "redamon.wiki", {"Home.md": "Welcome.\n"})
    add(repo, {"core-plugins/README.md": "What this folder is.\n", "a.py": "import json\n"})
    return repo


@pytest.fixture
def private(tmp_path):
    folder = tmp_path / "private"
    folder.mkdir()
    return folder


def test_this_repository_is_clean():
    if not (REPO / ".git").exists():
        pytest.skip("not a git checkout")
    assert tool.public_problems(REPO) == []


def test_a_clean_one(repo):
    assert tool.public_problems(repo) == []


@pytest.mark.parametrize("path", [
    "core-plugins/one/core-plugin.json", "core-plugins/installed.json", "redamon-private-plugins/README.md", "webapp/src/core-plugins/one/index.ts",
    "webapp/core-plugin-docs/one/Home.md", "webapp/src/app/(core-one)/api/one/route.ts",
    # As a file, a link or another repository's commit has.
    "redamon-private-plugins", "webapp/src/core-plugins",
])
def test_a_tracked_file_of_a_plugin(repo, path):
    add(repo, {path: "x"})
    assert tool.public_problems(repo) == [f"{path}: is a plugin's file, and is tracked"]


@pytest.mark.parametrize("line, found", [
    ("import x from '@/core-plugins/one/x'", True), ("export * from '../../redamon-private-plugins/one/x'", True), ("  import '@/core-plugins/one'", True),
    ("import x from '@/core-plugins/${id}/x'", False), ("const a = 'core-plugins/one'", False), ("import x from '@/lib/corePlugins/runtime'", False),
    ("} from '@/core-plugins/one/x'", True), ("const x = await import('@/core-plugins/one/x')", True), ("const x = require(\"../core-plugins/one/x\")", True),
    ("read('../app/api/core-plugins/add/route.ts')", False), ("read('../app/api/internal/core-plugins/x/route.ts')", False),
])
def test_code_that_imports_one(repo, line, found):
    add(repo, {"b.ts": f"const a = 1\n{line}\n"})
    assert tool.public_problems(repo) == (["b.ts:2: imports a plugin's file"] if found else [])


@pytest.mark.parametrize("line, found", [
    (f"from core_plugin_{NAME}.agent import x", True), (f"    from core_plugin_{NAME} import recon", True), (f"import_module('core_plugin_{NAME}.recon')", True),
    ("from core_plugin_example_tree import EXAMPLE", False), ("from core_plugin_demo.agent import x", False), ("from recon import core_plugin_stages", False),
])
def test_python_that_imports_one(repo, line, found):
    add(repo, {"b.py": f"a = 1\n{line}\n"})
    assert tool.public_problems(repo) == (["b.py:2: imports a plugin's file"] if found else [])


def test_a_docs_address_in_the_code_or_in_the_wiki(repo):
    add(repo, {"b.md": "/plugin-docs/example-core-plugin/Home and /plugin-docs/demo/X and /plugin-docs/<id>\n", "c.md": "src/app/api/plugin-docs/routes.test.ts::a test\n"})
    assert tool.public_problems(repo) == []
    add(repo, {"b.md": f"see /plugin-docs/{NAME}/Home\n"})
    add(repo / "redamon.wiki", {"Home.md": f"see /plugin-docs/{NAME}/Home\n"})
    assert tool.public_problems(repo) == [f"b.md:1: names the docs of {NAME}", f"Home.md:1: names the docs of {NAME}"]


def test_the_words_of_the_lists(repo, private):
    (private / "leak_list.txt").write_text(f"# a comment\n{SECRET}\nexcept old.md: {SECRET}\n")
    (private / "one/tests").mkdir(parents=True)
    (private / "one/tests/leak_list.txt").write_text("moon_map\n")
    add(repo, {"old.md": "The Moonbeam scanner of old.\n", "new.md": "a\nThe Moonbeam Scanner.\n", "b.py": "x = moon_map(1)\ny = moon_maps\n",
               "picture.bin": b"\0moon_map"})
    add(repo / "redamon.wiki", {"Tools.md": "moonbeam scanner\n"})
    found, lists = tool.private_problems(repo, private, [])
    assert lists == 2 and sorted(found) == ["b.py:1: moon_map", f"new.md:2: {SECRET}", f"redamon.wiki/Tools.md:1: {SECRET}"]


def test_a_file_s_name_and_what_is_only_in_the_folder(repo, private):
    (private / "leak_list.txt").write_text("moonbeam\n")
    add(repo, {"docs/moonbeam.md": "x\n"})
    add(repo / "redamon.wiki", {"The-Moonbeam.md": "x\n"})
    (repo / "notes.txt").write_text("moonbeam, not added to git\n")
    assert tool.private_problems(repo, private, [])[0] == [
        "docs/moonbeam.md: its name: moonbeam", "redamon.wiki/The-Moonbeam.md: its name: moonbeam"]


def test_the_messages_of_the_commits_after_the_first_one_named(repo, private):
    add(repo, {"b.md": "1"}, "feat: the moonbeam, long ago")
    (private / "leak_list.txt").write_text(f"since {git(repo, 'rev-parse', 'HEAD')}\nmoonbeam\n")
    assert tool.private_problems(repo, private, [])[0] == []
    add(repo, {"b.md": "2"}, "fix: a thing\n\nFor the Moonbeam plugin.")
    found = tool.private_problems(repo, private, [])[0]
    assert len(found) == 1 and found[0].startswith("commit ") and found[0].endswith(": moonbeam")


def test_another_text_file(repo, private, tmp_path):
    (private / "leak_list.txt").write_text("moonbeam\n")
    (tmp_path / "image.txt").write_text("app/a.py\napp/moonbeam/a.py\n")
    assert tool.private_problems(repo, private, [tmp_path / "image.txt"])[0] == [f"{tmp_path / 'image.txt'}:2: moonbeam"]


@pytest.mark.parametrize("line", ["except old.md", "since yesterday"])
def test_a_line_it_cannot_read_is_an_error_not_a_pass(repo, private, line, monkeypatch, capsys):
    (private / "leak_list.txt").write_text(line + "\n")
    monkeypatch.setattr(tool, "REPO", repo)
    assert tool.main(["--private", str(private)]) == 2 and "line 1" in capsys.readouterr().err
    assert tool.main(["--private", str(private / "gone")]) == 2


def test_the_command_says_whether_it_had_a_list(repo, private, monkeypatch, capsys):
    monkeypatch.setattr(tool, "REPO", repo)
    assert tool.main([]) == 0 and capsys.readouterr().out == "leaks: none, without a leak list\n"
    (private / "leak_list.txt").write_text("welcome\n")
    assert tool.main(["--private", str(private)]) == 1 and "leaks: 1 problem(s), with 1 leak list(s)" in capsys.readouterr().out
    (repo / "redamon.wiki/.git").rename(repo / "redamon.wiki/gone")
    assert tool.main(["--private", str(private)]) == 0
    assert capsys.readouterr().out == "leaks: none, with 1 leak list(s); redamon.wiki is not checked out, so it was not read\n"
