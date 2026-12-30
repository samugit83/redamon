"""Unit tests for CypherFix tree-sitter navigation tools (D1):
github_symbols, github_find_definition, github_find_references, github_repo_map.

Real-parser paths run on a small .py fixture (tree_sitter_languages is in the
agent image); graceful degradation paths are covered by monkeypatching
_get_parser -> None and using an unsupported extension.

Run: pytest tests/test_cypherfix_navigation_tools.py
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cypherfix_codefix.state import CodeFixState
from cypherfix_codefix.tools import read_tool, symbols_tool
from cypherfix_codefix.tools.symbols_tool import github_symbols, _get_parser
from cypherfix_codefix.tools.find_definition_tool import github_find_definition
from cypherfix_codefix.tools.find_references_tool import github_find_references
from cypherfix_codefix.tools.glob_tool import github_glob
from cypherfix_codefix.tools.read_tool import github_read
from cypherfix_codefix.tools.repo_map_tool import MAX_FILE_SIZE, github_repo_map


def run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


_SAMPLE = '''\
import os


def helper(x):
    return x + 1


class Widget:
    def __init__(self, name):
        self.name = name

    def render(self):
        return helper(self.name)


def main():
    w = Widget("hi")
    return w.render()
'''

_PARSER_AVAILABLE = _get_parser("python") is not None


@unittest.skipUnless(_PARSER_AVAILABLE, "tree-sitter python parser not available")
class TestSymbolsReal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = CodeFixState()
        self.state.repo_path = Path(self.tmp)
        (Path(self.tmp) / "mod.py").write_text(_SAMPLE, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_symbols_lists_top_level_and_nested_definitions(self):
        out = run(github_symbols(self.state, "mod.py"))
        self.assertIn("helper", out)
        self.assertIn("Widget", out)
        self.assertIn("render", out)   # nested method
        self.assertIn("main", out)

    def test_symbols_missing_file_returns_error(self):
        out = run(github_symbols(self.state, "nope.py"))
        self.assertIn("File not found", out)

    def test_symbols_unsupported_extension_reports_supported_list(self):
        (Path(self.tmp) / "x.zzz").write_text("nothing\n", encoding="utf-8")
        out = run(github_symbols(self.state, "x.zzz"))
        self.assertIn("Unsupported language", out)

    def test_symbols_parser_unavailable_degrades_gracefully(self):
        orig = symbols_tool._get_parser
        symbols_tool._get_parser = lambda lang: None
        try:
            out = run(github_symbols(self.state, "mod.py"))
        finally:
            symbols_tool._get_parser = orig
        self.assertIn("parser not available", out)


@unittest.skipUnless(_PARSER_AVAILABLE, "tree-sitter python parser not available")
class TestFindDefinition(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = CodeFixState()
        self.state.repo_path = Path(self.tmp)
        (Path(self.tmp) / "mod.py").write_text(_SAMPLE, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_find_definition_locates_function(self):
        out = run(github_find_definition(self.state, "helper"))
        self.assertIn("mod.py", out)
        self.assertIn("helper", out)

    def test_find_definition_unknown_symbol_suggests_grep(self):
        out = run(github_find_definition(self.state, "does_not_exist_sym"))
        self.assertIn("No definition found", out)

    def test_find_definition_missing_scope_dir_errors(self):
        out = run(github_find_definition(self.state, "helper", scope="no_such_dir"))
        self.assertIn("Directory not found", out)


@unittest.skipUnless(_PARSER_AVAILABLE, "tree-sitter python parser not available")
class TestFindReferences(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = CodeFixState()
        self.state.repo_path = Path(self.tmp)
        (Path(self.tmp) / "mod.py").write_text(_SAMPLE, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_find_references_reports_usage_sites(self):
        # helper is called inside Widget.render -> at least one reference
        out = run(github_find_references(self.state, "helper"))
        self.assertIn("mod.py", out)
        self.assertIn("helper", out)

    def test_find_references_none_for_absent_symbol(self):
        out = run(github_find_references(self.state, "totally_absent_xyz"))
        self.assertIn("No references found", out)


@unittest.skipUnless(_PARSER_AVAILABLE, "tree-sitter python parser not available")
class TestRepoMap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = CodeFixState()
        self.state.repo_path = Path(self.tmp)
        (Path(self.tmp) / "mod.py").write_text(_SAMPLE, encoding="utf-8")
        (Path(self.tmp) / "other.py").write_text(
            "def util():\n    return 2\n", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_repo_map_lists_files_with_signatures(self):
        out = run(github_repo_map(self.state))
        self.assertIn("Repository Map", out)
        self.assertIn("mod.py", out)
        self.assertIn("Widget", out)

    def test_repo_map_empty_repo_reports_no_sources(self):
        empty = tempfile.mkdtemp()
        try:
            st = CodeFixState()
            st.repo_path = Path(empty)
            out = run(github_repo_map(st))
            self.assertIn("No source files found", out)
        finally:
            shutil.rmtree(empty, ignore_errors=True)

    def test_repo_map_focus_paths_scopes_to_subset(self):
        out = run(github_repo_map(self.state, focus_paths=["other.py"]))
        self.assertIn("other.py", out)


@unittest.skipUnless(_PARSER_AVAILABLE, "tree-sitter python parser not available")
class TestNavigationSymlinkConfinement(unittest.TestCase):
    def setUp(self):
        self.outer = Path(tempfile.mkdtemp())
        self.repo = self.outer / "repo"
        self.repo.mkdir()
        self.secret = self.outer / "outside_secret.py"
        self.secret.write_text(
            "def secret_token_holder():\n"
            "    API_KEY = \"OUTSIDE_SECRET_SENTINEL\"\n"
            "    return API_KEY\n",
            encoding="utf-8",
        )
        (self.repo / "ok.py").write_text(_SAMPLE, encoding="utf-8")
        (self.repo / "env_link.py").symlink_to("/proc/self/environ")
        (self.repo / "out_link.py").symlink_to(self.secret)
        self.state = CodeFixState()
        self.state.repo_path = self.repo

    def tearDown(self):
        shutil.rmtree(self.outer, ignore_errors=True)

    def test_find_references_skips_symlinks_without_reading_targets(self):
        # /proc/self/environ holds what the process started with, so a variable set
        # here would never show: every name the test itself was started with is tried.
        for name in list(os.environ):
            self.assertNotIn("env_link.py", run(github_find_references(self.state, name)), name)
        out = run(github_find_references(self.state, "API_KEY"))
        self.assertNotIn("OUTSIDE_SECRET_SENTINEL", out)
        self.assertNotIn("out_link.py", out)
        self.assertNotIn("env_link.py", out)

    def test_find_definition_skips_symlinks(self):
        out = run(github_find_definition(self.state, "secret_token_holder"))
        self.assertIn("No definition found", out)
        self.assertNotIn("out_link.py", out)

    def test_repo_map_skips_symlinks_and_refuses_outside_focus_paths(self):
        out = run(github_repo_map(self.state))
        self.assertIn("ok.py", out)
        self.assertNotIn("out_link.py", out)
        self.assertNotIn("secret_token_holder", out)

        read_hits = []
        orig_read_bytes = Path.read_bytes
        orig_os_open = os.open

        def spy_rb(path_obj):
            if path_obj.resolve() == self.secret.resolve():
                read_hits.append(f"read_bytes:{path_obj}")
            return orig_read_bytes(path_obj)

        def spy_open(path_arg, flags, *args, **kwargs):
            raw = os.fspath(path_arg)
            if raw in (str(self.secret), str(self.repo / "out_link.py"), self.secret.name, "out_link.py"):
                read_hits.append(f"os.open:{raw}")
            return orig_os_open(path_arg, flags, *args, **kwargs)

        Path.read_bytes = spy_rb
        os.open = spy_open
        try:
            focused = run(github_repo_map(self.state, focus_paths=[str(self.secret), "out_link.py"]))
        finally:
            Path.read_bytes = orig_read_bytes
            os.open = orig_os_open
        self.assertEqual(read_hits, [])
        self.assertIn("No source files found", focused)

    def test_read_repo_file_bytes_blocks_symlink_parent_and_dotgit(self):
        from cypherfix_codefix.tools.repo_paths import read_repo_file_bytes
        sub_link = self.repo / "dir_link"
        sub_link.symlink_to(self.outer)
        git_dir = self.repo / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text("[core]\n", encoding="utf-8")
        self.assertIsNone(read_repo_file_bytes(self.repo, self.repo / "out_link.py"))
        self.assertIsNone(read_repo_file_bytes(self.repo, sub_link / "outside_secret.py"))
        self.assertIsNone(read_repo_file_bytes(self.repo, git_dir / "config"))
        self.assertIsNone(read_repo_file_bytes(self.repo, self.secret))
        self.assertIn(b"def helper", read_repo_file_bytes(self.repo, self.repo / "ok.py"))

    def test_repo_map_skips_oversized_files_without_reading(self):
        big = self.repo / "big.py"
        big.write_text("x = 1\n" * 20000, encoding="utf-8")
        out = run(github_repo_map(self.state))
        self.assertIn("ok.py", out)
        self.assertNotIn("big.py", out)

    def test_symlinked_repo_path_and_non_regular_files(self):
        from cypherfix_codefix.tools.repo_paths import read_repo_file_bytes
        sym_root = self.outer / "repo_alias"
        sym_root.symlink_to(self.repo)
        self.assertIn(b"def helper", read_repo_file_bytes(sym_root, sym_root / "ok.py"))
        st = CodeFixState()
        st.repo_path = sym_root
        self.assertIn("ok.py", run(github_repo_map(st)))
        self.assertIn("ok.py", run(github_find_definition(st, "helper")))
        self.assertIn("ok.py", run(github_find_references(st, "helper")))
        self.assertIn("resolves outside", run(github_find_references(st, "API_KEY", file_path="out_link.py")))
        self.assertIn("resolves outside", run(github_find_definition(st, "secret_token_holder", scope="out_link.py")))
        if hasattr(os, "mkfifo"):
            fifo = self.repo / "pipe.py"
            os.mkfifo(fifo)
            self.assertIsNone(read_repo_file_bytes(self.repo, fifo))
            self.assertNotIn("pipe.py", run(github_repo_map(self.state)))

    def test_focus_paths_are_mapped_whatever_their_folder_or_size(self):
        (self.repo / "vendor" / "lib").mkdir(parents=True)
        (self.repo / "vendor" / "lib" / "dep.py").write_text("def vendored():\n    pass\n", encoding="utf-8")
        (self.repo / "big.py").write_text(
            "def large_one():\n    pass\n# " + "x" * MAX_FILE_SIZE, encoding="utf-8")
        self.assertIn("vendored", run(github_repo_map(self.state, focus_paths=["vendor/lib"])))
        self.assertIn("large_one", run(github_repo_map(self.state, focus_paths=["big.py"])))
        self.assertNotIn("dep.py", run(github_repo_map(self.state)))

    def test_a_link_inside_the_repo_hides_nothing_and_repeats_nothing(self):
        (self.repo / "alias.py").symlink_to(self.repo / "ok.py")
        (self.repo / "loop.py").symlink_to(self.repo / "loop.py")
        out = run(github_find_definition(self.state, "helper"))
        self.assertIn("ok.py", out)
        self.assertNotIn("alias.py", out)

    def test_glob_lists_nothing_outside_the_repo(self):
        (self.repo / "dir_link").symlink_to(self.outer)
        for pattern in ("../*", "../**/*.py", "pkg/../../*", str(self.outer / "*")):
            out = run(github_glob(self.state, pattern))
            self.assertTrue(out.startswith("Error:"), (pattern, out))
        for pattern in ("dir_link/*", "*", "**/*.py"):
            self.assertNotIn("outside_secret", run(github_glob(self.state, pattern)), pattern)
        self.assertEqual(run(github_glob(self.state, "*.py")), "ok.py")

    def test_a_file_swapped_for_a_link_after_the_check_is_not_read(self):
        # The build sandbox shares the worktree, so a process it left running can
        # do this between the path check and the read.
        for module, tool in ((read_tool, github_read), (symbols_tool, github_symbols)):
            target = self.repo / "swap.py"
            target.write_text("def before():\n    pass\n", encoding="utf-8")

            real = module.read_repo_file_bytes

            def swap_then_read(*args, **kwargs):
                target.unlink()
                target.symlink_to(self.secret)
                return real(*args, **kwargs)

            with self.subTest(tool=tool.__name__), \
                    mock.patch.object(module, "read_repo_file_bytes", swap_then_read):
                out = run(tool(self.state, "swap.py"))
                self.assertIn("could not be read", out)
                self.assertNotIn("secret_token_holder", out)
            target.unlink()

    def test_no_tool_walks_or_reads_the_repo_by_itself(self):
        # github_glob checks each match; review_gate and github_repo handle files
        # that already passed the review.
        allowed = {"repo_paths.py", "review_gate.py", "github_repo.py", "glob_tool.py"}
        folder = Path(read_tool.__file__).parent
        call = re.compile(r"\.(rglob|glob|read_bytes|read_text)\(|(?<![\w.])open\(|os\.(walk|scandir)\(")
        offenders = [
            f"{path.name}:{number}"
            for path in sorted(folder.glob("*.py")) if path.name not in allowed
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
            if call.search(line)
        ]
        self.assertEqual(offenders, [], "use repo_paths.repo_files and read_repo_file_bytes")


if __name__ == "__main__":
    unittest.main()
