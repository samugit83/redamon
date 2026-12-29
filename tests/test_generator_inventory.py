"""Every generated file of the repository is either part of an edition, or needs none, with its reason.

An installed Core plugin changes some generated files (tooling/scripts/build_edition.py). A new one
that no edition covers would go on showing RedAmon without the plugin, and nothing else would tell.
"""
import fnmatch
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from test_generator_editions import OUTPUTS

REPO = Path(__file__).resolve().parents[1]
THIS = Path(__file__).resolve().relative_to(REPO).as_posix()
#: What says a file is generated: its name, or its first lines.
_SAYS_SO = re.compile(r"^\W*(?:this file is |auto-?)?generated (?:by|from|file)\b|do not edit", re.I | re.M)

#: Generated files an installed plugin leaves alone, or changes by a way of its own.
WITHOUT_AN_EDITION = {
    "*.lock": "the packages of an image; a plugin brings its own, installed beside them",
    "*AGENTS.md": "rules for who edits RedAmon",
    "*CLAUDE.md": "rules for who edits RedAmon",
    "webapp/prisma/migrations/migration_lock.toml": "Prisma's own; the schema is pushed, not migrated",
    "webapp/src/lib/corePlugins/index.generated.ts": "names the installed plugins; place-core-plugins.mjs writes it in the image",
    "webapp/src/lib/corePlugins/server.generated.ts": "names the installed plugins; place-core-plugins.mjs writes it in the image",
    "webapp/src/lib/corePlugins/coreKeyring.ts": "the keys that sign plugins: never a plugin's to change",
    "webapp/src/lib/corePlugins/coreNames.json": "the names a plugin may not take, which are RedAmon's own",
    "webapp/src/lib/authz/routeManifest.json": "for tests, of the routes in this repository",
    "webapp/src/lib/authz/permissionCatalog.json": "a plugin's permissions join in the running webapp, not in this file",
    "testing/guinea_pigs/wordlist_lab/expected_results.yaml": "test data",
    "tests/fixtures/*": "test data",
}
#: Files that say it of something else.
ABOUT_ANOTHER = {"agentic/tests/test_tradecraft_crawl_strategies.py", "core-plugins/README.md"}

pytestmark = pytest.mark.skipif(shutil.which("git") is None or not (REPO / ".git").exists(), reason="needs git and the checkout")


def tracked():
    out = subprocess.run(["git", "-c", f"safe.directory={REPO}", "-C", str(REPO), "ls-files", "-z"], capture_output=True, text=True, check=True).stdout
    return [path for path in out.split("\0") if path and (REPO / path).is_file()]


def says_generated(path):
    with (REPO / path).open("rb") as file:
        return ".generated." in path or bool(_SAYS_SO.search(file.read(700).decode("utf-8", "replace")))


def reason(path):
    return next((why for pattern, why in WITHOUT_AN_EDITION.items() if fnmatch.fnmatchcase(path, pattern)), None)


def test_every_generated_file_is_accounted_for():
    found = {path for path in tracked() if path != THIS and says_generated(path)}
    unknown = sorted(path for path in found - OUTPUTS - ABOUT_ANOTHER if not reason(path))
    assert unknown == [], "generated, and in neither build_edition.py's output nor WITHOUT_AN_EDITION"
    assert ABOUT_ANOTHER <= found


def test_the_lists_name_files_that_exist():
    files = tracked()
    assert OUTPUTS <= set(files)
    assert [pattern for pattern in WITHOUT_AN_EDITION if not fnmatch.filter(files, pattern)] == []
    assert not {path for path in OUTPUTS if reason(path)}
