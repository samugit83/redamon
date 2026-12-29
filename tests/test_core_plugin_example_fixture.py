"""The example Core plugin is well formed: the later tests and the installer's rely on it."""
import json
import re
import sys

import jsonschema

from core_hooks._runtime.semver import satisfies
from core_hooks.version import CORE_HOOKS_VERSION
from core_plugin_example_tree import EXAMPLE, EXAMPLE_ID
from navigator.wiki_index import _PAGE_NAME_RE, build_index

REPO = EXAMPLE.parents[2]
MANIFEST = json.loads((EXAMPLE / "core-plugin.json").read_text())
FILES = [p.relative_to(EXAMPLE) for p in EXAMPLE.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
DOCS = EXAMPLE / MANIFEST["docs"]["path"]


def test_its_manifest_is_valid_and_accepts_this_contract():
    schema = json.loads((REPO / "webapp/src/lib/corePlugins/schemas/json/core-plugin.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(MANIFEST)
    assert MANIFEST["id"] == EXAMPLE_ID
    assert satisfies(CORE_HOOKS_VERSION, MANIFEST["coreHooks"])


def test_every_part_it_declares_is_there():
    for service, folder in MANIFEST["services"].items():
        assert (EXAMPLE / folder / "__init__.py").is_file(), service
    assert (EXAMPLE / MANIFEST["webapp"] / "index.ts").is_file()
    for page in (MANIFEST["docs"]["home"], MANIFEST["docs"]["gettingStarted"], "_Sidebar"):
        assert (DOCS / f"{page}.md").is_file(), page


def test_what_it_owns_is_its_own():
    # Every kind of data it can have without a table or a compose file, so that a removal has some to delete.
    sys.path.insert(0, str(REPO / "services/core_updater"))
    from core_updater.owns import owns_problem
    names = json.loads((REPO / "webapp/src/lib/corePlugins/coreNames.json").read_text())
    schema = (REPO / "webapp/prisma/schema.prisma").read_text()
    assert set(MANIFEST["owns"]) == {"paths", "graphLabels", "logGroups"}
    assert owns_problem(EXAMPLE_ID, MANIFEST, schema, names, {}) is None


def test_it_brings_one_image_pinned_and_no_service_or_test():
    assert [str(p) for p in FILES if p.name == "Dockerfile"] == ["images/example-job/Dockerfile"] == [f"{i}/Dockerfile" for i in MANIFEST["images"]]
    assert re.search(r"^FROM \S+@sha256:[0-9a-f]{64}$", (EXAMPLE / "images/example-job/Dockerfile").read_text(), re.M)
    assert not [p for p in FILES if re.search(r"compose.*\.ya?ml$|^test_|_test\.|\.test\.", p.name)]
    assert not {"compose", "tests"} & set(MANIFEST)


def test_its_docs_follow_the_viewer_s_and_the_navigator_s_rules():
    pages = {p.stem: p.read_text() for p in DOCS.glob("*.md")}
    assert all(_PAGE_NAME_RE.match(n) for n in pages if not n.startswith("_"))
    index = build_index(str(DOCS))
    for name, text in pages.items():
        for target in re.findall(r"\]\(([^)]+)\)", text):
            if target.startswith("images/"):
                assert (DOCS / target).is_file(), f"{name}: {target}"
                continue
            page, _, anchor = target.partition("#")
            assert index.resolve_page(page), f"{name}: {target}"
            assert index.section(index.resolve_page(page), anchor), f"{name}: {target}"


def test_its_python_imports_the_contract_and_itself_only():
    for path in (EXAMPLE / "python").rglob("*.py"):
        modules = re.findall(r"^\s*(?:from|import)\s+(\S+)", path.read_text(), re.M)
        assert all(m.startswith((".", "core_hooks.")) and not m.startswith("core_hooks._") for m in modules), path
