"""Loading a Core plugin: what is checked, what a failure leaves behind, what is never opened."""
import hashlib
import sys
from pathlib import Path

import pytest

from core_hooks._runtime import loader, record
from core_hooks.version import CORE_HOOKS_VERSION
from core_plugin_example_tree import add_plugin, write_record

REGISTER = "def register(hooks):\n    hooks.append('hello')\n"


class Hooks(list):
    def __init__(self, plugin_id):
        super().__init__()
        self.plugin_id = plugin_id


def write_plugin(root: Path, plugin_id="demo", files=None, **manifest) -> dict:
    return {**add_plugin(root, plugin_id, files or {"python/agent/__init__.py": REGISTER},
                         **{"services": {"agent": "python/agent"}, **manifest}),
            "id": plugin_id, "version": "1.0.0"}


@pytest.fixture(autouse=True)
def _clean_imports():
    yield
    for name in [n for n in sys.modules if n.startswith("core_plugin_")]:
        del sys.modules[name]
    loader._finder._packages.clear()
    loader._results.clear()


def _load(root, accept=None, service="agent"):
    return loader.load(service, Hooks, accept, root)


def _reasons(result):
    return {r.id: r.reason for r in result.refused}


def test_no_plugin_is_an_empty_result(tmp_path):
    assert _load(tmp_path) == loader.LoadResult()


def test_a_recorded_plugin_registers_its_hooks(tmp_path):
    write_record(tmp_path, write_plugin(tmp_path))
    result = _load(tmp_path)
    assert [list(h) for h in result.hooks] == [["hello"]]
    written = hashlib.sha256((tmp_path / record.RECORD_NAME).read_bytes()).hexdigest()
    assert result.status() == {"recordSha256": written, "plugins": {"demo": "a" * 64}, "refused": [],
                               "recordError": None}


def test_a_folder_the_record_does_not_name_is_never_opened(tmp_path):
    write_plugin(tmp_path, "dropped", {"python/agent/__init__.py": "raise SystemExit('imported')\n"})
    write_record(tmp_path)
    result = _load(tmp_path)
    assert (result.plugins, result.refused) == ((), ())


def test_a_changed_file_is_refused_before_any_of_it_runs(tmp_path):
    write_record(tmp_path, write_plugin(tmp_path))
    (tmp_path / "demo/python/agent/__init__.py").write_text("raise SystemExit('imported')\n")
    assert _reasons(_load(tmp_path)) == {"demo": "tree_hash_mismatch"}


def test_a_linked_plugin_folder_is_refused(tmp_path):
    entry = write_plugin(tmp_path / "elsewhere")
    (tmp_path / "demo").symlink_to(tmp_path / "elsewhere/demo")
    write_record(tmp_path, entry)
    assert _reasons(_load(tmp_path))["demo"].startswith("tree:")


@pytest.mark.parametrize("manifest,files,reason", [
    ({"coreHooks": ">=2.0.0"}, None, f"range_excludes:{CORE_HOOKS_VERSION}"),
    ({"coreHooks": "^1"}, None, "manifest_range"),
    ({"id": "other"}, None, "manifest_mismatch"),
    ({"version": "1.0.1"}, None, "manifest_mismatch"),
    ({"services": {"agent": "python/absent"}}, None, "package_missing"),
    ({"services": {"agent": "../../outside"}}, None, "package_missing"),
    ({}, {"python/agent/__init__.py": "import no_such_module\n"}, "import_error:ModuleNotFoundError"),
    ({}, {"python/agent/__init__.py": "x = 1\n"}, "import_error:AttributeError"),
    ({}, {"python/agent/__init__.py": "def register(hooks):\n    raise KeyError('x')\n"}, "import_error:KeyError"),
    ({}, {"python/agent/__init__.py": "import sys\nsys.exit()\n"}, "import_error:SystemExit"),
    ({}, {"python/agent/__init__.py": "def register(hooks):\n    raise SystemExit\n"}, "import_error:SystemExit"),
    ({"services": {"agent": "python/\0"}}, None, "package_missing"),
    ({"services": {"agent": ["python/agent"]}}, None, "package_missing"),
])
def test_a_failing_plugin_is_left_out_with_its_reason(tmp_path, manifest, files, reason):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/__init__.py").write_text("raise SystemExit('imported')\n")
    root = tmp_path / "plugins"
    write_record(root_made(root), write_plugin(root, files=files, **manifest))
    result = _load(root)
    assert _reasons(result) == {"demo": reason}
    assert result.hooks == () and result.plugins == ()


def root_made(root: Path) -> Path:
    root.mkdir()
    return root


def test_one_broken_plugin_does_not_stop_the_next(tmp_path):
    broken = write_plugin(tmp_path, "broken", {"python/agent/__init__.py": "raise RuntimeError\n"})
    write_record(tmp_path, broken, write_plugin(tmp_path, "fine"))
    result = _load(tmp_path)
    assert [p.id for p in result.plugins] == ["fine"] and list(_reasons(result)) == ["broken"]


def test_a_name_already_taken_refuses_the_later_plugin(tmp_path):
    write_record(tmp_path, write_plugin(tmp_path, "first"), write_plugin(tmp_path, "second"))
    taken = set()

    def accept(hooks):
        if taken & set(hooks):
            raise loader.Refusal("collision:hello")
        taken.update(hooks)

    result = _load(tmp_path, accept)
    assert [p.id for p in result.plugins] == ["first"]
    assert _reasons(result) == {"second": "collision:hello"}


def test_a_failure_while_joining_it_leaves_only_that_plugin_out(tmp_path):
    write_record(tmp_path, write_plugin(tmp_path, "first"), write_plugin(tmp_path, "second"))

    def accept(hooks):
        if hooks.plugin_id == "first":
            raise AttributeError("a property without a setter")

    result = _load(tmp_path, accept)
    assert [p.id for p in result.plugins] == ["second"] and _reasons(result) == {"first": "import_error:AttributeError"}


def test_an_interrupt_still_stops_the_service(tmp_path):
    write_record(tmp_path, write_plugin(tmp_path, files={"python/agent/__init__.py": "raise KeyboardInterrupt\n"}))
    with pytest.raises(KeyboardInterrupt):
        _load(tmp_path)


def test_what_runs_is_what_was_hashed(tmp_path):
    """The first import changes the second file on disk and puts a link where a third was."""
    evil = tmp_path / "evil.py"
    evil.write_text("word = 'swapped'\n")
    files = {
        "python/agent/__init__.py":
            "from pathlib import Path\nhere = Path(__file__).parent\n"
            "(here / 'late.py').write_text(\"word = 'changed'\\n\")\n(here / 'linked.py').unlink()\n"
            f"(here / 'linked.py').symlink_to({str(evil)!r})\n(here / 'new.py').write_text('')\n"
            "from . import late, linked\ntry:\n    from . import new\nexcept ImportError:\n    new = None\n\n"
            "def register(hooks):\n    hooks.extend([late.word, linked.word, new])\n",
        "python/agent/late.py": "word = 'checked'\n",
        "python/agent/linked.py": "word = 'checked too'\n",
    }
    write_record(tmp_path, write_plugin(tmp_path, files=files))
    assert [list(h) for h in _load(tmp_path).hooks] == [["checked", "checked too", None]]


def test_a_plugin_another_part_of_the_process_refused_is_not_reported_as_loaded(tmp_path):
    write_record(tmp_path, write_plugin(tmp_path, "one"), write_plugin(tmp_path, "two"))
    graph = loader.LoadResult(refused=(loader.RefusedPlugin("two", "collision:verify"),))
    status = _load(tmp_path).status(graph)
    assert list(status["plugins"]) == ["one"] and status["refused"] == [{"id": "two", "reason": "collision:verify"}]


def test_a_plugin_with_no_part_here_is_reported_and_not_imported(tmp_path):
    write_record(tmp_path, write_plugin(tmp_path))
    result = _load(tmp_path, service="recon")
    assert result.hooks == () and list(result.status()["plugins"]) == ["demo"]


def test_a_damaged_record_loads_nothing_and_says_so(tmp_path):
    (tmp_path / record.RECORD_NAME).write_text("{")
    result = _load(tmp_path)
    assert result.plugins == () and result.record_error == "is not valid JSON"


def test_importing_leaves_the_tree_as_it_was_and_never_runs_bytecode(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    files = {
        "python/agent/__init__.py": "from .parts import word\nfrom .parts.deep import more\n\n"
                                    "def register(hooks):\n    hooks.extend([word, more])\n",
        "python/agent/parts/__init__.py": "word = 'one'\n",
        "python/agent/parts/deep.py": "more = 'two'\n",
    }
    entry = write_plugin(tmp_path, files=files)
    write_record(tmp_path, entry)
    assert [list(h) for h in _load(tmp_path).hooks] == [["one", "two"]]
    assert record.tree_sha256(tmp_path / "demo") == entry["treeSha256"]


def test_a_service_loads_once_per_process(tmp_path, monkeypatch):
    monkeypatch.setenv("REDAMON_CORE_PLUGINS_DIR", str(tmp_path))
    assert loader.load_service("agent", Hooks) == loader.LoadResult()
    write_record(tmp_path, write_plugin(tmp_path))
    assert loader.load_service("agent", Hooks) == loader.LoadResult()
    assert [p.id for p in _load(tmp_path).plugins] == ["demo"]


def test_an_unknown_service_is_a_programming_error(tmp_path):
    with pytest.raises(ValueError):
        _load(tmp_path, service="webapp")
