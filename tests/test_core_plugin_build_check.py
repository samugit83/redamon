"""core_hooks/_runtime/build_check.py: what a build of the agent and recon images takes and refuses."""
import hashlib
import json
import shutil
import sys
import types

import pytest

from core_hooks._runtime import build_check
from core_hooks._runtime.loader import LoadResult, RefusedPlugin
from tests.core_plugin_example_tree import EXAMPLE_ID, add_example, add_plugin, entry, flip_one_byte, write_record


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "core-plugins"
    root.mkdir()
    (root / "README.md").write_text("")
    return root


def stage(source, *args):
    return build_check.main(["stage", str(source), str(source.parent / "out"), *args])


def staged(source):
    out = source.parent / "out"
    return {str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()}


def test_no_plugin_stages_nothing(source):
    assert stage(source) == 0
    assert staged(source) == set()


def test_a_recorded_plugin_is_staged_whole(source):
    add_example(source)
    script = source / EXAMPLE_ID / "run.sh"
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    write_record(source, entry(source / EXAMPLE_ID))
    assert stage(source) == 0
    files = {str(p.relative_to(source)) for p in (source / EXAMPLE_ID).rglob("*") if p.is_file()}
    assert staged(source) == files | {"installed.json"}
    out = source.parent / "out" / EXAMPLE_ID
    assert out.joinpath("run.sh").stat().st_mode & 0o777 == 0o755
    assert out.joinpath("core-plugin.json").stat().st_mode & 0o777 == 0o644
    assert (source.parent / "out/installed.json").read_bytes() == (source / "installed.json").read_bytes()


def test_a_folder_the_record_does_not_name_never_reaches_an_image(source):
    write_record(source, add_example(source))
    add_plugin(source, "stray", {"python/agent/__init__.py": "raise SystemExit"})
    (source / ".work-1").mkdir()
    (source / ".work-1/x").write_text("")
    assert stage(source) == 0
    assert {p.split("/")[0] for p in staged(source)} == {EXAMPLE_ID, "installed.json"}


@pytest.mark.parametrize("change", [
    lambda folder: flip_one_byte(folder / "docs/Home.md"),
    lambda folder: (folder / "planted.py").write_text(""),
    lambda folder: (folder / "docs/Home.md").unlink(),
    lambda folder: (folder / "docs/link.md").symlink_to("/etc/hostname"),
    shutil.rmtree,
], ids=["changed", "added", "removed", "a link", "gone"])
def test_a_plugin_that_was_changed_fails_the_build(source, capsys, change):
    write_record(source, add_example(source))
    change(source / EXAMPLE_ID)
    assert stage(source) == 1
    assert EXAMPLE_ID in capsys.readouterr().err


def test_a_record_that_cannot_be_read_fails_the_build(source, capsys):
    (source / "installed.json").write_text("{}")
    assert stage(source) == 1
    assert "core-plugins:" in capsys.readouterr().err


def test_the_label_is_the_hash_of_the_record_that_was_staged(source, capsys):
    write_record(source, add_example(source))
    sha256 = hashlib.sha256((source / "installed.json").read_bytes()).hexdigest()
    assert stage(source, "--record", sha256) == 0
    assert stage(source, "--record", "0" * 64) == 1
    assert "start it again" in capsys.readouterr().err
    # redamon.sh gives no hash when there is no record.
    assert stage(source, "--record", "") == 0
    (source / "installed.json").unlink()
    assert stage(source, "--record", sha256) == 1


# --- load

@pytest.fixture
def service(source, monkeypatch):
    write_record(source, add_example(source))
    monkeypatch.setenv("REDAMON_CORE_PLUGINS_DIR", str(source))
    module = types.ModuleType("a_service")
    module.result = lambda: LoadResult(plugins=(types.SimpleNamespace(id=EXAMPLE_ID),))
    monkeypatch.setitem(sys.modules, "a_service", module)
    return module


def test_a_plugin_that_loads(service):
    assert build_check.main(["load", "a_service"]) == 0


@pytest.mark.parametrize("result,said", [
    (LoadResult(refused=(RefusedPlugin(EXAMPLE_ID, "collision:x"),)), f"{EXAMPLE_ID} does not load in a_service: collision:x"),
    (LoadResult(record_error="unreadable"), "unreadable"),
    (LoadResult(), "did not load every plugin"),
])
def test_a_plugin_that_does_not_load_fails_the_build(service, capsys, result, said):
    service.result = lambda: result
    assert build_check.main(["load", "a_service"]) == 1
    assert said in capsys.readouterr().err


def test_with_no_plugin_nothing_is_imported(source, monkeypatch):
    monkeypatch.setenv("REDAMON_CORE_PLUGINS_DIR", str(source))
    assert build_check.main(["load", "no_such_module"]) == 0


def test_the_graph_part_loads_with_the_real_module(service):
    assert build_check.main(["load", "graph_db.core_plugin_mixins"]) == 0


@pytest.fixture
def edition(source):
    """A plugin whose edition takes the place of settings.json."""
    code = source.parent / "code"
    code.mkdir()
    (code / "settings.json").write_text("public")
    (source / ".edition").mkdir()
    (source / ".edition/settings.json").write_text("with the plugin")
    digest = {name: hashlib.sha256(text).hexdigest() for name, text in (("files", b"with the plugin"), ("replaces", b"public"))}
    sealed = json.dumps({"editionVersion": 1, **{name: {"settings.json": d} for name, d in digest.items()}})
    (source / ".edition/EDITION.json").write_text(sealed)
    write_record(source, add_plugin(source, "demo", {}))
    record = json.loads((source / "installed.json").read_text())
    record["edition"] = {"sha256": hashlib.sha256(sealed.encode()).hexdigest()}
    (source / "installed.json").write_text(json.dumps(record))
    return source


def test_the_edition_is_staged_and_nothing_else_in_its_folder(edition):
    (edition / ".edition/stray.json").write_text("")
    assert stage(edition) == 0
    assert staged(edition) == {"demo/core-plugin.json", "installed.json", ".edition/EDITION.json", ".edition/settings.json"}


@pytest.mark.parametrize("file, why", [("settings.json", "settings.json of the installed plugins' edition"), ("EDITION.json", "is not the one the build record names")])
def test_an_edition_that_was_changed_stops_the_build(edition, capsys, file, why):
    (edition / ".edition" / file).write_text("{}")
    assert stage(edition) == 1 and why in capsys.readouterr().err


def test_an_image_whose_own_files_are_newer_stops_the_build(edition, monkeypatch, capsys):
    monkeypatch.setenv("REDAMON_CORE_PLUGINS_DIR", str(edition))
    monkeypatch.chdir(edition.parent / "code")
    assert build_check.load([]) == ["demo"]
    (edition.parent / "code/settings.json").write_text("newer")
    assert build_check.main(["load", "never.imported"]) == 1 and "settings.json has changed" in capsys.readouterr().err
    # A file this image does not hold is another image's.
    (edition.parent / "code/settings.json").unlink()
    assert build_check.load([]) == ["demo"]
