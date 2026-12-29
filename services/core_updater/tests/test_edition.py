"""The generated files an installed plugin adds to: built with it, switched with it, gone with it."""
import hashlib
import json

import pytest

import core_updater.__main__ as cli
from core_hooks._runtime.edition import EditionError, checked_files
from core_hooks._runtime.record import read_record
from core_updater import install

from .support import ID, World
from .test_cli import world as cli_world  # noqa: F401 - a fixture
from .test_remove import OTHER
from .test_install import no_waiting, nothing_left, refused  # noqa: F401 - no_waiting is a fixture

TOOL = b"tools:\n  demo_tool: {title: Demo, phase: standalone, traffic: none}\n"


def adds(text=b"one", **more):
    return {"files": {"add.yaml": text}, "generatorInputs": {"recon_settings": "add.yaml"}, **more}


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


@pytest.fixture
def quick(world):
    world.new_generators("RedAmon and ")
    return world


@pytest.fixture
def cli_two(two, monkeypatch):
    monkeypatch.setattr(cli, "_updater", lambda: (two.up, []))


def made(world):
    return checked_files(world.plugins, read_record(world.plugins))["made.txt"].decode()


def test_the_images_are_built_with_redamons_settings_and_the_plugins(world):
    world.install(**adds(TOOL))
    files = checked_files(world.plugins, read_record(world.plugins))
    assert "demo_tool" in json.loads(files["recon_settings/registry.json"])["tools"]
    assert files["webapp/src/lib/reconSettings/registry.json"] == files["recon_settings/registry.json"]
    sealed = (world.plugins / ".edition/EDITION.json").read_bytes()
    assert world.docker.built_from[".edition/EDITION.json"] == sealed
    assert world.edition == hashlib.sha256(sealed).hexdigest()
    nothing_left(world)


def test_a_plugin_that_adds_nothing_has_none(world):
    world.install(files={"a.txt": b""})
    assert world.edition is None and not (world.plugins / ".edition").exists()


@pytest.mark.parametrize("text, why", [
    (b"tools:\n  naabu: {title: Mine}\n", "naabu is there already, from RedAmon"), (b"rules: {}\n", "not to rules"), (b"a: [", "not valid YAML"),
])
def test_one_that_redamon_cannot_be_built_with_changes_nothing(world, text, why):
    world.install(files={"a.txt": b""})
    got = refused(world, world.stage("1.1.0", serial=2, **adds(text)), f"settings and schema could not be built with {ID}")
    assert why in got["reason"]


def test_it_follows_what_is_installed(quick):
    quick.install(**adds())
    quick.install(plugin_id="other", **adds(b" two"))
    assert made(quick) == "RedAmon and one two"
    quick.install("1.1.0", serial=2, **adds(b"three"))
    assert made(quick) == "RedAmon and three two"
    assert install.run(quick.up, quick.ask_removal())
    assert made(quick) == "RedAmon and  two"
    quick.install("1.1.0", serial=2, plugin_id="other")
    assert quick.edition is None and not (quick.plugins / ".edition").exists()
    nothing_left(quick)


def test_the_last_removal_takes_it_away(quick):
    quick.install(**adds())
    assert install.run(quick.up, quick.ask_removal())
    assert not (quick.plugins / ".edition").exists() and not (quick.plugins / "installed.json").exists()


def test_a_newer_redamon_gets_a_new_one(quick):
    quick.install(**adds())
    record = (quick.plugins / "installed.json").read_bytes()
    assert install.refresh_edition(quick.up) is False
    assert (quick.plugins / "installed.json").read_bytes() == record
    quick.new_generators("The next RedAmon and ")
    assert install.refresh_edition(quick.up) is True
    assert made(quick) == "The next RedAmon and one"
    assert [p["id"] for p in quick.record()] == [ID]
    nothing_left(quick)
    assert not (quick.plugins / ".edition-work").exists()


def test_a_damaged_one_is_built_again(quick):
    quick.install(**adds())
    (quick.plugins / ".edition/made.txt").write_text("something else")
    with pytest.raises(EditionError):
        made(quick)
    assert install.refresh_edition(quick.up) is True and made(quick) == "RedAmon and one"


def test_one_that_was_cut_halfway_is_made_again_and_is_no_failed_operation(quick):
    quick.install(**adds())
    (quick.plugins / ".edition-work/next").mkdir(parents=True)
    (quick.plugins / ".edition").rename(quick.plugins / ".edition-work/previous-edition")
    known = sorted(quick.up.status.operations.iterdir())
    assert install.recover(quick.up) is False
    assert install.refresh_edition(quick.up) is True and made(quick) == "RedAmon and one"
    assert sorted(quick.up.status.operations.iterdir()) == known
    assert not (quick.plugins / ".edition-work").exists()


@pytest.fixture
def two(quick):
    """Two plugins, and then a RedAmon that can be built with neither."""
    quick.install(**adds(b"one"))
    quick.install(plugin_id=OTHER, **adds(b"two"))
    quick.new_generators("not with one two ")
    return quick


def test_two_that_a_new_redamon_refuses_are_replaced_together(two, cli_two, capsys):
    two.stage("1.1.0", serial=2, **adds(b"1"))
    two.stage("1.1.0", serial=2, plugin_id=OTHER, **adds(b"2"))
    assert cli.main(["place"]) == 0
    assert made(two) == "not with one two 12"
    assert capsys.readouterr().out.count("\nplaced ") == 2
    nothing_left(two)


def test_the_half_of_it_is_not_taken_for_the_whole(two, cli_two, capsys):
    two.stage("1.1.0", serial=2, **adds(b"1"))
    assert cli.main(["place"]) == 1
    assert f"could not be built with {OTHER}." in capsys.readouterr().err
    assert {p["id"]: p["version"] for p in two.record()} == {ID: "1.1.0", OTHER: "1.0.0"}
    with pytest.raises(EditionError):
        made(two)
    assert cli.main(["remove", OTHER]) == 0 and made(two) == "not with one two 1"


def test_one_that_is_itself_refused_is_not_placed_and_the_other_is(two, cli_two, capsys):
    bad = two.stage("1.1.0", serial=2, **adds(b"one again"))
    good = two.stage("1.1.0", serial=2, plugin_id=OTHER, **adds(b"2"))
    assert cli.main(["place"]) == 1
    assert f"placed {good}\n" in capsys.readouterr().out
    assert ID in two.result(bad)["reason"]
    assert {p["id"]: p["version"] for p in two.record()} == {ID: "1.0.0", OTHER: "1.1.0"}


def test_two_that_a_new_redamon_refuses_are_removed_together(two, cli_two, capsys):
    before = two.snapshot()
    for one, other in ((ID, OTHER), (OTHER, ID)):
        assert cli.main(["remove", one]) == 1
        assert f"./redamon.sh core-plugin remove {one} {other}. " in capsys.readouterr().out
    assert two.snapshot() == before
    assert cli.main(["remove", ID, OTHER]) == 0
    assert not (two.plugins / "installed.json").exists() and not (two.plugins / ".edition").exists()
    # Each has a report, by which the webapp learns of it.
    done = [json.loads(p.read_text()) for p in two.up.status.operations.iterdir()]
    assert {r["id"] for r in done if r["op"] == "remove" and r["state"] == "done"} == {ID, OTHER}
    nothing_left(two)


def test_a_third_one_stays_when_two_go(two, cli_two):
    two.new_generators("RedAmon and ")
    two.install(plugin_id="third-core-plugin", **adds(b"three"))
    two.new_generators("not with one two ")
    assert cli.main(["remove", ID, OTHER]) == 0
    assert [p["id"] for p in two.record()] == ["third-core-plugin"] and made(two) == "not with one two three"
    assert two.docker.built_from[".edition/made.txt"] == b"not with one two three"


@pytest.mark.parametrize("why", ["not installed", "work is running"])
def test_several_are_removed_or_none(two, cli_two, capsys, why):
    before = two.snapshot()
    if why == "work is running":
        two.docker.work = ["full_recon"]
    assert cli.main(["remove", ID, OTHER, *(["no-such-plugin"] if why == "not installed" else [])]) == 1
    assert why in capsys.readouterr().err
    assert two.snapshot() == before


def test_a_removal_of_several_that_stops_says_what_is_left_to_do(two, cli_two, capsys):
    two.docker.fails_to_build = {"webapp"}
    two.new_generators("RedAmon and ")
    assert cli.main(["remove", ID, OTHER]) == 1
    assert f"{ID} is removed from core-plugins/, but RedAmon's images still hold it" in capsys.readouterr().err
    assert [p["id"] for p in two.record()] == [OTHER]


def test_without_a_plugin_there_is_nothing_to_build(quick):
    assert install.refresh_edition(quick.up) is False
    assert not list(quick.plugins.iterdir())


def test_the_commands(cli_world, capsys):  # noqa: F811
    cli_world.new_generators("RedAmon and ")
    cli_world.install(**adds())
    capsys.readouterr()
    assert cli.main(["edition"]) == 0 and cli.main(["place"]) == 0 and capsys.readouterr().out == ""
    cli_world.new_generators("The next RedAmon and ")
    # ./redamon.sh update builds the images again after a line that begins with `placed`.
    assert cli.main(["place"]) == 0 and capsys.readouterr().out == "placed the edition\n"
    cli_world.new_generators("RedAmon and ")
    assert cli.main(["edition"]) == 0 and "generated files" in capsys.readouterr().out
    assert cli.main(["verify"]) == 0
    (cli_world.plugins / ".edition/made.txt").write_text("something else")
    capsys.readouterr()
    assert cli.main(["verify"]) == 1
    assert capsys.readouterr().out.splitlines()[-1].startswith("their generated files: made.txt")
