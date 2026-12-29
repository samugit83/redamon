"""What RedAmon's own update asks for once its new code is there: core-plugins/ as it must be for
the images it is about to build, and nothing built or restarted here."""
import pytest

from core_updater import __main__ as cli
from core_updater import install
from core_updater.request import Request

from .support import BASE_IMAGES, ID, OVERLAY, World
from .test_install import no_waiting, nothing_left  # noqa: F401 - no_waiting is a fixture
from .test_remove import with_service


@pytest.fixture
def world(tmp_path):
    world = World(tmp_path)
    world.install(**with_service())
    return world


def redamon_images(world):
    return {name: world.docker.images[name] for name in BASE_IMAGES.values()}


def test_the_files_the_record_and_its_own_image_are_the_new_ones(world):
    before, ups = redamon_images(world), len(world.docker.ups)
    own = world.docker.images[f"redamon-core-{ID}-scanner:latest"]
    operation = world.stage("1.1.0", serial=2, **with_service())
    # An update stops whatever runs by itself.
    world.docker.work = ["full_recon"]
    assert install.run(world.up, operation, place=True), world.result(operation)
    assert [p["version"] for p in world.record()] == ["1.1.0"]
    assert b'"1.1.0"' in (world.plugins / ID / "core-plugin.json").read_bytes()
    assert world.docker.images[f"redamon-core-{ID}-scanner:latest"] != own
    assert redamon_images(world) == before and len(world.docker.ups) == ups
    result = world.result(operation)
    assert (result["state"], result["placed"], result["switched"]) == ("done", True, True)
    nothing_left(world)


def test_its_containers_run_on_until_the_update_restarts_them(world):
    running = dict(world.docker.plugin_containers)
    assert running
    slimmer = {**OVERLAY, "files": {**OVERLAY["files"]}}
    assert install.run(world.up, world.stage("1.1.0", serial=2, **slimmer), place=True)
    assert world.docker.plugin_containers == running


def test_what_an_update_that_stopped_had_staged_is_not_installed_later(world):
    """No version of it is for the RedAmon that is still here, also when it would work with it."""
    ask = {"op": "update", "id": ID, "version": "1.1.0", "redamon": "9.0.0"}
    before, images = world.snapshot(), redamon_images(world)
    operation = world.stage("1.1.0", serial=2, request=ask, **with_service())
    assert not install.run(world.up, operation)
    assert "the update to RedAmon 9.0.0, which stopped" in world.result(operation)["reason"]
    assert world.snapshot() == before and redamon_images(world) == images
    nothing_left(world)


def test_and_is_put_in_place_once_that_version_is_here(world):
    ask = {"op": "update", "id": ID, "version": "1.1.0", "redamon": world.versions.redamon}
    assert install.run(world.up, world.stage("1.1.0", serial=2, request=ask, **with_service()), place=True)
    assert [p["version"] for p in world.record()] == ["1.1.0"]


def test_a_removal_after_it_leaves_the_report_that_the_webapp_waits_for(world):
    operation = world.stage("1.1.0", serial=2, **with_service())
    assert install.run(world.up, operation, place=True)
    assert install.run(world.up, "f" * 32, request=Request("remove", ID))
    assert world.result(operation)["state"] == "done"


def test_a_removal_too(world):
    before = redamon_images(world)
    assert install.run(world.up, world.ask_removal(delete_data=True), place=True)
    assert not (world.plugins / ID).exists() and not (world.plugins / "installed.json").exists()
    assert redamon_images(world) == before
    assert world.docker.volumes == {}


def test_a_preview_leaves_a_removal_for_the_update_itself(world, capsys):
    before, running = world.snapshot(), dict(world.docker.plugin_containers)
    operation = world.ask_removal(delete_data=True)
    assert cli.main(["place", "--preview"]) == 0
    assert capsys.readouterr().out == f"waits {operation}\n"
    assert world.snapshot() == before and world.docker.plugin_containers == running and world.docker.volumes
    assert world.up.state.outcome(operation) is None
    assert cli_place(world) == 0
    assert not (world.plugins / ID).exists() and world.docker.plugin_containers == {}


def test_a_preview_places_a_new_version(world):
    world.stage("1.1.0", serial=2, **with_service())
    assert cli.main(["place", "--preview"]) == 0
    assert [p["version"] for p in world.record()] == ["1.1.0"]


def test_one_that_does_not_fit_leaves_everything(world):
    before = world.snapshot()
    world.stage("1.1.0", serial=2, redamon=">=9.0.0 <10.0.0", **with_service())
    assert cli_place(world) == 1
    assert world.snapshot() == before


def test_every_staged_one_is_placed_once_and_nothing_staged_is_no_failure(world, capsys):
    assert cli_place(world) == 0
    assert "placed" not in capsys.readouterr().out
    operation = world.stage("1.1.0", serial=2, **with_service())
    assert cli_place(world) == 0
    assert f"placed {operation}\n" in capsys.readouterr().out
    assert cli_place(world) == 0
    assert "placed" not in capsys.readouterr().out


@pytest.fixture(autouse=True)
def the_worlds_updater(world, monkeypatch):
    monkeypatch.setattr(cli, "_updater", lambda: (world.up, []))


def cli_place(_world):
    return cli.main(["place"])
