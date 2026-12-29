"""Taking a plugin off: what goes, what stays, and that a server without it is as one that never had it."""
import json
import shutil
from pathlib import Path

import pytest

from core_hooks._runtime.record import read_record
from core_updater import install, overlay
from core_updater.request import Request

from .support import BASE_IMAGES, ID, OVERLAY, World
from .test_install import no_waiting, nothing_left, refused  # noqa: F401 - no_waiting is a fixture

OTHER = "other-core-plugin"
PINNED = "docker.io/library/redis@sha256:" + "a" * 64


def with_service(plugin_id=ID, image=None, **more):
    """An overlay with a service, a volume and an image, all of the plugin's own names."""
    compose = {"services": {f"{plugin_id}-scanner": {
        "image": image or f"redamon-core-{plugin_id}-scanner:latest",
        "volumes": [{"type": "volume", "source": f"{plugin_id}-data", "target": "/data"}]}},
        "volumes": {f"{plugin_id}-data": {}}}
    return {**OVERLAY, "files": {**OVERLAY["files"], "compose.yml": json.dumps(compose).encode(), **more}}


@pytest.fixture
def world(tmp_path):
    world = World(tmp_path)
    (world.plugins / "README.md").write_text("What this folder is.\n")
    return world


@pytest.fixture
def installed(world):
    world.untouched = world.snapshot()
    world.install(**with_service())
    return world


def remove(world, delete_data=False, plugin_id=ID):
    operation = world.ask_removal(plugin_id, delete_data)
    assert install.run(world.up, operation), world.result(operation)
    return operation


def read_by_the_webapp(world):
    """It deletes what it staged once it has read how that ended."""
    for folder in world.staging.iterdir():
        if world.up.state.outcome(folder.name):
            shutil.rmtree(folder)


def without_ids(snapshot):
    """Images by name alone: a rebuild gives them new ids."""
    return {**snapshot, "images": sorted(snapshot["images"])}


def test_a_plain_removal_keeps_only_the_volumes(installed):
    operation = remove(installed)
    after = installed.snapshot()
    assert after["volumes"] == {f"{ID}-data": ID}
    assert without_ids({**after, "volumes": {}}) == without_ids(installed.untouched)
    result = installed.result(operation)
    assert (result["state"], result["op"], result["id"], result["version"], result["switched"]) \
        == ("done", "remove", ID, "1.0.0", True)
    nothing_left(installed)


def test_with_its_data_nothing_is_left(installed):
    remove(installed, delete_data=True)
    assert without_ids(installed.snapshot()) == without_ids(installed.untouched)
    assert read_record(installed.plugins).plugins == () or not read_record(installed.plugins).plugins


def test_the_images_are_those_of_a_checkout_without_a_plugin(installed):
    remove(installed)
    assert installed.docker.built_from == {"README.md": b"What this folder is.\n"}
    recon = installed.docker.images[BASE_IMAGES["recon"]]
    assert installed.docker.labels[recon] == {install.RECORD_LABEL: ""}
    # What it recreates no longer loads the plugin's services.
    files, services, _ = installed.docker.ups[-1]
    assert services == ["agent", "webapp"] and not [f for f in files if f.endswith(f"{ID}.json")]


def test_another_plugin_stays_as_it_was(installed):
    installed.install("2.0.0", plugin_id=OTHER, **with_service(OTHER))
    before = installed.snapshot()
    remove(installed, delete_data=True)
    assert [p["id"] for p in installed.record()] == [OTHER]
    after = installed.snapshot()
    kept = {k: v for k, v in before["files"].items() if k.startswith((OTHER, f".compose/{OTHER}"))}
    assert {k: v for k, v in after["files"].items() if k not in ("README.md", "installed.json")} == kept
    for part in ("containers", "networks", "volumes"):
        assert set(after[part].values()) == {OTHER}
    assert f"redamon-core-{OTHER}-scanner:latest" in after["images"]
    assert installed.docker.built_from[f"{OTHER}/core-plugin.json"]


def test_a_reinstall_finds_its_volume(installed):
    remove(installed)
    installed.install("1.0.0", serial=2, **with_service())
    assert [p["id"] for p in installed.record()] == [ID]
    assert installed.docker.volumes == {f"{ID}-data": ID}


def test_the_data_of_one_removed_before(installed):
    remove(installed)
    before = installed.snapshot()
    operation = remove(installed, delete_data=True)
    assert installed.snapshot() == {**before, "volumes": {}}
    # Nothing was switched, and nothing restarted.
    assert "switched" not in installed.result(operation)


def test_one_that_is_not_installed(installed):
    refused(installed, installed.ask_removal("no-such-plugin"), "no-such-plugin is not installed")
    remove(installed)
    refused(installed, installed.ask_removal(), "is not installed")


def test_while_work_is_running(installed):
    installed.docker.work = ["full_recon"]
    refused(installed, installed.ask_removal(), "work is running (full_recon)")
    refused(installed, installed.ask_removal(delete_data=True), "work is running")


def test_an_image_that_does_not_build(installed):
    installed.docker.fails_to_build = {"webapp"}
    refused(installed, installed.ask_removal(delete_data=True), f"did not build without {ID}")


def test_a_plugin_whose_files_were_changed_or_lost(installed):
    (installed.plugins / ID / "core-plugin.json").write_text("{")
    remove(installed)
    assert not (installed.plugins / ID).exists()


@pytest.mark.parametrize("points_at", ["a folder", "nothing"])
def test_a_link_in_its_place_is_unlinked_and_never_followed(installed, tmp_path, points_at):
    elsewhere = tmp_path / "elsewhere"
    (installed.plugins / ID).rename(elsewhere)
    (installed.plugins / ID).symlink_to(elsewhere if points_at == "a folder" else tmp_path / "gone")
    remove(installed, delete_data=True)
    assert not (installed.plugins / ID).is_symlink()
    assert (elsewhere / "core-plugin.json").is_file()


def test_an_image_from_a_registry_goes_when_no_other_plugin_uses_it(world):
    world.install(**with_service(image=PINNED))
    world.install("2.0.0", plugin_id=OTHER, **with_service(OTHER, image=PINNED))
    pinned = world.docker.images[PINNED]
    remove(world)
    assert pinned not in world.docker.asked_to_remove
    remove(world, plugin_id=OTHER)
    assert pinned in world.docker.asked_to_remove


def test_a_volume_something_else_uses_is_named_and_can_be_deleted_later(installed):
    installed.docker.volumes_in_use = {f"{ID}-data"}
    operation = installed.ask_removal(delete_data=True)
    assert not install.run(installed.up, operation)
    result = installed.result(operation)
    assert f"{ID} is removed, but its volume {ID}-data could not be deleted" in result["reason"] and result["switched"]
    again = installed.ask_removal(delete_data=True)
    assert not install.run(installed.up, again) and f"{ID}-data" in installed.result(again)["reason"]
    installed.docker.volumes_in_use = set()
    remove(installed, delete_data=True)
    assert installed.docker.volumes == {}


def test_a_service_that_does_not_come_back_is_named(installed):
    installed.docker.fails_to_start = {"agent"}
    operation = installed.ask_removal()
    assert not install.run(installed.up, operation)
    assert f"{ID} is removed, but agent did not start again" in installed.result(operation)["reason"]
    assert not (installed.plugins / ID).exists()


def test_only_the_report_on_the_removal_stays(installed):
    other = installed.install("2.0.0", plugin_id=OTHER, **with_service(OTHER))
    read_by_the_webapp(installed)
    operation = remove(installed)
    assert {p.stem for p in installed.up.status.operations.iterdir()} == {other, operation}


def test_the_report_of_one_still_staged_stays_too(installed):
    installed.docker.fails_to_build = {"webapp"}
    failed = installed.ask_removal(delete_data=True)
    assert not install.run(installed.up, failed)
    installed.docker.fails_to_build = set()
    assert install.run(installed.up, "f" * 32, request=Request("remove", ID))
    assert installed.result(failed)["state"] == "failed"


def test_nothing_builds_up_over_two_full_cycles(world):
    """Install, remove, install again, remove with its data: twice."""
    untouched, ends = without_ids(world.snapshot()), []
    for cycle in range(2):
        world.install(serial=2 * cycle + 1, **with_service())
        read_by_the_webapp(world)
        remove(world)
        read_by_the_webapp(world)
        kept = world.snapshot()
        assert without_ids({**kept, "volumes": {}}) == untouched and kept["volumes"] == {f"{ID}-data": ID}
        world.install(serial=2 * cycle + 2, **with_service())
        read_by_the_webapp(world)
        remove(world, delete_data=True)
        read_by_the_webapp(world)
        nothing_left(world)
        ends.append((without_ids(world.snapshot()), len(list(world.up.status.operations.iterdir()))))
        # No image is left without a name.
        assert set(world.docker.labels) <= {*world.docker.images.values(), *world.docker.removed_ids}
    assert ends[0] == ends[1] and ends[0][0] == untouched


def test_an_older_catalog_stays_refused_after_a_removal(world):
    world.install(serial=5)
    remove(world, delete_data=True)
    refused(world, world.stage(serial=4), "older (serial 4)")


def test_from_the_command_line(installed):
    assert install.run(installed.up, "f" * 32, request=Request("remove", ID))
    assert not (installed.plugins / "installed.json").exists()


class Cut(BaseException):
    """The server stopped."""


@pytest.mark.parametrize("step", range(1, 40))
def test_a_removal_cut_at_any_point_is_finished_after_the_restart(tmp_path, monkeypatch, step):
    world = World(tmp_path)
    untouched = world.snapshot()
    world.install(**with_service())
    operation = world.ask_removal(delete_data=True)
    calls = [0]

    def counted(real):
        def run(*args, **kw):
            calls[0] += 1
            if calls[0] == step:
                raise Cut
            return real(*args, **kw)
        return run

    real_finish = install.finish

    def finish(*args):
        # Only the swap is cut: what comes before it is undone, and has its own tests.
        for name in ("tag", "remove_image", "up", "remove_containers", "remove_networks", "remove_volumes",
                     "remove_untagged", "plugin_images"):
            monkeypatch.setattr(world.docker, name, counted(getattr(world.docker, name)))
        for name in ("rename",):
            monkeypatch.setattr(install.os, name, counted(getattr(install.os, name)))
        monkeypatch.setattr(Path, "unlink", counted(Path.unlink))
        real_finish(*args)

    with monkeypatch.context() as m:
        m.setattr(install, "finish", finish)
        try:
            install.run(world.up, operation)
        except Cut:
            pass
    monkeypatch.undo()
    monkeypatch.setattr(install.time, "sleep", lambda _: None)
    install.recover(world.up)
    assert without_ids(world.snapshot()) == without_ids(untouched)
    assert world.result(operation)["state"] == "done"
    nothing_left(world)
