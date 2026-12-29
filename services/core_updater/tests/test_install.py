"""One operation from the staging folder to a running RedAmon, on a Docker of the test's own.

The rule behind most of these: until everything is built and checked, nothing that runs changes.
"""
import json
import os
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from core_hooks._runtime.record import read_record, tree_sha256
from core_updater import install
from core_updater.errors import Busy, Refused

from .support import BASE_IMAGES, ID, LABEL, OVERLAY, SOURCE, Signer, World, vectors

SCANNER = f"redamon-core-{ID}-scanner:latest"


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(install.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(install.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))


def nothing_left(world):
    """No folder of an attempt, no image under a staging name, no swap waiting."""
    assert not list(world.plugins.glob(".work-*"))
    assert not world.docker.images_named(install.STAGING_PREFIX)
    assert not world.up.state.journal.exists()


def refused(world, operation, match, **kw):
    """It is refused, and what ran before it still does, byte for byte."""
    before = world.snapshot()
    assert install.run(world.up, operation, **kw) is False
    got = world.result(operation)
    assert got["state"] == "failed" and match in got["reason"], got["reason"]
    assert world.snapshot() == before
    nothing_left(world)
    return got


# --- What an install does

def test_the_first_install(world):
    operation = world.install(files={"run.sh": b"#!/bin/sh\n", "docs/a.md": b"a"}, executables=["run.sh"])
    folder = world.plugins / ID
    assert os.access(folder / "run.sh", os.X_OK) and not os.access(folder / "docs/a.md", os.X_OK)
    [recorded] = read_record(world.plugins).plugins
    assert (recorded.id, recorded.version, recorded.signer, recorded.source) == (ID, "1.0.0", "core", SOURCE)
    assert recorded.tree_sha256 == tree_sha256(folder)
    result = world.result(operation)
    assert result["state"] == "done" and result["archiveSha256"] == recorded.archive_sha256
    assert (result["op"], result["id"], result["version"], result["signer"]) == ("install", ID, "1.0.0", "core")
    nothing_left(world)


def test_the_images_are_built_from_the_new_state_and_take_the_real_names(world):
    world.install(files={"a.txt": b"new"})
    built = world.docker.built_from
    assert built[f"{ID}/a.txt"] == b"new"
    assert built["installed.json"] == (world.plugins / "installed.json").read_bytes()
    assert all(not world.docker.images[name].startswith("id-old") for name in BASE_IMAGES.values())


def test_the_orchestrator_restarts_first(world):
    """It starts scans: until it is the new one, a scan would run the old plugin."""
    world.install()
    assert [(services, recreate) for _, services, recreate in world.docker.ups] == [
        (["recon-orchestrator"], True), (["agent", "webapp"], True)]


def test_only_what_ran_is_started(world):
    world.docker.services -= {"agent"}
    world.install()
    assert [services for _, services, _ in world.docker.ups] == [["recon-orchestrator"], ["webapp"]]
    world.docker.services, world.docker.ups = {"postgres"}, []
    world.install("1.1.0")
    assert world.docker.ups == []


def test_a_plugin_with_a_service(world):
    world.install(**OVERLAY)
    composed = world.plugins / ".compose" / f"{ID}.json"
    assert json.loads(composed.read_text())["services"][f"{ID}-scanner"]["labels"] == {LABEL: ID}
    files, services, recreate = world.docker.ups[-1]
    assert (services, recreate) == ([f"{ID}-scanner"], False) and str(composed) in files
    assert SCANNER in world.docker.images and world.docker.labels[world.docker.images[SCANNER]] == {LABEL: ID}


def test_an_update_leaves_nothing_of_the_old_version(world):
    world.install(**OVERLAY)
    world.install("1.1.0", {"b.txt": b"b"}, serial=2)
    assert sorted(p.name for p in (world.plugins / ID).iterdir()) == ["b.txt", "core-plugin.json"]
    assert not (world.plugins / ".compose" / f"{ID}.json").exists()
    assert world.docker.plugin_containers == {} and SCANNER not in world.docker.images
    assert [p["version"] for p in world.record()] == ["1.1.0"]
    nothing_left(world)


def test_the_same_version_again(world):
    world.install(files={"a": b"1"})
    world.install(files={"a": b"1"})
    assert len(world.record()) == 1
    nothing_left(world)


def test_another_plugin_stays_as_it_was(world):
    world.install(plugin_id="another", files={"x": b"x"})
    [before] = world.record()
    world.install()
    assert [p["id"] for p in world.record()] == ["another", ID] and world.record()[0] == before
    assert world.docker.built_from["another/x"] == b"x"


def test_what_the_record_does_not_name_is_never_built_in(world):
    (world.plugins / "stray").mkdir()
    (world.plugins / "stray/x.py").write_text("")
    world.install()
    assert not any(path.startswith("stray") for path in world.docker.built_from)
    assert (world.plugins / "stray/x.py").exists()


# --- What is refused, with nothing changed

@pytest.fixture
def installed(world):
    world.install("1.1.0", serial=5, **OVERLAY)
    return world


def test_a_catalog_no_core_key_signed(installed):
    refused(installed, installed.stage("1.2.0", serial=6, signer=Signer("test-core")), "sign")
    refused(installed, installed.stage("1.2.0", serial=6, signer=Signer("somebody")), "somebody")


def test_a_development_key_opens_nothing_the_webapp_staged(installed):
    refused(installed, installed.stage("1.2.0", serial=6, signer=installed.dev), "test-dev")


def test_a_development_key_from_the_command_line(world):
    package = world.staging / world.stage(signer=world.dev, source=f"somebody/redamon-dist-{ID}")
    assert install.run(world.up, "f" * 32, package=package), world.result("f" * 32)
    [recorded] = world.record()
    assert (recorded["signer"], recorded["source"]) == ("dev:test-dev", None)


def test_a_source_outside_redamons_own_account(world):
    """On a first install: over another source the same answer would come from a different rule."""
    refused(world, world.stage(source=f"somebody/redamon-dist-{ID}"), "somebody")


def test_a_request_for_another_plugin(installed):
    refused(installed, installed.stage(request={"op": "install", "id": "another", "version": "1.0.0"}), "not of another")


def test_an_older_catalog(installed):
    refused(installed, installed.stage("1.2.0", serial=4), "older (serial 4)")


def test_an_older_version_and_the_flag_that_allows_it(installed):
    operation = installed.stage("1.0.0", serial=6)
    assert refused(installed, operation, "--allow-downgrade")["code"] == "downgrade"
    refused(installed, operation, "already carried out")


def test_going_back_with_the_flag(installed):
    operation = installed.stage("1.0.0", serial=6)
    refused(installed, operation, "--allow-downgrade")
    assert install.run(installed.up, operation, allow_downgrade=True)
    assert installed.record()[0]["version"] == "1.0.0"
    refused(installed, operation, "already carried out", allow_downgrade=True)


def test_while_work_is_running(installed):
    installed.docker.work = ["recon"]
    refused(installed, installed.stage("1.2.0", serial=6), "work is running (recon)")


@pytest.mark.parametrize("what", ["scanner", "agent", "recon", "webapp"])
def test_an_image_that_does_not_build(installed, what):
    installed.docker.fails_to_build = {what}
    refused(installed, installed.stage("1.2.0", serial=6, **OVERLAY), "did not build")


def test_a_recon_image_built_without_the_plugin(installed):
    installed.docker.wrong_label = True
    refused(installed, installed.stage("1.2.0", serial=6), f"not built with {ID} in them")


def test_a_compose_file_that_asks_for_too_much(installed):
    bad = json.dumps({"services": {f"{ID}-a": {"image": "x", "privileged": True}}}).encode()
    refused(installed, installed.stage("1.2.0", {"compose.yml": bad}, serial=6, compose="compose.yml"), "privileged")


def test_another_plugin_whose_files_were_changed(installed):
    (installed.plugins / ID / "extra.py").write_text("")
    refused(installed, installed.stage(plugin_id="another"), f"the files of {ID} are not the ones")


@pytest.mark.parametrize("link", [ID, ".compose"])
def test_a_link_where_a_folder_belongs(world, tmp_path, link):
    (tmp_path / "elsewhere").mkdir()
    (world.plugins / link).symlink_to(tmp_path / "elsewhere")
    refused(world, world.stage(), "is a link")
    assert not any((tmp_path / "elsewhere").iterdir())


def test_a_build_record_that_cannot_be_read(world):
    (world.plugins / "installed.json").write_text("{")
    refused(world, world.stage(), "installed.json")


def test_an_operation_with_nothing_staged(installed):
    refused(installed, "f" * 32, "nothing is staged")


def test_an_unexpected_error_does_not_show_its_text_to_the_webapp(installed, monkeypatch):
    def broken(*_):
        raise RuntimeError("/a/path/of/the/host")
    monkeypatch.setattr(installed.docker, "running_work", broken)
    got = refused(installed, installed.stage("1.2.0", serial=6), "unexpected RuntimeError")
    assert "/a/path" not in got["reason"]


def test_a_second_operation_waits_its_turn(world):
    operation = world.stage()
    with world.up.state.lock():
        with pytest.raises(Busy):
            install.run(world.up, operation)
    assert world.up.state.outcome(operation) is None
    assert install.run(world.up, operation)


def test_a_package_folder_that_holds_no_catalog(world, tmp_path):
    (tmp_path / "catalog.json").write_text('{"plugins": []}')
    assert install.run(world.up, "f" * 32, package=tmp_path) is False
    assert "is not a catalog" in world.result("f" * 32)["reason"]


def test_redamon_sh_reads_the_record_it_writes(installed):
    root = Path(__file__).resolve().parents[3]
    read = subprocess.run(["bash", "-c", f"source '{root}/redamon.sh'; SCRIPT_DIR='{installed.up.repo}'; _core_plugin_ids"],
                          capture_output=True, text=True, check=False)
    assert read.stdout.split() == [ID], read.stderr


# --- The plugins' own images, after a cleanup removed them

def test_the_images_that_are_gone_are_built_again(installed):
    kept = dict(installed.docker.images)
    assert install.missing_images(installed.up) == []
    installed.docker.remove_image(SCANNER)
    assert install.missing_images(installed.up) == [SCANNER]
    assert installed.docker.labels[installed.docker.images[SCANNER]] == {LABEL: ID}
    assert set(installed.docker.images) == set(kept)


def test_an_image_is_built_only_from_the_files_that_were_installed(installed):
    installed.docker.remove_image(SCANNER)
    (installed.plugins / ID / "images/scanner/Dockerfile").write_text("FROM other")
    with pytest.raises(Refused, match="not the ones that were installed"):
        install.missing_images(installed.up)
    assert SCANNER not in installed.docker.images


# --- A server that stops in the middle

class PowerCut(BaseException):
    pass


def steps_of(world, operation):
    """How many outside effects the swap of this operation has."""
    return len(record_effects(world, lambda: install.run(world.up, operation)))


def record_effects(world, call, stop_at=None):
    """Runs `call`, counting each effect of finish() and stopping before number `stop_at`."""
    seen = []
    real = {}

    def wrap(owner, name):
        original = real[(owner, name)] = getattr(owner, name)

        def counted(*args, **kw):
            if world.up.state.journal.exists():
                if len(seen) == stop_at:
                    raise PowerCut
                seen.append(name)
            return original(*args, **kw)
        setattr(owner, name, counted)
    targets = [(install.os, "rename"), (install.os, "replace"), (install, "write_atomic"), (install.shutil, "rmtree"),
               *((world.docker, n) for n in ("tag", "remove_image", "up", "remove_containers"))]
    for owner, name in targets:
        wrap(owner, name)
    try:
        call()
    finally:
        for (owner, name), original in real.items():
            if owner is world.docker:
                delattr(owner, name)
            else:
                setattr(owner, name, original)
    return seen


def prepared(tmp_path, name):
    world = World(tmp_path / name)
    world.new_generators("RedAmon and ")
    parts = {"compose": "compose.yml", "images": ["images/scanner"], "generatorInputs": {"node_filters": "f.yaml"}}
    world.install("1.0.0", {"old.txt": b"", "f.yaml": b"old", **OVERLAY["files"]}, **parts)
    return world, world.stage("1.1.0", {"new.txt": b"", "f.yaml": b"new", **OVERLAY["files"]}, serial=2, **parts)


def state_of(world):
    return {
        "files": world.snapshot()["files"], "containers": world.docker.plugin_containers,
        "images": sorted(world.docker.images),
        "new images": all(not i.startswith("id-old") for i in world.docker.images.values()),
        "result": world.result(world.last)["state"],
    }


def test_a_swap_cut_at_any_point_is_finished_after_the_restart(tmp_path):
    world, world.last = prepared(tmp_path, "whole")
    effects = record_effects(world, lambda: install.run(world.up, world.last))
    expected = state_of(world)
    assert len(effects) > 17 and expected["result"] == "done"
    assert expected["files"][".edition/made.txt"][1] == b"RedAmon and new"
    for stop_at in range(len(effects)):
        world, world.last = prepared(tmp_path, f"cut-{stop_at}")
        with pytest.raises(PowerCut):
            record_effects(world, lambda w=world: install.run(w.up, w.last), stop_at)
        assert install.recover(world.up) is True
        assert state_of(world) == expected, f"cut before {effects[stop_at]}, effect {stop_at}"
        assert world.up.state.outcome(world.last) == "done"
        nothing_left(world)
        assert install.recover(world.up) is False


def test_a_build_cut_in_the_middle_is_cleared_away(installed, monkeypatch):
    operation = installed.stage("1.2.0", serial=6)
    before = installed.snapshot()

    def cut(*_):
        raise PowerCut
    monkeypatch.setattr(installed.docker, "build_services", cut)
    # A server that goes off runs no cleanup either.
    monkeypatch.setattr(install, "_clean", lambda *_: None)
    with pytest.raises(PowerCut):
        install.run(installed.up, operation)
    monkeypatch.undo()
    installed.docker._new(f"{install.STAGING_PREFIX}{operation}-agent:latest", {})
    assert install.recover(installed.up) is False
    assert installed.snapshot() == before
    nothing_left(installed)
    assert "Nothing was changed" in installed.result(operation)["reason"]
    assert installed.up.state.outcome(operation) == "failed"


def test_a_swap_that_cannot_be_finished_stops_the_next_one(installed):
    operation = installed.stage("1.2.0", serial=6)
    installed.docker.tag_fails = True
    assert install.run(installed.up, operation) is False
    assert "core-plugin apply finishes it" in installed.result(operation)["reason"]
    later = installed.stage("1.3.0", serial=7)
    assert install.run(installed.up, later) is False
    assert "stopped halfway" in installed.result(later)["reason"]
    assert installed.record()[0]["version"] == "1.2.0"

    installed.docker.tag_fails = False
    assert install.recover(installed.up) is True
    assert installed.result(operation)["state"] == "done"
    nothing_left(installed)


def test_a_service_that_does_not_come_back_is_named(installed):
    operation = installed.stage("1.2.0", serial=6)
    installed.docker.fails_to_start = {"webapp"}
    assert install.run(installed.up, operation) is False
    assert "is installed, but webapp did not start again" in installed.result(operation)["reason"]
    # The plugin is in place: there is nothing to finish, only something to read in the log.
    nothing_left(installed)
    assert installed.record()[0]["version"] == "1.2.0"


@pytest.mark.parametrize("service", ["webapp", f"{ID}-scanner"])
def test_a_service_docker_cannot_create_does_not_stop_the_next_operation(installed, service):
    """An unknown user or a missing mount fails `docker compose up` itself."""
    operation = installed.stage("1.2.0", serial=6, **OVERLAY)
    installed.docker.fails_to_create = {service}
    assert install.run(installed.up, operation) is False
    got = installed.result(operation)
    assert f"is installed, but {service} did not start again" in got["reason"] and got["switched"] is True
    assert "agent" in [s for _, services, _ in installed.docker.ups for s in services]
    nothing_left(installed)
    # On an update Docker leaves the old container running, which looks as good as the new one.
    assert install.run(installed.up, installed.stage("1.2.1", serial=7, **OVERLAY)) is False
    installed.docker.fails_to_create = set()
    installed.install("1.3.0", serial=8, **OVERLAY)
    assert installed.record()[0]["version"] == "1.3.0"


def test_a_service_of_another_plugin_neither_holds_this_one_back_nor_fails_it(installed):
    other = {"compose": "compose.yml", "files": {"compose.yml": json.dumps({"services": {"another-one": {
        "image": f"x@sha256:{'a' * 64}"}}}).encode()}}
    installed.install("1.0.0", serial=1, plugin_id="another", **other)
    installed.docker.fails_to_create = {"another-one"}
    installed.install("1.2.0", serial=6, **OVERLAY)
    assert f"{ID}-scanner" in installed.docker.plugin_containers


def test_a_service_that_ends_just_after_its_start_did_not_start(installed):
    installed.docker.ends_after = {f"{ID}-scanner": 1}
    operation = installed.stage("1.2.0", serial=6, **OVERLAY)
    assert install.run(installed.up, operation) is False
    assert f"{ID}-scanner did not start again" in installed.result(operation)["reason"]


def test_a_compose_file_that_does_not_load_beside_redamons_changes_nothing(installed):
    before = installed.snapshot()
    installed.docker.fails_to_load = True
    assert install.run(installed.up, installed.stage("1.2.0", serial=6, **OVERLAY)) is False
    assert installed.snapshot() == before
    nothing_left(installed)


def test_only_what_switched_says_so(installed):
    done = installed.install("1.2.0", serial=6)
    assert installed.result(done)["switched"] is True
    assert "switched" not in refused(installed, installed.stage("1.1.0", serial=7), "is installed, which is newer")


def test_a_rebuild_that_changes_nothing_keeps_the_images_in_use(world):
    """The same version again, where Docker gives an unchanged image its old id."""
    world.docker.same_ids = True
    world.install(**OVERLAY)
    before = dict(world.docker.images)
    world.install(serial=2, **OVERLAY)
    assert world.docker.images == before and set(BASE_IMAGES.values()) | {SCANNER} <= set(before)
    assert not world.docker.removed_ids & set(before.values())
    # What did lose its name is still cleared away.
    world.install("1.1.0", serial=3, **OVERLAY)
    assert world.docker.removed_ids >= {before["redamon-agent:latest"]}


def test_an_image_deleted_while_the_server_was_down_is_reported(installed):
    operation = installed.stage("1.2.0", serial=6)
    installed.docker.tag_fails = True
    install.run(installed.up, operation)
    installed.docker.tag_fails = False
    installed.docker.remove_image(f"{install.STAGING_PREFIX}{operation}-recon:latest")
    install.recover(installed.up)
    got = installed.result(operation)
    assert got["state"] == "failed" and "redamon-recon:latest was deleted" in got["reason"]
    nothing_left(installed)


def test_work_that_began_during_the_build(installed, monkeypatch):
    seen = iter([[], ["partial"]])
    monkeypatch.setattr(installed.docker, "running_work", lambda: next(seen))
    refused(installed, installed.stage("1.2.0", serial=6), "work is running (partial)")


def with_image(image, **service):
    return {"compose": "compose.yml", "files": {"compose.yml": json.dumps({"services": {f"{ID}-cache": {
        "image": image, **service}}}).encode()}}


def test_a_pinned_image_is_there_before_anything_changes(installed):
    image = "docker.io/library/redis@sha256:" + "a" * 64
    installed.docker.fails_to_pull = {image}
    refused(installed, installed.stage("1.2.0", serial=6, **with_image(image)), "could not be downloaded")
    installed.docker.fails_to_pull = set()
    installed.install("1.2.0", serial=7, **with_image(image))
    assert installed.docker.image_id(image)


def test_a_name_of_redamon_or_of_another_plugin(installed):
    service = {"services": {f"{ID}-x-cache": {"image": "a@sha256:" + "a" * 64}}}
    files = {"compose": "compose.yml", "files": {"compose.yml": json.dumps(service).encode()}}
    installed.install("1.2.0", serial=6, **files)
    refused(installed, installed.stage(plugin_id=f"{ID}-x", **files), "already uses")
    installed.docker.taken = {f"{ID}-x-cache"}
    refused(installed, installed.stage("1.3.0", serial=7, **files), "already uses")


def test_the_version_is_read_when_the_operation_begins(installed):
    installed.versions = replace(installed.versions, redamon="9.0.0")
    refused(installed, installed.stage("1.2.0", serial=6), "9.0.0")


def test_a_folder_that_is_no_attempts_is_left_alone(world, tmp_path):
    (world.plugins / ".work-notes").mkdir()
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere/kept").write_text("")
    (world.plugins / f".work-{'a' * 32}").symlink_to(tmp_path / "elsewhere")
    install.recover(world.up)
    assert (world.plugins / ".work-notes").is_dir() and (tmp_path / "elsewhere/kept").exists()
