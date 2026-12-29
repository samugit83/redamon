"""What ./redamon.sh core-plugin runs, and the loop beside RedAmon."""
import json
import time
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import core_updater.__main__ as cli
from core_updater import install
from core_updater.errors import Refused
from core_updater.state import State
from core_updater.status import Status

from .support import ID, OVERLAY, REPO, World, vectors


@pytest.fixture
def world(tmp_path, monkeypatch):
    world = World(tmp_path)
    (world.repo / "VERSION").write_text("8.2.0\n")
    (world.repo / "core_hooks").mkdir()
    (world.repo / "core_hooks/version.py").write_text((REPO / "core_hooks/version.py").read_text())
    monkeypatch.setenv("REDAMON_REPO", str(world.repo))
    monkeypatch.delenv("REDAMON_CORE_DEV_KEYS", raising=False)
    monkeypatch.setattr(cli, "STAGING", world.staging)
    monkeypatch.setattr(cli, "STATE", world.up.state.folder)
    monkeypatch.setattr(cli, "STATUS", world.up.status.folder)
    monkeypatch.setattr(cli, "load_keyring", lambda: world.up.ring)
    monkeypatch.setattr(cli, "Docker", lambda *_: world.docker)
    return world


def trust_dev(world, monkeypatch, until="2099-01-01T00:00:00Z"):
    monkeypatch.setenv("REDAMON_CORE_DEV_KEYS", json.dumps([
        {"keyId": world.dev.id, "publicKey": vectors.b64(world.dev.public), "notAfter": until}]))


def dev_until():
    from datetime import timedelta
    return (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_apply_carries_out_what_is_staged(world, capsys):
    operation = world.stage()
    assert cli.main(["apply"]) == 0
    assert world.result(operation)["state"] == "done"
    assert cli.main(["apply"]) == 1
    assert "nothing is staged" in capsys.readouterr().err


def test_apply_goes_back_only_with_the_flag(world):
    world.install("1.1.0", serial=1)
    world.stage("1.0.0", serial=2)
    assert cli.main(["apply"]) == 1
    assert cli.main(["apply"]) == 1
    assert world.record()[0]["version"] == "1.1.0"
    assert cli.main(["apply", "--allow-downgrade"]) == 0
    assert world.record()[0]["version"] == "1.0.0"


@pytest.mark.parametrize("args", [["apply", "--allow"], ["apply", "--force"], ["install"], [], ["dev-install"]])
def test_a_command_is_written_in_full(world, args):
    with pytest.raises(SystemExit):
        cli.main(args)


def test_apply_finishes_what_stopped(world):
    world.docker.tag_fails = True
    world.stage()
    assert cli.main(["apply"]) == 1
    world.docker.tag_fails = False
    assert cli.main(["apply"]) == 0
    assert world.result(f"{1:032x}")["state"] == "done"


def test_dev_install(world, monkeypatch, tmp_path, capsys):
    package = tmp_path / "package"
    (world.staging / world.stage(signer=world.dev, source=f"somebody/redamon-dist-{ID}")).rename(package)
    (package / "request.json").unlink()
    assert cli.main(["dev-install", str(package)]) == 1
    assert "holds no key" in capsys.readouterr().err
    trust_dev(world, monkeypatch, dev_until())
    assert cli.main(["dev-install", str(package)]) == 0
    assert world.record()[0]["signer"] == "dev:test-dev"


def test_remove(world, capsys):
    world.install(**OVERLAY)
    assert cli.main(["remove", "../x"]) == 1
    assert "not a plugin id" in capsys.readouterr().err
    assert cli.main(["remove", ID]) == 0
    assert not (world.plugins / "installed.json").exists()
    assert cli.main(["remove", ID]) == 1


def test_which_plugins_a_new_redamon_leaves_behind(world, capsys):
    """Its files are not checked here: this only decides whether the update may go on."""
    assert cli.main(["check-range", "99.0.0", "9.0.0"]) == 0
    world.install()
    manifest = json.loads((world.plugins / ID / "core-plugin.json").read_text())
    assert (manifest["redamon"], manifest["coreHooks"]) == (">=8.2.0 <9.0.0", ">=1.0.0 <2.0.0")
    capsys.readouterr()
    assert cli.main(["check-range", "8.9.0", "1.4.0"]) == 0
    assert capsys.readouterr().out == ""
    for versions in (["9.0.0", "1.0.0"], ["8.2.0", "2.0.0"], ["not-a-version", "1.0.0"]):
        assert cli.main(["check-range", *versions]) == 4
        assert capsys.readouterr().out == f"{ID} 1.0.0\n"
    (world.plugins / ID / "core-plugin.json").unlink()
    assert cli.main(["check-range", "8.2.0", "1.0.0"]) == 4


def test_images(world, capsys):
    world.install(**OVERLAY)
    world.docker.remove_image(f"redamon-core-{ID}-scanner:latest")
    assert cli.main(["images"]) == 0
    assert capsys.readouterr().out.endswith(f"built redamon-core-{ID}-scanner:latest\n")


def test_busy_says_whether_an_operation_runs(world):
    assert cli.main(["busy"]) == 0
    with world.up.state.lock():
        assert cli.main(["busy"]) == 3


def test_status_warns_of_a_development_key(world, monkeypatch, capsys):
    world.install()
    trust_dev(world, monkeypatch, dev_until())
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert f"{ID} 1.0.0  signed by core" in out and "Core keys: test-core" in out
    assert "WARNING: development key test-dev" in out and "take over this server" in out


def test_status_says_why_a_development_key_is_not_trusted(world, monkeypatch, capsys):
    trust_dev(world, monkeypatch)
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "No Core plugin is installed" in out and "WARNING: " in out and "is trusted until" not in out


def test_verify(world, capsys):
    world.install()
    assert cli.main(["verify"]) == 0
    (world.plugins / ID / "planted.py").write_text("")
    assert cli.main(["verify"]) == 1
    assert "not the ones that were installed" in capsys.readouterr().out


def test_an_updater_older_than_the_code_refuses(world, capsys):
    (world.repo / "core_hooks/version.py").write_text('CORE_HOOKS_VERSION = "9.0.0"\n')
    operation = world.stage()
    assert cli.main(["apply"]) == 1
    assert "newer than this updater" in world.result(operation)["reason"]
    # Looking still works.
    assert cli.main(["status"]) == 0


def test_a_new_version_of_redamon_is_seen_without_a_restart(world, monkeypatch):
    """`update` recreates this service only when its own image changed."""
    operation = world.stage()
    up, _ = cli._updater()
    (world.repo / "VERSION").write_text("9.0.0\n")
    assert install.run(up, operation) is False
    assert "9.0.0" in world.result(operation)["reason"]


@pytest.mark.parametrize("key_id", ["\ud800", "a\nb", "", "x" * 65])
def test_a_key_id_that_is_none_ends_the_operation_not_the_service(world, monkeypatch, key_id):
    operation = world.stage()
    signature = world.staging / operation / "catalog.json.sig"
    signature.write_text(json.dumps({**json.loads(signature.read_text()), "keyId": key_id}))
    rounds(monkeypatch, 1)
    with pytest.raises(Stop):
        cli.main(["serve"])
    assert "is not {keyId, sig}" in world.result(operation)["reason"]
    assert world.up.state.outcome(operation) == "failed"


class Stop(Exception):
    pass


@pytest.fixture(autouse=True)
def an_install_waits_for_nothing(monkeypatch):
    """`rounds` counts the sleeps of the service alone."""
    monkeypatch.setattr(install, "time", SimpleNamespace(monotonic=time.monotonic, sleep=lambda _: None))


def the_service_sleeps_by(monkeypatch, sleep):
    """The service alone: waiting for a process sleeps through the same module."""
    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=time.monotonic, time=time.time, sleep=sleep))


def rounds(monkeypatch, n):
    left = [n]

    def sleep(_):
        left[0] -= 1
        if not left[0]:
            raise Stop
    the_service_sleeps_by(monkeypatch, sleep)


def test_the_service_carries_out_each_operation_once(world, monkeypatch):
    first, second = world.stage("1.0.0"), world.stage("1.1.0", serial=2)
    ran = []
    real = install.run
    monkeypatch.setattr(install, "run", lambda up, o, **kw: ran.append(o) or real(up, o, **kw))
    rounds(monkeypatch, 3)
    with pytest.raises(Stop):
        cli.main(["serve"])
    assert ran == [first, second] and world.record()[0]["version"] == "1.1.0"
    alive = json.loads((world.up.status.folder / "updater.json").read_text())
    assert (alive["redamon"], alive["coreKeys"], alive["devKeys"]) == ("8.2.0", ["test-core"], [])


def test_the_service_never_takes_a_development_key(world, monkeypatch):
    """Whoever can write the staging folder would otherwise only need that key."""
    trust_dev(world, monkeypatch, dev_until())
    operation = world.stage(signer=world.dev)
    rounds(monkeypatch, 1)
    with pytest.raises(Stop):
        cli.main(["serve"])
    assert world.result(operation)["state"] == "failed" and not (world.plugins / "installed.json").exists()


def test_the_service_waits_for_a_command_that_is_at_work(world, monkeypatch):
    operation = world.stage()
    held = State(world.up.state.folder).lock()
    held.__enter__()

    def sleep(_, count=[0]):
        count[0] += 1
        if count[0] == 1:
            assert world.up.state.outcome(operation) is None
            held.__exit__(None, None, None)
        elif count[0] == 2:
            raise Stop
    the_service_sleeps_by(monkeypatch, sleep)
    with pytest.raises(Stop):
        cli.main(["serve"])
    assert world.result(operation)["state"] == "done"


def test_the_service_finishes_an_old_swap_before_anything_new(world, monkeypatch):
    world.docker.tag_fails = True
    operation = world.stage()
    install.run(world.up, operation)
    world.docker.tag_fails = False
    rounds(monkeypatch, 1)
    with pytest.raises(Stop):
        cli.main(["serve"])
    assert Status(world.up.status.folder) and world.result(operation)["state"] == "done"


def test_a_refused_start_is_a_message(world, monkeypatch, capsys):
    def none():
        raise Refused("the keyring in this image cannot be read")
    monkeypatch.setattr(cli, "load_keyring", none)
    assert cli.main(["serve"]) == 1
    assert "core-updater: the keyring" in capsys.readouterr().err
