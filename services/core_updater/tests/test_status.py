import json
import os
import threading
import time

import pytest

from core_updater import status as status_module
from core_updater.files import write_atomic
from core_updater.status import Status

OPERATION = "a" * 32


@pytest.fixture
def status(tmp_path):
    return Status(tmp_path)


def read(status, operation=OPERATION):
    return json.loads((status.operations / f"{operation}.json").read_text())


def test_an_operation_from_its_start_to_its_end(status):
    progress = status.begin(OPERATION)
    assert read(status)["state"] == "running" and read(status)["step"] == "checking"
    progress.about(id="example", version="1.0.0")
    progress.step("building")
    assert {k: read(status)[k] for k in ("id", "step", "operation")} == {
        "id": "example", "step": "building", "operation": OPERATION}
    progress.done()
    assert read(status)["state"] == "done" and read(status)["finishedAt"]


def test_a_failure_says_why(status):
    status.begin(OPERATION).failed("because", "downgrade")
    got = read(status)
    assert (got["state"], got["reason"], got["code"]) == ("failed", "because", "downgrade")


def test_a_reason_the_webapp_can_read_and_a_log_can_print(status, capsys):
    status.begin(OPERATION).failed("signed with \ud800\n[core-updater] done\x1b[2J " + "x" * 5000)
    reason = read(status)["reason"]
    assert len(reason) <= 1000 and reason.startswith("signed with ? [core-updater] done[2J xxx")
    assert len(capsys.readouterr().out.splitlines()) == 1
    # The webapp's limit counts UTF-16 units.
    status.begin(OPERATION).failed("\U0001f600" * 5000)
    assert len(read(status)["reason"].encode("utf-16-le")) // 2 <= 1000


def test_one_picked_up_again_keeps_what_was_known(status):
    status.begin(OPERATION).about(id="example", startedAt="2026-01-01T00:00:00Z")
    status.begin(OPERATION).done()
    assert (read(status)["id"], read(status)["startedAt"]) == ("example", "2026-01-01T00:00:00Z")
    (status.operations / f"{OPERATION}.json").write_text("{half")
    status.begin(OPERATION).done()
    assert read(status)["state"] == "done"


def test_it_says_that_it_is_still_at_work_while_one_command_runs(status, monkeypatch):
    monkeypatch.setattr(status_module, "_BEAT_SECONDS", 0.01)
    times = iter(f"2026-01-01T00:{i // 60:02}:{i % 60:02}Z" for i in range(3600))
    monkeypatch.setattr(status_module, "now", lambda: next(times))
    progress = status.begin(OPERATION)
    progress.step("building agent")
    first = read(status)["updatedAt"]
    with progress.beating():
        deadline = time.monotonic() + 5
        while read(status)["updatedAt"] == first and time.monotonic() < deadline:
            time.sleep(0.01)
    assert read(status)["updatedAt"] > first
    assert (read(status)["state"], read(status)["step"]) == ("running", "building agent")


@pytest.mark.parametrize("fails", [False, True])
def test_no_beat_follows_the_result(status, monkeypatch, fails):
    monkeypatch.setattr(status_module, "_BEAT_SECONDS", 0.001)
    progress = status.begin(OPERATION)
    before = threading.active_count()
    try:
        with progress.beating():
            time.sleep(0.02)
            if fails:
                raise RuntimeError("the build broke")
    except RuntimeError as e:
        progress.failed(str(e))
    else:
        progress.done()
    assert threading.active_count() == before
    result = read(status)
    time.sleep(0.02)
    assert read(status) == result and result["state"] == ("failed" if fails else "done")


def test_old_ones_are_removed_and_nothing_else_is(status):
    for i in range(30):
        status.begin(f"{i:032x}")
        os.utime(status.operations / f"{i:032x}.json", (i, i))
    (status.operations / "notes.txt").write_text("")
    status.begin(OPERATION)
    left = sorted(p.name for p in status.operations.iterdir())
    assert "notes.txt" in left and f"{29:032x}.json" in left and f"{5:032x}.json" not in left
    assert len(left) == 22


def test_the_sign_of_life(status):
    status.alive(redamon="8.2.0")
    got = json.loads((status.folder / "updater.json").read_text())
    assert got["redamon"] == "8.2.0" and got["aliveAt"].endswith("Z")


def test_a_write_that_fails_leaves_the_old_file(tmp_path, monkeypatch):
    path = tmp_path / "f"
    write_atomic(path, b"old", 0o600)
    assert path.stat().st_mode & 0o777 == 0o600

    def full(*_):
        raise OSError("no space left")
    monkeypatch.setattr(os, "replace", full)
    with pytest.raises(OSError):
        write_atomic(path, b"new")
    assert path.read_bytes() == b"old" and [p.name for p in tmp_path.iterdir()] == ["f"]
