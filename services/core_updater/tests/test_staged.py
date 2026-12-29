"""Each staged file is opened once and never followed: the webapp can write that folder at any moment."""
import os

import pytest

from core_updater import staged
from core_updater.errors import Refused

OPERATION = "0" * 31 + "a"
FILES = {"request.json": b"r", "catalog.json": b"c", "catalog.json.sig": b"s", "plugin.tar.gz": b"p"}


@pytest.fixture
def folder(tmp_path):
    path = tmp_path / OPERATION
    path.mkdir()
    for name, data in FILES.items():
        (path / name).write_bytes(data)
    return path


def read(folder):
    return staged.read_request(folder.parent, folder.name), staged.read_staged(folder.parent, folder.name)


def test_the_four_files(folder):
    assert read(folder) == (b"r", staged.Staged(b"c", b"s", b"p"))


def test_a_removal_has_only_its_request(folder):
    for name in ("catalog.json", "catalog.json.sig", "plugin.tar.gz"):
        (folder / name).unlink()
    assert staged.read_request(folder.parent, folder.name) == b"r"
    with pytest.raises(Refused, match="catalog.json cannot be opened"):
        staged.read_staged(folder.parent, folder.name)


@pytest.mark.parametrize("name", list(FILES))
def test_a_link_is_not_followed(folder, tmp_path, name):
    (tmp_path / "other").write_bytes(FILES[name])
    (folder / name).unlink()
    (folder / name).symlink_to(tmp_path / "other")
    with pytest.raises(Refused, match=name):
        read(folder)


def test_a_pipe_is_refused_and_not_waited_for(folder):
    (folder / "plugin.tar.gz").unlink()
    os.mkfifo(folder / "plugin.tar.gz")
    with pytest.raises(Refused, match="not a regular file"):
        read(folder)


def test_a_folder_in_a_files_place_and_a_missing_file(folder):
    (folder / "catalog.json").unlink()
    with pytest.raises(Refused, match="catalog.json cannot be opened"):
        read(folder)
    (folder / "catalog.json").mkdir()
    with pytest.raises(Refused, match="not a regular file"):
        read(folder)


def test_a_file_over_its_limit(folder):
    (folder / "request.json").write_bytes(b"x" * 1025)
    with pytest.raises(Refused, match="larger than 1024"):
        read(folder)


def test_a_file_that_grows_after_its_size_was_read(folder, monkeypatch):
    real = os.fstat

    def small(fd):
        with open(folder / "request.json", "ab") as f:
            f.write(b"x" * 2000)
        return real(fd)
    before = real(os.open(folder / "request.json", os.O_RDONLY))
    monkeypatch.setattr(staged.os, "fstat", lambda fd: (small(fd), before)[1])
    with pytest.raises(Refused, match="larger than 1024"):
        read(folder)


def test_each_file_is_opened_once(folder, monkeypatch):
    opened = []
    real = os.open

    def counting(path, *args, **kw):
        opened.append(str(path))
        fd = real(path, *args, **kw)
        if str(path) in FILES:
            # What a webapp that was taken over would do right after the check.
            os.replace(folder / "swap", folder / path) if (folder / "swap").exists() else None
            (folder / "swap").write_bytes(b"other")
        return fd
    monkeypatch.setattr(staged.os, "open", counting)
    _, got = read(folder)
    assert sorted(o for o in opened if o in FILES) == sorted(FILES)
    assert got.archive == b"p" or got.archive == b"other"


@pytest.mark.parametrize("operation", ["", "..", "a", "A" * 32, "0" * 31 + "/", "0" * 32 + "\n", "0" * 33])
def test_an_operation_id_is_never_a_path(tmp_path, operation):
    with pytest.raises(Refused, match="no valid id"):
        staged.read_staged(tmp_path, operation)
    with pytest.raises(Refused, match="no valid id"):
        staged.read_request(tmp_path, operation)


def test_a_linked_operation_folder(folder, tmp_path):
    link = tmp_path / ("b" * 32)
    link.symlink_to(folder)
    with pytest.raises(Refused, match="nothing is staged"):
        staged.read_staged(tmp_path, link.name)


def test_waiting_lists_what_has_its_request_oldest_first(tmp_path):
    for i, (name, at) in enumerate([("a" * 32, 30), ("b" * 32, 10), ("c" * 32, 20)]):
        (tmp_path / name).mkdir()
        if i != 2:
            (tmp_path / name / "request.json").write_text("{}")
            os.utime(tmp_path / name / "request.json", (at, at))
    (tmp_path / "notes").mkdir()
    (tmp_path / ("d" * 32)).symlink_to(tmp_path / ("a" * 32))
    assert staged.waiting(tmp_path) == ["b" * 32, "a" * 32]
    assert staged.waiting(tmp_path / "missing") == []
