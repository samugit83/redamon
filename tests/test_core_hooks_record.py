"""The Python reader of the build record against the fixtures the TypeScript schema runs."""
import json
import os
import re
import shutil
from pathlib import Path

import pytest

from core_hooks._runtime import record, semver

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/core_build_record"
CASES = json.loads((ROOT / "webapp/src/lib/plugins/__fixtures__/semver-cases.json").read_text())
HASHES = json.loads((FIXTURES / "tree_hashes.json").read_text())


@pytest.mark.parametrize("path", sorted(FIXTURES.glob("*.valid.json")), ids=lambda p: p.name)
def test_a_valid_record_is_read_whole(path):
    data = json.loads(path.read_text())
    parsed = record.parse_record(data)
    assert [p.id for p in parsed.plugins] == [p["id"] for p in data["plugins"]]
    assert [p.source for p in parsed.plugins] == [p["source"] for p in data["plugins"]]


@pytest.mark.parametrize("path", sorted(FIXTURES.glob("*.invalid.json")), ids=lambda p: p.name)
def test_an_invalid_record_is_refused(path):
    with pytest.raises(record.RecordError):
        record.parse_record(json.loads(path.read_text()))


def test_true_is_not_version_one():
    with pytest.raises(record.RecordError):
        record.parse_record({"recordVersion": True, "edition": None, "plugins": []})


def test_the_reserved_ids_are_the_webapps():
    text = (ROOT / "webapp/src/lib/plugins/ids.ts").read_text()
    block = text[text.index("RESERVED_PLUGIN_IDS"):text.index("])")]
    assert set(re.findall(r"^\s+'([a-z-]+)',$", block, re.M)) == record.RESERVED_IDS


def test_no_record_is_no_plugin(tmp_path):
    assert record.read_record(tmp_path) == record.EMPTY
    assert record.read_record(tmp_path / "absent") == record.EMPTY


@pytest.mark.parametrize("content", [b"{", b"\xff\xfe", b"[" * 100_000, b" " * (record._MAX_RECORD_BYTES + 1)],
                         ids=["not-json", "not-utf8", "deep", "too-large"])
def test_a_damaged_record_is_an_error_and_not_an_empty_one(tmp_path, content):
    (tmp_path / record.RECORD_NAME).write_bytes(content)
    with pytest.raises(record.RecordError):
        record.read_record(tmp_path)


def test_a_linked_record_and_a_pipe_are_refused(tmp_path):
    (tmp_path / "real.json").write_text('{"recordVersion": 1, "edition": null, "plugins": []}')
    (tmp_path / record.RECORD_NAME).symlink_to("real.json")
    with pytest.raises(record.RecordError):
        record.read_record(tmp_path)
    (tmp_path / record.RECORD_NAME).unlink()
    os.mkfifo(tmp_path / record.RECORD_NAME)
    with pytest.raises(record.RecordError):
        record.read_record(tmp_path)


@pytest.mark.parametrize("name", HASHES)
def test_a_tree_hashes_as_the_writer_hashed_it(name):
    assert record.tree_sha256(FIXTURES / "trees" / name) == HASHES[name]


def _copy(tmp_path) -> Path:
    return Path(shutil.copytree(FIXTURES / "trees/nested", tmp_path / "t"))


def _changed(t):
    (t / "a.txt").write_text("A\n")


def _added(t):
    (t / "new.txt").write_text("")


def _renamed(t):
    (t / "a.txt").rename(t / "b.txt")


@pytest.mark.parametrize("change", [_changed, _added, _renamed])
def test_any_change_changes_the_hash(tmp_path, change):
    tree = _copy(tmp_path)
    assert record.tree_sha256(tree) == HASHES["nested"]
    change(tree)
    assert record.tree_sha256(tree) != HASHES["nested"]


def _link(t):
    (t / "l").symlink_to("a.txt")


def _linked_folder(t):
    (t / "l").symlink_to("docs")


def _pipe(t):
    os.mkfifo(t / "p")


def _named(name):
    def change(t):
        (t / name).write_text("")
    change.__name__ = ascii(name)
    return change


@pytest.mark.parametrize("change", [_link, _linked_folder, _pipe, *map(_named, (
    "a\nb", "a\tb", "a b", "a\\b", "caf\u00e9", "a\u00a0b"))], ids=lambda c: c.__name__)
def test_a_tree_with_anything_but_plain_files_has_no_hash(tmp_path, change):
    tree = _copy(tmp_path)
    change(tree)
    with pytest.raises(record.TreeError):
        record.tree_sha256(tree)


def test_a_route_folder_has_a_hash(tmp_path):
    (tmp_path / "webapp/api/[id]").mkdir(parents=True)
    (tmp_path / "webapp/api/[id]/route.ts").write_text("")
    assert record.tree_sha256(tmp_path)


def test_a_linked_plugin_folder_has_no_hash(tmp_path):
    (tmp_path / "x").symlink_to(FIXTURES / "trees/one")
    with pytest.raises(record.TreeError):
        record.tree_sha256(tmp_path / "x")


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c.get('version')} {c.get('range')}")
def test_semver_answers_as_the_webapp_does(case):
    if "expected" in case:
        assert semver.satisfies(case["version"], case["range"]) is case["expected"]
        return
    # A case with no answer is one malformed value.
    parse, value = (semver.parse_range, case["range"]) if "range" in case else (semver.parse_version, case["version"])
    with pytest.raises(semver.RangeSyntaxError):
        parse(value)
