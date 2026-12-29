"""The two Core keyrings come from one source, and no test or malformed key can enter it."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("gen_core_keyrings", ROOT / "tooling/scripts/gen_core_keyrings.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

FIXTURES = json.loads((ROOT / "tests/fixtures/core_keys/fixture_keys.json").read_text())["keys"]


def _key(fill: int = 1, **over) -> dict:
    raw = bytes([fill]) * 32
    return {"keyId": hashlib.sha256(raw).hexdigest()[:16], "publicKey": base64.b64encode(raw).decode(), **over}


def _tree(tmp_path: Path, core: list, fixtures: list | None = None, owners: object = ("redamon-dist",)) -> Path:
    (tmp_path / "versions").mkdir()
    ids = [k["keyId"] for k in FIXTURES] if fixtures is None else fixtures
    (tmp_path / gen.SOURCE).write_text(json.dumps({"core": core, "fixtureKeyIds": ids, "distOwners": owners}))
    (tmp_path / gen.SANDBOXED).parent.mkdir(parents=True)
    (tmp_path / gen.SANDBOXED).write_text((ROOT / gen.SANDBOXED).read_text())
    return tmp_path


def test_the_committed_keyrings_are_current():
    assert gen.main(["--check"]) == 0


def test_the_updater_reads_the_same_keys_as_the_webapp():
    updater = json.loads((ROOT / gen.UPDATER).read_text())
    other = updater.pop("otherKeys")
    assert updater == gen.load()
    keyring = (ROOT / gen.SANDBOXED).read_text()
    assert len(other) == 2 and all(f"keyId: '{k['keyId']}', publicKey: '{k['publicKey']}'" in keyring for k in other)
    webapp = (ROOT / gen.WEBAPP).read_text()
    for key_id in [k["keyId"] for k in updater["core"]] + updater["fixtureKeyIds"]:
        assert f'"{key_id}"' in webapp


def test_a_sandboxed_key_written_in_another_style_stops_the_generator(tmp_path):
    root = _tree(tmp_path, [])
    keyring = root / gen.SANDBOXED
    keyring.write_text(keyring.read_text() + "\nconst x = { trust: 'sandboxed', keyId: 'a', publicKey: 'b' }\n")
    assert gen.main([], root) == 2


def test_the_refused_ids_are_the_fixture_keys():
    assert gen.load()["fixtureKeyIds"] == [k["keyId"] for k in FIXTURES]


def test_a_real_key_reaches_both_files_and_a_stale_file_fails_the_check(tmp_path):
    key = _key(notAfter="2028-01-01T00:00:00Z")
    root = _tree(tmp_path, [key])
    assert gen.main(["--check"], root) == 1
    assert not (root / gen.WEBAPP).exists()
    assert gen.main([], root) == 0
    assert gen.main(["--check"], root) == 0
    assert json.loads((root / gen.UPDATER).read_text())["core"] == [key]
    text = (root / gen.WEBAPP).read_text()
    assert key["publicKey"] in text and '"2028-01-01T00:00:00Z"' in text and 'trust: "core"' in text


@pytest.mark.parametrize("entry", [
    {k: FIXTURES[0][k] for k in ("keyId", "publicKey")},
    _key(keyId="0" * 16),
    _key(publicKey="not base64"),
    _key(publicKey=base64.b64encode(b"x" * 16).decode()),
    _key(notAfter="2028-02-31T00:00:00Z"),
    _key(notAfter="next year"),
    _key(privateKey="x"),
    {"keyId": _key()["keyId"]},
    "a string",
], ids=["fixture", "wrong-id", "not-base64", "short", "no-such-day", "not-a-date", "extra-field", "no-key", "not-an-object"])
def test_a_bad_key_is_refused_and_nothing_is_written(tmp_path, entry):
    root = _tree(tmp_path, [entry])
    assert gen.main([], root) == 2
    assert not (root / gen.WEBAPP).exists() and not (root / gen.UPDATER).exists()


def test_a_key_listed_twice_and_an_empty_refused_list_are_errors(tmp_path):
    with pytest.raises(gen.KeySourceError):
        gen.load(_tree(tmp_path, [_key(), _key()]))
    (tmp_path / "b").mkdir()
    with pytest.raises(gen.KeySourceError):
        gen.load(_tree(tmp_path / "b", [], fixtures=[]))


def test_the_dist_owners_reach_both_files(tmp_path):
    assert gen.load()["distOwners"] == ["redamon-dist"]
    root = _tree(tmp_path, [], owners=["one", "Two-2"])
    assert gen.main([], root) == 0
    assert json.loads((root / gen.UPDATER).read_text())["distOwners"] == ["one", "Two-2"]
    assert 'DIST_OWNERS: readonly string[] = ["one", "Two-2"]' in (root / gen.WEBAPP).read_text()


@pytest.mark.parametrize("owners", [
    [], "redamon-dist", ["a/b"], ["-a"], ["a-"], ["a--b"], ["a" * 40], ["a", "A"], [1], ["*"], ["a\n"],
], ids=["empty", "a-string", "slash", "leading-dash", "trailing-dash", "two-dashes", "too-long", "twice", "number", "wildcard", "newline"])
def test_a_bad_owner_list_is_refused_and_nothing_is_written(tmp_path, owners):
    root = _tree(tmp_path, [_key()], owners=owners)
    assert gen.main([], root) == 2
    assert not (root / gen.WEBAPP).exists() and not (root / gen.UPDATER).exists()
