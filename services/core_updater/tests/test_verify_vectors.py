"""The updater gives the answer tests/fixtures/core_verify_vectors/ expects on every signed, tampered
and malformed package. The webapp runs the same file (coreVerify.parity.test.ts)."""
import base64
import hashlib
import json
from datetime import datetime, timezone

import pytest

from core_updater.archive import ArchiveError, read_archive
from core_updater.errors import Refused
from core_updater.keys import Key, Keyring, decode_base64, dev_keys, load_keyring
from core_updater.verify import Versions, verify_archive, verify_catalog

from .support import REPO, vectors

DATA = json.loads((REPO / "tests/fixtures/core_verify_vectors/vectors.json").read_text())
NOW = datetime.strptime(DATA["now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
FIXTURE = vectors.KEYS["core"]


def cases(kind):
    return pytest.mark.parametrize("case", DATA[kind], ids=[c["name"] for c in DATA[kind]])


def ring(keys):
    def key(k):
        ends = k.get("notAfter")
        return Key(k["keyId"], decode_base64(k["publicKey"]),
                   datetime.strptime(ends, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if ends else None)
    return Keyring(tuple(map(key, keys)), frozenset(), (), ("redamon-dist",))


def raw(text):
    return base64.b64decode(text)


@cases("archives")
def test_an_archive(case):
    if case["files"] is None:
        with pytest.raises(ArchiveError):
            read_archive(raw(case["archive"]), case["id"], 1_000_000, 2000)
        return
    got = read_archive(raw(case["archive"]), case["id"], 1_000_000, 2000)
    assert {p: hashlib.sha256(d).hexdigest() for p, d in got.files.items()} == case["files"]
    assert sorted(got.dirs) == case["dirs"]


@cases("catalogs")
def test_a_catalog(case):
    def verify():
        return verify_catalog(raw(case["catalog"]), raw(case["signature"]), ring(case["keys"]), [], NOW)
    if case["accepted"] is None:
        with pytest.raises(Refused):
            verify()
        return
    got = verify()
    assert got.signer == "core"
    assert {"keyId": got.key_id, "pluginId": got.plugin_id, "source": got.source, "serial": got.serial} == case["accepted"]


@cases("packages")
def test_a_package(case):
    catalog = verify_catalog(raw(case["catalog"]), raw(case["signature"]), ring([FIXTURE]), [], NOW)

    def verify():
        return verify_archive(raw(case["archive"]), catalog, case["version"], Versions(case["redamon"], case["coreHooks"]))
    if case["archiveSha256"] is None:
        with pytest.raises(Refused):
            verify()
        return
    got = verify()
    assert (got.archive_sha256, got.manifest["id"], got.manifest["version"]) == (
        case["archiveSha256"], catalog.plugin_id, case["version"])


@cases("devKeys")
def test_the_development_keys(case):
    shipped = load_keyring(REPO / "services/core_updater/core_keys.json")
    keys, problems = dev_keys(case["value"], shipped, NOW)
    assert ([k.id for k in keys], problems) == (case["keys"], case["problems"])


def test_the_file_is_the_generators():
    assert vectors.main(["--check"]) == 0


def test_an_archive_stops_at_its_caps():
    bomb = vectors.tar(vectors.entry("p/zeros", b"\0" * 300_000))
    with pytest.raises(ArchiveError, match="larger than 100000 bytes"):
        read_archive(bomb, "p", 100_000, 10)
    with pytest.raises(ArchiveError, match="more than 3 entries"):
        read_archive(vectors.package_of({str(i): b"" for i in range(4)}, "p"), "p", 1_000_000, 3)
    # One deep file makes every folder above it.
    with pytest.raises(ArchiveError, match="more than 3 files and folders"):
        read_archive(vectors.package_of({"a/b/c/d": b""}, "p"), "p", 1_000_000, 3)
