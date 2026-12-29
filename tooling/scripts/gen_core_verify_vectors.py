#!/usr/bin/env python3
"""Writes tests/fixtures/core_verify_vectors/vectors.json: signed, tampered and malformed Core
packages, each with the one answer both verifiers must give.

A package is checked twice: by the webapp (webapp/src/lib/corePlugins/coreCatalog.ts) before it
is staged, and by the updater (services/core_updater/core_updater/verify.py) before it is used. The
expected answers here are written by hand, never taken from one of the two.

    python3 tooling/scripts/gen_core_verify_vectors.py [--check]

Needs `cryptography`: run it in the redamon-agent or the redamon-core-updater image. Signed with the
public fixture keys of tests/fixtures/core_keys/, which every real keyring refuses.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "tests/fixtures/core_verify_vectors/vectors.json"
KEYS = {k["use"]: k for k in json.loads((ROOT / "tests/fixtures/core_keys/fixture_keys.json").read_text())["keys"]}
SHIPPED = json.loads((ROOT / "versions/core_keys.json").read_text())
NOW = "2027-01-15T12:00:00Z"
ID = "example-core-plugin"
SOURCE = f"redamon-dist/redamon-dist-{ID}"
RUNNING = {"redamon": "8.2.0", "coreHooks": "1.0.0"}
RANGES = {"coreHooks": ">=1.0.0 <2.0.0", "redamon": ">=8.2.0 <9.0.0"}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def private(use: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(KEYS[use]["seed"]))


def throwaway(name: str) -> dict:
    """A key pair nobody trusts, the same at every run."""
    key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"vectors: {name}".encode()).digest())
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"keyId": name, "publicKey": b64(public)}


# Archives

def gzip_stored(data: bytes) -> bytes:
    """gzip without compression: the same bytes whatever zlib this Python has."""
    out = bytearray(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
    chunks = [data[i:i + 65535] for i in range(0, len(data), 65535)] or [b""]
    for i, chunk in enumerate(chunks):
        out += struct.pack("<BHH", i == len(chunks) - 1, len(chunk), len(chunk) ^ 0xFFFF) + chunk
    return bytes(out + struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF))


def entry(name: str | bytes, data: bytes = b"", *, flag: bytes = b"0", size: bytes | None = None, link: bytes = b"",
          prefix: bytes = b"", magic: bytes = b"ustar\x0000", mode: bytes = b"0000644\0", checksum: int = 0,
          pad: bool = True) -> bytes:
    raw = name if isinstance(name, bytes) else name.encode()
    header = bytearray(512)

    def put(at: int, value: bytes) -> None:
        header[at:at + len(value)] = value

    put(0, raw)
    put(100, mode)
    put(108, b"0000000\0")
    put(116, b"0000000\0")
    put(124, size if size is not None else b"%011o\0" % len(data))
    put(136, b"00000000000\0")
    put(148, b" " * 8)
    put(156, flag)
    put(157, link)
    put(257, magic)
    put(345, prefix)
    put(148, b"%06o\0 " % (sum(header) + checksum))
    return bytes(header) + data + (b"\0" * (-len(data) % 512) if pad else b"")


END = b"\0" * 1024


def tar(*entries: bytes, end: bytes = END) -> bytes:
    return gzip_stored(b"".join(entries) + end)


def package_of(files: dict[str, bytes], plugin_id: str = ID) -> bytes:
    return tar(*(entry(f"{plugin_id}/{path}", data) for path, data in files.items()))


def manifest(**change: object) -> bytes:
    data = {"id": ID, "version": "1.0.0", "displayName": "Example", **RANGES, **change}
    return json.dumps({k: v for k, v in data.items() if v is not None}).encode()


def archives() -> list[dict]:
    good = {"a.txt": b"one\n", "sub/deep/b.bin": bytes(range(256)) * 3, "empty": b""}
    cases: list[tuple[str, bytes, dict | None, list[str]]] = []

    def ok(name: str, gz: bytes, files: dict[str, bytes], dirs: list[str]) -> None:
        cases.append((name, gz, files, dirs))

    def no(name: str, gz: bytes) -> None:
        cases.append((name, gz, None, []))

    a = entry("p/a.txt", b"one\n")
    ok("files, folders they imply, an empty file", package_of(good, "p"), good, ["sub", "sub/deep"])
    ok("the top folder and an empty folder as entries", tar(entry("p/", flag=b"5"), entry("p/void/", flag=b"5"), a),
       {"a.txt": b"one\n"}, ["void"])
    ok("a folder named without its slash", tar(entry("p/void", flag=b"5"), a), {"a.txt": b"one\n"}, ["void"])
    ok("the same folder twice", tar(entry("p/void/", flag=b"5"), entry("p/void/", flag=b"5"), a), {"a.txt": b"one\n"}, ["void"])
    ok("a regular file with the old NUL type", tar(entry("p/a.txt", b"one\n", flag=b"\0")), {"a.txt": b"one\n"}, [])
    ok("a long name split into prefix and name", tar(entry("x" * 90, b"1", prefix=b"p/" + b"y" * 100)),
       {"y" * 100 + "/" + "x" * 90: b"1"}, ["y" * 100])
    ok("an executable's mode is read and not used", tar(entry("p/a.txt", b"one\n", mode=b"0004755\0")), {"a.txt": b"one\n"}, [])
    ok("one end block and nothing after it", tar(a, end=b"\0" * 512), {"a.txt": b"one\n"}, [])
    ok("much padding after the end", tar(a, end=b"\0" * 10240), {"a.txt": b"one\n"}, [])
    ok("a size with spaces around it", tar(entry("p/a.txt", b"one\n", size=b" 00000004 \0\0")), {"a.txt": b"one\n"}, [])
    ok("zero bytes after the gzip stream", tar(a) + b"\0" * 700, {"a.txt": b"one\n"}, [])
    ok("two gzip members, one after the other", gzip_stored(a) + gzip_stored(END), {"a.txt": b"one\n"}, [])
    ok("a name with a space, which the verifier refuses later", tar(entry("p/a b.txt", b"1")), {"a b.txt": b"1"}, [])

    no("nothing", b"")
    no("no gzip", a + END)
    no("a gzip stream cut short", tar(a)[:-20])
    no("a gzip stream with a wrong checksum", tar(a)[:-8] + b"\0\0\0\0" + tar(a)[-4:])
    no("bytes after the gzip stream", tar(a) + b"more")
    no("a gzip header and nothing else", tar(a)[:10])
    no("no end block", tar(a, end=b""))
    no("half a block at the end", tar(a, end=b"\0" * 100))
    no("data after the end block", tar(a, end=END + b"x"))
    no("an entry after the end block", tar(a, end=END + entry("p/late", b"1") + END))
    no("no file", tar(entry("p/", flag=b"5")))
    no("only the end", tar())
    for kind, flag in (("a hard link", b"1"), ("a symlink", b"2"), ("a character device", b"3"),
                       ("a block device", b"4"), ("a fifo", b"6"), ("a contiguous file", b"7"),
                       ("a pax header", b"x"), ("a global pax header", b"g"), ("a GNU long name", b"L"),
                       ("a GNU long link", b"K"), ("a GNU sparse file", b"S")):
        no(kind, tar(entry("p/x", flag=flag, link=b"/etc/passwd" if flag in b"12" else b""), a))
    no("a file that carries a link name", tar(entry("p/a.txt", b"1", link=b"p/b")))
    for why, name in (("an absolute path", "/p/a"), ("a climbing path", "p/../../etc/x"), ("a climbing folder name", ".."),
                      ("a dot in the path", "p/./a"), ("an empty part", "p//a"), ("a backslash", "p\\a"),
                      ("a control character", "p/a\tb"), ("a delete character", "p/a\x7f"), ("another top folder", "q/a"),
                      ("a top folder that only begins the same", "pp/a"), ("a file in the place of the top folder", "p"),
                      ("a file with a slash at its end", "p/a/")):
        no(why, tar(entry(name, b"1"), a))
    no("a name that is not UTF-8", tar(entry(b"p/\xff\xfe", b"1"), a))
    no("a NUL inside a name", tar(entry(b"p/a\0b", b"1"), a))
    no("the same file twice", tar(a, a))
    no("a file and then a folder of that name", tar(a, entry("p/a.txt/", flag=b"5")))
    no("a folder and then a file of that name", tar(entry("p/a/", flag=b"5"), entry("p/a", b"1")))
    no("a file inside a file", tar(a, entry("p/a.txt/b", b"1")))
    no("a folder with a size", tar(entry("p/d/", b"1", flag=b"5"), a))
    no("a wrong header checksum", tar(entry("p/a.txt", b"one\n", checksum=1)))
    no("the GNU magic", tar(entry("p/a.txt", b"1", magic=b"ustar  \0")))
    no("no magic", tar(entry("p/a.txt", b"1", magic=b"")))
    no("a base-256 size", tar(entry("p/a.txt", b"one\n", size=b"\x80" + b"\0" * 10 + b"\x04")))
    no("a size with a digit 8", tar(entry("p/a.txt", b"one\n", size=b"00000000008\0")))
    no("a negative size", tar(entry("p/a.txt", b"one\n", size=b"-0000000004\0")))
    no("a mode that is no number", tar(entry("p/a.txt", b"1", mode=b"rw-r--r-")))
    no("an entry longer than the data left", tar(entry("p/a.txt", b"one\n", size=b"00000100000\0")))
    return [{"name": name, "id": "p", "archive": b64(gz),
             "files": None if files is None else {p: hashlib.sha256(d).hexdigest() for p, d in files.items()},
             "dirs": sorted(dirs)} for name, gz, files, dirs in cases]


# Catalogs and packages

def release(archive: bytes, **change: object) -> dict:
    return {"version": "1.0.0", **RANGES, "sha256": hashlib.sha256(archive).hexdigest(), "size": len(archive), **change}


def catalog(releases: list[dict], plugin: dict | None = None, **change: object) -> dict:
    entry_ = {"id": ID, "displayName": "Example", "description": "A test.", "runtime": "core", "access": "public",
              "releases": releases, **(plugin or {})}
    data = {"catalogVersion": 1, "serial": 3, "source": SOURCE, "pluginId": ID, "plugins": [entry_], "revoked": [], **change}
    return {k: v for k, v in data.items() if v is not None}


def signed(raw: bytes, use: str = "core", key_id: str | None = None) -> bytes:
    return json.dumps({"keyId": key_id or KEYS[use]["keyId"], "sig": b64(private(use).sign(raw))}).encode()


def catalogs() -> list[dict]:
    archive = package_of({"core-plugin.json": manifest()})
    one = catalog([release(archive)])
    text = json.dumps(one)
    core = {"keyId": KEYS["core"]["keyId"], "publicKey": KEYS["core"]["publicKey"]}
    facts = {"keyId": core["keyId"], "pluginId": ID, "source": SOURCE, "serial": 3}
    cases = []

    def case(name: str, raw: bytes, sig: bytes, accepted: dict | None, keys: list[dict] | None = None) -> None:
        cases.append({"name": name, "catalog": b64(raw), "signature": b64(sig), "keys": [core] if keys is None else keys,
                      "accepted": accepted})

    def ok(name: str, data: dict | str, **expected: object) -> None:
        raw = (data if isinstance(data, str) else json.dumps(data)).encode()
        case(name, raw, signed(raw), {**facts, **expected})

    def no(name: str, data: dict | str | bytes) -> None:
        raw = data if isinstance(data, bytes) else (data if isinstance(data, str) else json.dumps(data)).encode()
        case(name, raw, signed(raw), None)

    raw = text.encode()
    sig = private("core").sign(raw)
    ok("a signed catalog", one)
    ok("a field this version does not know", {**one, "later": {"a": 1}})
    ok("a serial at the last safe integer", {**one, "serial": 2 ** 53 - 1}, serial=2 ** 53 - 1)
    ok("a serial written as 3.0", text.replace('"serial": 3', '"serial": 3.0'))
    ok("a serial written twice: the last counts", text.replace('"serial": 3', '"serial": 9, "serial": 3'))
    ok("one link to renew the access", catalog([release(archive)], {"access": "private", "accessHelp": "Write to mailto:owner@example.com."}))
    case("a signature without its padding", raw, json.dumps({"keyId": core["keyId"], "sig": b64(sig).rstrip("=")}).encode(), facts)
    case("a key that has not ended yet", raw, signed(raw), facts, [{**core, "notAfter": "2027-01-15T12:00:01Z"}])

    case("a key that has ended", raw, signed(raw), None, [{**core, "notAfter": NOW}])
    case("no Core key at all", raw, signed(raw), None, [])
    case("the key of the private catalogs", raw, signed(raw, "private-catalog"), None)
    case("the Core key's id on another key's signature", raw, signed(raw, "private-catalog", core["keyId"]), None)
    case("one byte changed after the signature", raw.replace(b"A test.", b"A tesT."), signed(raw), None)
    case("one space added after the signature", raw + b" ", signed(raw), None)
    case("one bit of the signature changed", raw, json.dumps({"keyId": core["keyId"], "sig": b64(bytes([sig[0] ^ 1]) + sig[1:])}).encode(), None)
    # S + L is the same point equation: a verifier that takes it lets one signature have two spellings.
    order = 2 ** 252 + 27742317777372353535851937790883648493
    high = (int.from_bytes(sig[32:], "little") + order).to_bytes(32, "little")
    case("a signature in its non-canonical form", raw, json.dumps({"keyId": core["keyId"], "sig": b64(sig[:32] + high)}).encode(), None)
    for name, value in (("too short", b64(sig[:63])), ("too long", b64(sig + b"\0")), ("with a line break", b64(sig)[:40] + "\n" + b64(sig)[40:]),
                        ("in the URL alphabet", b64(b"\xff" * 64).replace("/", "_")), ("empty", ""), ("a number", 7)):
        case(f"a signature {name}", raw, json.dumps({"keyId": core["keyId"], "sig": value}).encode(), None)
    for name, body in (("not JSON", b"sig"), ("a list", b"[]"), ("without its key id", json.dumps({"sig": b64(sig)}).encode()),
                       ("with an empty key id", json.dumps({"keyId": "", "sig": b64(sig)}).encode()),
                       ("too large", signed(raw)[:-1] + b" " * 5000 + b"}")):
        case(f"a signature file that is {name}", raw, body, None)

    no("not JSON", "{")
    no("NaN in it", text.replace('"serial": 3', '"serial": NaN'))
    no("not UTF-8", raw.replace(b"A test.", b"A \xff."))
    no("a byte order mark before it", b"\xef\xbb\xbf" + raw)
    no("a serial past the last safe integer", text.replace('"serial": 3', f'"serial": {2 ** 53}'))
    no("a serial far past it", text.replace('"serial": 3', f'"serial": {2 ** 53 + 1}'))
    no("a serial of zero", {**one, "serial": 0})
    no("a serial in quotes", {**one, "serial": "3"})
    no("no source", catalog([release(archive)], source=None))
    no("the source of another plugin", {**one, "source": "redamon-dist/redamon-dist-other"})
    no("a source that only begins like it", {**one, "source": SOURCE + "-x"})
    no("a Sandboxed plugin", catalog([release(archive)], {"runtime": "sandboxed"}))
    no("no runtime", {**one, "plugins": [{k: v for k, v in one["plugins"][0].items() if k != "runtime"}]})
    no("another plugin's entry", catalog([release(archive)], {"id": "other"}))
    no("two plugins", {**one, "plugins": one["plugins"] * 2})
    no("no plugin", {**one, "plugins": []})
    no("a version twice", catalog([release(archive), release(archive)]))
    no("another plugin revoked", {**one, "revoked": [{"id": "other", "version": "1.0.0", "reason": "No."}]})
    no("a version that is none", catalog([release(archive, version="1.0")]))
    no("a range that is none", catalog([release(archive, redamon="latest")]))
    no("no range for RedAmon", {**one, "plugins": [{**one["plugins"][0], "releases": [{k: v for k, v in release(archive).items() if k != "redamon"}]}]})
    no("a hash in capitals", catalog([release(archive, sha256=hashlib.sha256(archive).hexdigest().upper())]))
    no("a size of zero", catalog([release(archive, size=0)]))
    no("two links to renew the access", catalog([release(archive)], {"accessHelp": "https://example.com/a or mailto:owner@example.com"}))
    no("a script as the link", catalog([release(archive)], {"accessHelp": "See javascript:alert(1)"}))
    return cases


def packages() -> list[dict]:
    cases = []

    def case(name: str, files: dict[str, bytes] | bytes, accepted: bool, *, entry_: dict | None = None, version: str = "1.0.0",
             running: dict | None = None, revoked: list | None = None, served: bytes | None = None, more: list | None = None) -> None:
        archive = files if isinstance(files, bytes) else package_of(files)
        raw = json.dumps(catalog([release(archive, **(entry_ or {})), *(more or [])], revoked=revoked or [])).encode()
        cases.append({"name": name, "catalog": b64(raw), "signature": b64(signed(raw)), "archive": b64(served or archive),
                      "version": version, **RUNNING, **(running or {}),
                      "archiveSha256": hashlib.sha256(archive).hexdigest() if accepted else None})

    plain = {"core-plugin.json": manifest(), "README.md": b"# Example\n"}
    case("a package", plain, True)
    case("a package with every kind of part", {
        "core-plugin.json": manifest(services={"agent": "python/agent"}, webapp="webapp", images=["images/scanner"],
                                     compose="compose.yml", executables=["images/scanner/run.sh"],
                                     generatorInputs={"recon_settings": "settings.yaml"},
                                     docs={"path": "docs", "home": "Home", "gettingStarted": "Getting-Started"}),
        "python/agent/__init__.py": b"", "webapp/index.ts": b"", "images/scanner/Dockerfile": b"", "images/scanner/run.sh": b"",
        "compose.yml": b"", "settings.yaml": b"", "docs/Home.md": b"", "docs/Getting-Started.md": b""}, True)
    case("the first RedAmon of its range", plain, True, running={"redamon": "8.2.0"})
    case("another version of it revoked", plain, True, revoked=[{"id": ID, "version": "0.9.0", "reason": "Old."}])

    case("a version the catalog does not list", plain, False, version="1.0.1")
    case("a revoked version", plain, False, revoked=[{"id": ID, "version": "1.0.0", "reason": "A hole."}])
    case("a RedAmon before its range", plain, False, running={"redamon": "8.1.1"})
    case("a RedAmon after its range", plain, False, running={"redamon": "9.0.0"})
    case("an interface after its range", plain, False, running={"coreHooks": "2.0.0"})
    case("another archive of the same size", plain, False, served=package_of({**plain, "README.md": b"# Exampla\n"}))
    case("a size the catalog does not sign", plain, False, entry_={"size": 5})
    case("an archive nobody would unpack", tar(entry(f"{ID}/../x", b"1")), False)
    case("another plugin's folder", package_of(plain, "other"), False)
    case("no manifest", {"README.md": b"x"}, False)
    case("the manifest of a Sandboxed plugin", {"plugin.json": b"{}"}, False)
    case("a manifest that is not JSON", {"core-plugin.json": b"{"}, False)
    case("a manifest with a key nobody knows", {"core-plugin.json": manifest(later=1)}, False)
    case("the manifest of another plugin", {"core-plugin.json": manifest(id="other")}, False)
    case("the manifest of another version", {"core-plugin.json": manifest(version="1.0.1")}, False)
    case("a wider RedAmon range than the catalog signs", {"core-plugin.json": manifest(redamon=">=8.0.0 <10.0.0")}, False)
    case("another interface range than the catalog signs", {"core-plugin.json": manifest(coreHooks=">=1.0.0 <3.0.0")}, False)
    case("a service folder that is missing", {"core-plugin.json": manifest(services={"agent": "python/agent"})}, False)
    case("a service folder that is a file", {"core-plugin.json": manifest(services={"agent": "python/agent"}), "python/agent": b""}, False)
    case("a compose file that is missing", {"core-plugin.json": manifest(compose="compose.yml")}, False)
    case("a page that is missing", {"core-plugin.json": manifest(docs={"path": "docs", "home": "Home"}), "docs/Other.md": b""}, False)
    case("a file name with a space", {**plain, "a b.txt": b""}, False)
    case("a file name outside ASCII", {**plain, "café.txt": b""}, False)
    return cases


def dev_keys() -> list[dict]:
    """REDAMON_CORE_DEV_KEYS against the keys RedAmon ships: the usable ids and the exact problems."""
    a, b = throwaway("dev-a"), throwaway("dev-b")
    ends = "2027-02-01T00:00:00Z"
    good = {**a, "notAfter": ends}
    shipped = SHIPPED["core"][0]
    fixture = KEYS["core"]
    not_json = "REDAMON_CORE_DEV_KEYS is not valid JSON"
    no_end = "key dev-a needs a notAfter of the form YYYY-MM-DDTHH:MM:SSZ"
    cases = [
        ("empty", "", [], []), ("blank", "  \n", [], []),
        ("one key", [good], ["dev-a"], []),
        ("two keys", [good, {**b, "notAfter": ends}], ["dev-a", "dev-b"], []),
        ("exactly thirty days", [{**a, "notAfter": "2027-02-14T12:00:00Z"}], ["dev-a"], []),
        ("thirty days and a second", [{**a, "notAfter": "2027-02-14T12:00:01Z"}], [], ["key dev-a ends more than 30 days ahead"]),
        ("ended this second", [{**a, "notAfter": NOW}], [], ["key dev-a has ended"]),
        ("not JSON", "[", [], [not_json]),
        ("an object", good, [], ["REDAMON_CORE_DEV_KEYS must be a JSON array of {keyId, publicKey, notAfter}"]),
        ("a bad entry beside a good one", [7, good], ["dev-a"], ["entry 0 is not an object"]),
        ("a field nobody knows", [{**good, "trust": "core"}], [], ["entry 0 has an unknown field"]),
        ("no id", [{k: v for k, v in good.items() if k != "keyId"}], [], ["entry 0 has no valid keyId"]),
        ("a line break in the id", [{**good, "keyId": "dev-a\n"}], [], ["entry 0 has no valid keyId"]),
        ("a key of 31 bytes", [{**good, "publicKey": b64(b"\1" * 31)}], [], ["key dev-a is not 32 base64 bytes of an Ed25519 public key"]),
        ("no end", [a], [], [no_end]),
        ("an end without a time", [{**a, "notAfter": "2027-02-01"}], [], [no_end]),
        ("an end in another zone", [{**a, "notAfter": "2027-02-01T00:00:00+01:00"}], [], [no_end]),
        ("an end on a day that does not exist", [{**a, "notAfter": "2027-02-30T00:00:00Z"}], [], [no_end]),
        ("the same id twice", [good, {**b, "keyId": "dev-a", "notAfter": ends}], ["dev-a"], ["key dev-a is listed twice; the first is used"]),
        ("the shipped Core key under another id", [{**good, "publicKey": shipped["publicKey"]}], [], ["key dev-a is a Core key or has its id"]),
        ("another key under the Core key's id", [{**good, "keyId": shipped["keyId"]}], [], [f"key {shipped['keyId']} is a Core key or has its id"]),
        ("the fixture key", [{**good, "keyId": fixture["keyId"], "publicKey": fixture["publicKey"]}], [], [f"key {fixture['keyId']} is a test fixture key"]),
        ("the fixture key under another id", [{**good, "publicKey": fixture["publicKey"]}], [], ["key dev-a is a test fixture key"]),
    ]
    return [{"name": n, "value": v if isinstance(v, str) else json.dumps(v), "keys": k, "problems": p} for n, v, k, p in cases]


def render() -> str:
    data = {
        "comment": "Written by tooling/scripts/gen_core_verify_vectors.py. Do not edit by hand.",
        "now": NOW,
        "archives": archives(),
        "catalogs": catalogs(),
        "packages": packages(),
        "devKeys": dev_keys(),
    }
    return json.dumps(data, indent=1, ensure_ascii=True) + "\n"


def main(argv: list[str]) -> int:
    text = render()
    if "--check" in argv:
        if not OUT.is_file() or OUT.read_text() != text:
            print(f"{OUT.relative_to(ROOT)} is stale: run {Path(__file__).name}", file=sys.stderr)
            return 1
        print("the Core verify vectors are current")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
