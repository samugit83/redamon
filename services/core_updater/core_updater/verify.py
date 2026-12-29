"""Checks a staged package from its first byte: signature, catalog, archive, manifest, versions.

The webapp made the same checks before it staged the files. None of that is trusted here: a
webapp that was taken over is exactly what this second check is for.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

from core_hooks._runtime.semver import satisfies

from .archive import read_archive
from .caps import (ARCHIVE_MAX_BYTES, ARCHIVE_MAX_ENTRIES, ARCHIVE_MAX_UNPACKED_BYTES, CATALOG_MAX_BYTES,
                   SIGNATURE_MAX_BYTES)
from .errors import Refused
from .keys import CORE_KEYRING_NOT_SET, KEY_ID, Key, Keyring, decode_base64

SCHEMAS = Path(__file__).resolve().parent.parent / "schemas"
MANIFEST = "core-plugin.json"
# core_hooks/_runtime/record.py's rule: a name outside it has no tree hash, so it could be
# unpacked and then loaded by nobody.
_PATH = re.compile(r"[!-\[\]-~]+")
# SCHEME_RE of webapp/src/lib/plugins/schemas/listing.ts.
_SCHEME = re.compile(r"[^a-z]*([a-z][a-z0-9+.-]*):.", re.IGNORECASE)


@dataclass(frozen=True)
class Versions:
    """What the package must support."""
    redamon: str
    core_hooks: str


@dataclass(frozen=True)
class Catalog:
    plugin_id: str
    source: str
    serial: int
    #: `core`, or `dev:<key id>`.
    signer: str
    key_id: str
    releases: dict[str, dict]
    revoked: dict[str, str]


@dataclass(frozen=True)
class Package:
    catalog: Catalog
    version: str
    archive_sha256: str
    manifest: dict
    files: dict[str, bytes]


def _json(raw: bytes, what: str) -> object:
    def no_constant(_: str) -> None:
        raise ValueError("NaN and Infinity are not JSON")

    try:
        return json.loads(raw.decode("utf-8"), parse_constant=no_constant)
    except (ValueError, RecursionError):
        raise Refused(f"{what} is not valid JSON") from None


def _schema(name: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8")))


def _check_schema(name: str, data: object, what: str) -> None:
    error = next(iter(sorted(_schema(name).iter_errors(data), key=lambda e: list(map(str, e.absolute_path)))), None)
    if error is not None:
        # The path only: a message quotes the value, which can be a whole catalog.
        where = ".".join(str(p) for p in error.absolute_path) or "(root)"
        raise Refused(f"{what} does not match its schema at {where}")


def _signature(raw: bytes) -> tuple[str, bytes]:
    if len(raw) > SIGNATURE_MAX_BYTES:
        raise Refused("the catalog signature file is too large")
    data = _json(raw, "the catalog signature file")
    key_id = data.get("keyId") if isinstance(data, dict) else None
    signature = decode_base64(data.get("sig")) if isinstance(data, dict) else None
    if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id) or signature is None or len(signature) != 64:
        raise Refused("the catalog signature file is not {keyId, sig} with a 64-byte signature")
    return key_id, signature


def _signing_key(key_id: str, ring: Keyring, dev: list[Key], now: datetime) -> tuple[Key, str]:
    for key in dev:
        if key.id == key_id:
            return key, f"dev:{key.id}"
    if not ring.core:
        raise Refused(CORE_KEYRING_NOT_SET)
    for key in ring.core:
        if key.id == key_id:
            if key.not_after is not None and now >= key.not_after:
                raise Refused(f"the Core key {key_id} has ended")
            return key, "core"
    raise Refused(f"the catalog is signed with key {key_id}, which is no Core key of this RedAmon")


def verify_catalog(raw: bytes, signature: bytes, ring: Keyring, dev: list[Key], now: datetime) -> Catalog:
    if len(raw) > CATALOG_MAX_BYTES:
        raise Refused("the catalog is too large")
    key_id, sig = _signature(signature)
    key, signer = _signing_key(key_id, ring, dev, now)
    try:
        Ed25519PublicKey.from_public_bytes(key.public).verify(sig, raw)
    except InvalidSignature:
        raise Refused("the catalog signature does not match its contents") from None
    data = _json(raw, "the signed catalog")
    # The schema says that every entry is a Core plugin: a Core key signs nothing else.
    _check_schema("core-catalog", data, "the signed catalog")
    plugin = data["plugins"][0]
    releases = {r["version"]: r for r in plugin["releases"]}
    # Rules a JSON Schema cannot state (coreCatalog.ts states them beside its own schema).
    if len(releases) != len(plugin["releases"]):
        raise Refused("the catalog lists a release version twice")
    if plugin["id"] != data["pluginId"] or any(r["id"] != data["pluginId"] for r in data.get("revoked", [])):
        raise Refused("the catalog speaks of another plugin than its own")
    if data["source"].partition("/")[2] != f"redamon-dist-{data['pluginId']}":
        raise Refused("the catalog names a source that is not its plugin's repository")
    schemes = [m[1].lower() for word in plugin.get("accessHelp", "").split() if (m := _SCHEME.match(word))]
    if len(schemes) > 1 or not set(schemes) <= {"https", "mailto"}:
        raise Refused("accessHelp may hold one link, to https: or mailto:")
    return Catalog(data["pluginId"], data["source"], int(data["serial"]), signer, key_id, releases,
                   {r["version"]: r["reason"] for r in data.get("revoked", [])})


def check_owner(source: str, ring: Keyring) -> None:
    if source.partition("/")[0].lower() not in {o.lower() for o in ring.dist_owners}:
        raise Refused(f"{source} does not belong to an account RedAmon installs plugins from")


def verify_archive(raw: bytes, catalog: Catalog, version: str, versions: Versions) -> Package:
    release = catalog.releases.get(version)
    if release is None:
        raise Refused(f"the catalog lists no version {version}")
    if version in catalog.revoked:
        raise Refused(f"version {version} was revoked: {catalog.revoked[version]}")
    for field, running, what in (("coreHooks", versions.core_hooks, "plugin interface"),
                                 ("redamon", versions.redamon, "RedAmon")):
        if not satisfies(running, release[field]):
            raise Refused(f"version {version} supports {what} {release[field]}, and this is {running}")
    if len(raw) > ARCHIVE_MAX_BYTES or len(raw) != release["size"]:
        raise Refused("the archive has not the size the catalog signs")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != release["sha256"]:
        raise Refused("the archive is not the one the catalog signs")
    manifest, files = read_plugin(raw, catalog.plugin_id, release)
    return Package(catalog, version, digest, manifest, files)


def read_plugin(raw: bytes, plugin_id: str, release: dict) -> tuple[dict, dict[str, bytes]]:
    """The manifest and the files of an archive. The tool that packs a plugin asks this too, so that it
    never signs one that is refused here."""
    archive = read_archive(raw, plugin_id, ARCHIVE_MAX_UNPACKED_BYTES, ARCHIVE_MAX_ENTRIES)
    for path in (*archive.files, *archive.dirs):
        if not all(_PATH.fullmatch(part) for part in path.split("/")):
            raise Refused(f"{path!r} holds a character a plugin's file names may not have")
    return _manifest(archive.files, plugin_id, release), archive.files


def _manifest(files: dict[str, bytes], plugin_id: str, release: dict) -> dict:
    if MANIFEST not in files:
        raise Refused(f"the archive has no {MANIFEST}")
    manifest = _json(files[MANIFEST], MANIFEST)
    _check_schema("core-plugin", manifest, MANIFEST)
    signed = {"id": plugin_id, **{field: release[field] for field in ("version", "coreHooks", "redamon")}}
    for field, value in signed.items():
        if manifest[field] != value:
            raise Refused(f"{field} in {MANIFEST} is not what the catalog signs")
    folders = {"/".join(p.split("/")[:i]) for p in files for i in range(1, p.count("/") + 1)}
    services = manifest.get("services", {})
    docs = manifest.get("docs", {})
    for path in [*services.values(), manifest.get("webapp"), docs.get("path"), *manifest.get("images", [])]:
        if path is not None and path not in folders:
            raise Refused(f"{MANIFEST} names the folder {path}, which is not in the archive")
    named = [manifest.get("compose"), *manifest.get("executables", []), *manifest.get("generatorInputs", {}).values(),
             *(f"{docs['path']}/{docs[page]}.md" for page in ("home", "gettingStarted") if page in docs)]
    for path in named:
        if path is not None and path not in files:
            raise Refused(f"{MANIFEST} names the file {path}, which is not in the archive")
    return manifest
