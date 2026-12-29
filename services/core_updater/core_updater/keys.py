"""The keys this updater trusts: its own Core keyring, and a maintainer's development keys.

The keyring is in the image (core_keys.json, generated from versions/core_keys.json). Nothing
the webapp says can add to it.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

KEYS_FILE = Path(__file__).resolve().parent.parent / "core_keys.json"
DEV_KEY_MAX = timedelta(days=30)
CORE_KEYRING_NOT_SET = "Core keyring not set"

KEY_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_INSTANT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", re.ASCII)


@dataclass(frozen=True)
class Key:
    id: str
    public: bytes
    not_after: datetime | None = None


@dataclass(frozen=True)
class Keyring:
    core: tuple[Key, ...]
    fixture_ids: frozenset[str]
    #: Keys RedAmon ships for something else: never to be trusted as a development key.
    other: tuple[Key, ...]
    dist_owners: tuple[str, ...]


def decode_base64(text: object) -> bytes | None:
    """Reads what Node's Buffer.from(text, 'base64') reads: the padding is optional."""
    if not isinstance(text, str) or not _BASE64.fullmatch(text):
        return None
    bare = text.rstrip("=")
    try:
        return base64.b64decode(bare + "=" * (-len(bare) % 4), validate=True)
    except binascii.Error:
        return None


def _public(text: object) -> bytes | None:
    raw = decode_base64(text)
    return raw if raw is not None and len(raw) == 32 else None


def _instant(value: object) -> datetime | None:
    if not isinstance(value, str) or not _INSTANT.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def load_keyring(path: Path = KEYS_FILE) -> Keyring:
    data = json.loads(path.read_text(encoding="utf-8"))

    def keys(entries: list[dict]) -> tuple[Key, ...]:
        return tuple(Key(e["keyId"], _public(e["publicKey"]), _instant(e.get("notAfter"))) for e in entries)

    return Keyring(keys(data["core"]), frozenset(data["fixtureKeyIds"]), keys(data["otherKeys"]),
                   tuple(data["distOwners"]))


def _reserved(key_id: str, public: bytes, ring: Keyring) -> str | None:
    def same(keys: Iterable[Key]) -> bool:
        return any(k.id == key_id or k.public == public for k in keys)

    if same(ring.other):
        return "is one of RedAmon's other keys or has its id"
    if same(ring.core):
        return "is a Core key or has its id"
    if {key_id, hashlib.sha256(public).hexdigest()[:16]} & ring.fixture_ids:
        return "is a test fixture key"
    return None


def _dev_key(entry: object, index: int, ring: Keyring, now: datetime) -> Key | str:
    if not isinstance(entry, dict):
        return f"entry {index} is not an object"
    if set(entry) - {"keyId", "publicKey", "notAfter"}:
        return f"entry {index} has an unknown field"
    key_id = entry.get("keyId")
    if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id):
        return f"entry {index} has no valid keyId"
    public = _public(entry.get("publicKey"))
    if public is None:
        return f"key {key_id} is not 32 base64 bytes of an Ed25519 public key"
    reserved = _reserved(key_id, public, ring)
    if reserved:
        return f"key {key_id} {reserved}"
    ends = _instant(entry.get("notAfter"))
    if ends is None:
        return f"key {key_id} needs a notAfter of the form YYYY-MM-DDTHH:MM:SSZ"
    if ends <= now:
        return f"key {key_id} has ended"
    if ends - now > DEV_KEY_MAX:
        return f"key {key_id} ends more than {DEV_KEY_MAX.days} days ahead"
    return Key(key_id, public, ends)


def dev_keys(raw: str, ring: Keyring, now: datetime) -> tuple[list[Key], list[str]]:
    """REDAMON_CORE_DEV_KEYS: the usable keys, and one line per refused entry, which never shows
    a value. The twin of webapp/src/lib/corePlugins/devKeys.ts."""
    if not raw.strip():
        return [], []
    try:
        entries = json.loads(raw)
    except (ValueError, RecursionError):
        return [], ["REDAMON_CORE_DEV_KEYS is not valid JSON"]
    if not isinstance(entries, list):
        return [], ["REDAMON_CORE_DEV_KEYS must be a JSON array of {keyId, publicKey, notAfter}"]
    keys: list[Key] = []
    problems = []
    for index, entry in enumerate(entries):
        read = _dev_key(entry, index, ring, now)
        if isinstance(read, str):
            problems.append(read)
        elif any(k.id == read.id for k in keys):
            problems.append(f"key {read.id} is listed twice; the first is used")
        else:
            keys.append(read)
    return keys, problems
