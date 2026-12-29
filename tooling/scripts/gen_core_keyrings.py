#!/usr/bin/env python3
"""Write both Core keyrings from their one source, versions/core_keys.json.

    python3 tooling/scripts/gen_core_keyrings.py            write both files
    python3 tooling/scripts/gen_core_keyrings.py --check    change nothing; exit 1 if one is stale

The webapp and the core-updater each verify a Core plugin's signature. Two keyrings edited by
hand could disagree, and the weaker one would decide. An empty `core` list is a valid state:
every real Core plugin is then refused with "Core keyring not set". A placeholder key is not:
whoever knows its private half would own every installation.

Standard library only: the host's python3 runs it and the agent image's tests import it.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path("versions/core_keys.json")
WEBAPP = Path("webapp/src/lib/corePlugins/coreKeyring.ts")
UPDATER = Path("services/core_updater/core_keys.json")

_KEY_ID = re.compile(r"[0-9a-f]{16}")
_INSTANT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


class KeySourceError(ValueError):
    pass


def _check_key(entry: object, fixture_ids: list[str]) -> dict:
    if not isinstance(entry, dict) or not {"keyId", "publicKey"} <= set(entry) <= {"keyId", "publicKey", "notAfter"}:
        raise KeySourceError("a core key is {keyId, publicKey, notAfter?}")
    key_id, public = entry["keyId"], entry["publicKey"]
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise KeySourceError("a core keyId is 16 lower-case hex characters")
    if key_id in fixture_ids:
        raise KeySourceError(f"{key_id} is a test fixture key; its private half is public")
    try:
        raw = base64.b64decode(public, validate=True)
    except (TypeError, ValueError, binascii.Error):
        raise KeySourceError(f"{key_id}: publicKey is not base64") from None
    if len(raw) != 32 or base64.b64encode(raw).decode() != public:
        raise KeySourceError(f"{key_id}: publicKey is not 32 bytes in canonical base64")
    if hashlib.sha256(raw).hexdigest()[:16] != key_id:
        raise KeySourceError(f"{key_id} is not the id of its publicKey")
    if "notAfter" in entry:
        not_after = entry["notAfter"]
        if not isinstance(not_after, str) or not _INSTANT.fullmatch(not_after):
            raise KeySourceError(f"{key_id}: notAfter is not YYYY-MM-DDTHH:MM:SSZ")
        try:
            datetime.strptime(not_after, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            raise KeySourceError(f"{key_id}: notAfter is not a real date") from None
    return {k: entry[k] for k in ("keyId", "publicKey", "notAfter") if k in entry}


def load(root: Path = ROOT) -> dict:
    data = json.loads((root / SOURCE).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"core", "fixtureKeyIds"}:
        raise KeySourceError(f"{SOURCE} holds exactly core and fixtureKeyIds")
    fixtures = data["fixtureKeyIds"]
    if not isinstance(fixtures, list) or not fixtures or not all(isinstance(f, str) and _KEY_ID.fullmatch(f) for f in fixtures):
        raise KeySourceError("fixtureKeyIds is a non-empty list of key ids")
    if not isinstance(data["core"], list):
        raise KeySourceError("core is a list")
    core = [_check_key(e, fixtures) for e in data["core"]]
    if len({k["keyId"] for k in core}) != len(core):
        raise KeySourceError("a core key is listed twice")
    return {"core": core, "fixtureKeyIds": fixtures}


def render_webapp(keys: dict) -> str:
    rows = "".join(
        "  { " + ", ".join(f"{k}: {json.dumps(v)}" for k, v in {**key, "trust": "core"}.items()) + " },\n"
        for key in keys["core"]
    )
    core = f"[\n{rows}]" if rows else "[]"
    fixtures = "".join(f"  {json.dumps(f)},\n" for f in keys["fixtureKeyIds"])
    return (
        f"// Generated from {SOURCE} by tooling/scripts/gen_core_keyrings.py. Do not edit by hand.\n"
        "import type { TrustedKey } from '@/lib/plugins/keyring'\n\n"
        "/** The keys that sign a Core plugin's catalog. While it is empty, every Core plugin is refused. */\n"
        f"export const CORE_KEYS: readonly TrustedKey[] = {core}\n\n"
        "/** Test keys whose private halves are public: refused by every production key source. */\n"
        f"export const FIXTURE_KEY_IDS: readonly string[] = [\n{fixtures}]\n\n"
        "export const CORE_KEYRING_NOT_SET = 'Core keyring not set'\n"
    )


def render_updater(keys: dict) -> str:
    return json.dumps(keys, indent=2) + "\n"


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description="Write both Core keyrings from versions/core_keys.json.")
    parser.add_argument("--check", action="store_true", help="change nothing; exit 1 if a file is stale")
    args = parser.parse_args(argv)
    try:
        keys = load(root)
    except (OSError, ValueError) as e:
        print(f"gen_core_keyrings: {e}", file=sys.stderr)
        return 2
    stale = []
    for path, text in ((WEBAPP, render_webapp(keys)), (UPDATER, render_updater(keys))):
        target = root / path
        if target.is_file() and target.read_text(encoding="utf-8") == text:
            continue
        stale.append(str(path))
        if not args.check:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
    if args.check and stale:
        print(f"stale: {', '.join(stale)} (run python3 tooling/scripts/gen_core_keyrings.py)", file=sys.stderr)
        return 1
    print("wrote " + ", ".join(stale) if stale else "both Core keyrings are current")
    return 0


if __name__ == "__main__":
    sys.exit(main())
