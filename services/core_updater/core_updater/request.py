"""The one thing the webapp may ask: an operation from a fixed list on one plugin.

Every other value the updater uses comes from a file whose signature it checked.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from core_hooks._runtime.record import PLUGIN_ID, RESERVED_IDS
from core_hooks._runtime.semver import parse_version

from .caps import REQUEST_MAX_BYTES
from .errors import Refused

# `update` is an install of a plugin that is already there: the updater decides which from its
# own record, so a wrong word here changes nothing.
_FIELDS = {"install": {"op", "id", "version"}, "update": {"op", "id", "version"},
           "remove": {"op", "id", "deleteData"}}
_OPTIONAL = {"install": {"redamon"}, "update": {"redamon"}, "remove": set()}


@dataclass(frozen=True)
class Request:
    op: str
    id: str
    version: str | None = None
    #: With `remove`: whether the plugin's volumes go too. Its rows and nodes are the webapp's to delete.
    delete_data: bool = False
    #: Staged by the update of RedAmon to this version, for the images that the update builds.
    redamon: str | None = None


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key appears twice")
    return out


def parse_request(raw: bytes) -> Request:
    if len(raw) > REQUEST_MAX_BYTES:
        raise Refused("the request is too large")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        raise Refused("the request is not valid JSON") from None
    op = data.get("op") if isinstance(data, dict) else None
    fields = _FIELDS.get(op) if isinstance(op, str) else None
    if fields is None:
        raise Refused("the request asks for no operation this updater has")
    if set(data) - _OPTIONAL[op] != fields:
        raise Refused(f"a request to {op} holds exactly {', '.join(sorted(fields))}")
    if not isinstance(data["id"], str) or not PLUGIN_ID.fullmatch(data["id"]) or data["id"] in RESERVED_IDS:
        raise Refused("the request names no valid plugin id")
    if op == "remove":
        if not isinstance(data["deleteData"], bool):
            raise Refused("the request does not say whether to delete the plugin's data")
        return Request(op, data["id"], delete_data=data["deleteData"])
    try:
        parse_version(data["version"])
        if "redamon" in data:
            parse_version(data["redamon"])
    except ValueError:
        raise Refused("the request names no valid version") from None
    return Request(op, data["id"], data["version"], redamon=data.get("redamon"))
