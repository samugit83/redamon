"""
Injection field ranking on TypeSafe Jev (injection point scan, helper 1)
=======================================================================
The scan tests a limited number of fields per host and sends a limited number of
requests. Fields our own rules recognise go first; the others fill what is left in
a plain order. This hook asks Jev one noul per field without a hint: does its value
likely reach an interpreter on the server?

ROLLOUT is ACT: each answered field gets `jev_rank` (the noul), and the answered
fields fill the free places by falling score, the unanswered ones after them in the
built-in order (scanner.rank). A field with a hint is never moved, none is added or
dropped, and with Jev off, out of credit or down the order is the built-in one. The
score is not written to the graph: it says nothing about what a test found.

It is asked only when the answer can matter: when the limits leave free places after
the hinted fields, and fewer than there are fields to fill them.

Items are small, so one request carries many. The name and the path are target text,
sent as state data only and named by index. Never a value. Log lines carry counts.

Gated by AI_IN_PIPELINE, INJECTION_POINT_SCAN_ENABLED and INJECTION_POINT_SCAN_JEV_RANK
at the call inside run_injection_point_scan, so a partial run inherits it.
"""

import itertools
import os
import re
from typing import List, Optional
from urllib.parse import unquote

from recon.helpers.ai_planner.jev_shadow import ACT, ShadowRecorder, jev_model, jev_post
from recon.injection_points.collect import MAX_NAME, OBSERVED, route_shape

ROLLOUT = ACT

HOOK = "injection_field_rank"
_TAG = "InjectionRank-Jev"

MAX_FIELDS_PER_SCAN = 400
MAX_PATH_CHARS = 200
MAX_NAME_CHARS = MAX_NAME
TIMEOUT = 30

#: What one field costs on average, for the limit of the whole run (value and name, value only).
REQUESTS_PER_FIELD = 14
REQUESTS_PER_FIELD_NO_NAMES = 7

#: Literals: test_jev_item_contract holds them equal to the agent's request model.
FIELD_TYPES = ("string", "integer", "number", "boolean", "email", "url", "path", "datetime", "array",
               "object", "other")
CATEGORIES = ("id_params", "file_params", "search_params", "auth_params", "redirect_params",
              "command_params", "other")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
POSITIONS = ("query", "body")

_EMAIL = re.compile(r"[^\s/@]+@[^\s/@]+\.[A-Za-z]{2,}")
#: A one-time link or a key in a path: long, and letters mixed with digits.
_TOKEN_SEGMENT = re.compile(r"(?=[^/]*\d)(?=[^/]*[A-Za-z])[A-Za-z0-9_\-+=.~%]{20,}")
_SHORT_KEY = re.compile(r"[A-Za-z]*\d+[A-Za-z]+\d[A-Za-z0-9]*")


def _is_key(segment: str) -> bool:
    text = unquote(segment)
    if _TOKEN_SEGMENT.fullmatch(segment) or _EMAIL.search(text):
        return True
    if 12 <= len(text) < 20 and _SHORT_KEY.fullmatch(text):
        return True
    # Letters only: random ones change case all the time, `getCustomerOrderHistory` once per word.
    letters = re.sub(r"[_\-+=.~]", "", text)
    if len(letters) < 20 or not letters.isalpha():
        return False
    one_case = letters == text and (text.islower() or text.isupper())
    return len(re.findall(r"[a-z][A-Z]", letters)) * 5 > len(letters) or (one_case and len(text) >= 24)


def shown_path(path: str) -> str:
    """The path's shape, without the ids, e-mails and one-time keys that stand in it."""
    # `/list;jsessionid=9F8E`: a Java server writes the visitor's session into its links.
    segments = route_shape("/".join(s.split(";")[0] for s in str(path or "/").split("/"))).split("/")
    shown = ["{}" if _is_key(s) else s for s in segments]
    return "/".join(shown)[:MAX_PATH_CHARS] or "/"


def shown_name(name: str) -> str:
    return _EMAIL.sub("{}", str(name or ""))[:MAX_NAME_CHARS] or "{}"


def closed(value, allowed: tuple, default: str) -> str:
    return value if value in allowed else default


def field_item(target, field) -> dict:
    """What both rankings show of a field: names, shapes and closed words, never a value."""
    return {
        "name": shown_name(field.name),
        "path": shown_path(target.path),
        "method": closed(str(target.method or "").upper(), METHODS, "GET"),
        "position": closed(field.position, POSITIONS, "query"),
        "type": closed(field.type, FIELD_TYPES, "other"),
        "hidden": bool(field.hidden),
        "from_form": bool(target.is_form),
    }


def _item(target, field) -> dict:
    return {**field_item(target, field),
            "category": closed(field.category, CATEGORIES, "other"),
            "required": bool(field.required),
            "declared_only": bool(target.declared_only)}


def cache_key(item: dict) -> tuple:
    return tuple(item[k] for k in sorted(item))


def validate_scores(data, n: int) -> Optional[List[float]]:
    """The noul per item, or None when the answer is anything else."""
    if not isinstance(data, dict) or not isinstance(data.get("scores"), list) or len(data["scores"]) != n:
        return None
    for score in data["scores"]:
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
            return None
    return [float(score) for score in data["scores"]]


def jev_field_rank_enabled(settings: dict) -> bool:
    """Nothing upstream folds this flag into AI_IN_PIPELINE."""
    return bool(settings.get("AI_IN_PIPELINE") and settings.get("INJECTION_POINT_SCAN_ENABLED")
                and settings.get("INJECTION_POINT_SCAN_JEV_RANK"))


def hosts_to_ask(hosts: list, per_host: int, places: int) -> list:
    """The hosts where a limit decides between fields without a hint. `hosts` is
    (number of fields with a hint, [(target, field)] without one) per host; `places`
    is how many fields the request total pays for."""
    free = [max(0, per_host - hinted) for hinted, _ in hosts]
    wanted = sum(min(room, len(fields)) for room, (_, fields) in zip(free, hosts))
    left = places - sum(min(hinted, per_host) for hinted, _ in hosts)
    if 0 < left < wanted:
        return [h for h in hosts if h[1]]
    return [h for room, h in zip(free, hosts) if 0 < room < len(h[1])]


def run_for_fields(hosts: list, per_host: int, places: int, settings: dict,
                   recon_data: Optional[dict]) -> int:
    """Ask Jev about the fields without a hint, each host's list in the built-in order
    and the hosts in turns. Sets `jev_rank` on the answered fields and returns how many
    there are. Never raises."""
    if not jev_field_rank_enabled(settings) or not any(fields for _, fields in hosts):
        return 0
    recorder = None
    try:
        asked_hosts = hosts_to_ask(hosts, per_host, places)
        if not asked_hosts:
            print(f"[-][{_TAG}] not needed: the limits cut no field without a hint")
            return 0
        recorder = ShadowRecorder(HOOK, rollout=ROLLOUT)
        turns = [pair for turn in itertools.zip_longest(*(fields for _, fields in asked_hosts))
                 for pair in turn if pair is not None]
        asked = turns[:MAX_FIELDS_PER_SCAN]
        unique: dict = {}
        for i, (target, field) in enumerate(asked):
            unique.setdefault(cache_key(_item(target, field)), []).append(i)
        items = [_item(*asked[places_of[0]]) for places_of in unique.values()]
        print(f"[*][{_TAG}] {len(turns)} fields without a hint, {len(items)} distinct asked")
        data = jev_post("injection-field-rank", {"fields": items,
                                                 "user_id": os.environ.get("USER_ID", ""),
                                                 "project_id": os.environ.get("PROJECT_ID", "")},
                        _TAG, TIMEOUT)
        scores = validate_scores(data, len(items)) if data is not None else None
        if scores is None:
            if data is not None:
                print(f"[!][{_TAG}] Agent answer failed validation - using the fallback.")
            recorder.fallback()
            return 0
        recorder.model = jev_model(data)
        for places_of, score in zip(unique.values(), scores):
            for i in places_of:
                target, field = asked[i]
                recorder.decision(f"field_{i}", "likely" if score >= 0.5 else "unlikely", round(score * 100),
                                  "likely" if field.value_from == OBSERVED else "unlikely",
                                  name=field.name, path=target.path)
                if ROLLOUT == ACT:
                    field.jev_rank = score
        print(f"[+][{_TAG}] {len(scores)} distinct fields ranked")
        return len(asked)
    except Exception as e:  # noqa: BLE001 - a ranking is never worth breaking the scan
        print(f"[!][{_TAG}] Pass failed ({type(e).__name__}) - the built-in order stands.")
        for _, fields in hosts:
            for _, field in fields:
                field.jev_rank = None
        if recorder is not None:
            recorder.fallback()
        return 0
    finally:
        if recorder is not None:
            recorder.finish(recon_data)
