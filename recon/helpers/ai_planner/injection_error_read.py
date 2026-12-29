"""
Reading unclear errors with TypeSafe Jev (injection point scan, helper 2)
========================================================================
Sometimes a quote or a bracket breaks a page and no message we know explains it: the
field is stored as `unexplained_break`, which is not a lead, because safe pages do
this too. This hook asks Jev what the page's own words look like: a failed query, a
template, a directory lookup, a normal refusal, a firewall.

ROLLOUT is ACT: the answer is a note on the field (`injection_jev_error`, its
confidence and `injection_jev_source`), and the agent opens those breaks in that
order after the leads. It stays a note: a `database_error` at 100 creates no finding
and changes no result.

What crosses: up to MAX_TEXT_CHARS of the lines the page added, with every value of
the request and the scan's own login replaced, headers and secrets that a debug page
lists cut at their name, e-mails, numbers and tokens masked. The
text never reaches the payload, the graph, the decision records or a log. Long texts
blur when they share one state (jev-1.13.0), so the agent asks one request per text;
recon sends BATCH_SIZE per call.
"""

import os
import re
import time
from http import HTTPStatus
from typing import List, Optional, Tuple

from recon.helpers.ai_planner.injection_field_rank import closed
from recon.helpers.ai_planner.jev_shadow import ACT, ShadowRecorder, jev_model, jev_paused, jev_post
from recon.injection_points.core.compare import without
from recon.route_exposure.signals import mask_text

ROLLOUT = ACT

HOOK = "injection_error_read"
_TAG = "InjectionErrors-Jev"

MAX_TEXTS_PER_SCAN = 100
BATCH_SIZE = 4
TIME_BUDGET_S = 60
TIMEOUT = 30
MAX_TEXT_CHARS = 1500
MIN_LETTERS = 15

#: Literals: test_jev_item_contract holds them equal to the agent's request model.
ERROR_KINDS = ("database_error", "template_error", "directory_error", "validation", "blocked", "other")
CONTENT_CLASSES = ("json", "html", "text", "xml", "other")
TRIGGERS = ("quote", "parenthesis", "template")

#: The answers that say an interpreter failed: one of them wins over the others.
INTERPRETER_ERRORS = ERROR_KINDS[:3]

#: A debug page prints the request it got, our own login among it: `Cookie: x`, `HTTP_COOKIE = x`,
#: `[PHP_AUTH_PW] => x`, or the name in one cell of a table and the value in the next.
_HEADER = r"(?:[a-z0-9]{1,20}[_-]){0,3}(?:authorization|cookies?|api[_-]?key|(?:auth|csrf|xsrf)[_-]?token)"
_SECRET = (_HEADER + r"|(?:[a-z0-9]{1,20}[_-]){0,3}(?:auth[_-](?:user|pw|digest)|session[_-]?id|sessid|j?phpsessid|jsessionid"
           r"|(?:access|refresh|session|bearer)[_-]?token|password|passwd|pwd|secret)")
_NAMED = re.compile(rf"(?i)(?<![a-z0-9])({_SECRET})[\"'\])]*\s*(?:=>|[:=]).*")
_HEADER_FIRST = re.compile(rf"(?i)^\W*({_HEADER})\s+\S.*")
_NAME_ALONE = re.compile(rf"(?i)^\W*(?:{_SECRET})\W*$")
#: Cards, phone and social security numbers, written in groups. `mask_text` knows only unbroken ones.
_GROUPED_DIGITS = re.compile(r"\d(?:[ .()/-]{0,2}\d){5,}")
_LETTERS = re.compile(r"[^\W\d_]")


def shown_text(text: str, values) -> str:
    """The page's words without anything that belongs to a person or to the request."""
    text = without(text or "", [v for v in values if v], "<value>")
    lines, name_before = [], False
    for line in text.split("\n"):
        alone = bool(_NAME_ALONE.match(line))
        if name_before and not alone:
            line = "<hidden>"
        lines.append(_HEADER_FIRST.sub(r"\1: <hidden>", _NAMED.sub(r"\1: <hidden>", line)))
        name_before = alone
    return " ".join(_GROUPED_DIGITS.sub("<n>", mask_text("\n".join(lines))).split())[:MAX_TEXT_CHARS]


def nothing_to_read(text: str, status: int) -> bool:
    """Too short, or only the standard words of its status."""
    letters = "".join(_LETTERS.findall(text.replace("<value>", ""))).lower()
    if len(letters) < MIN_LETTERS:
        return True
    try:
        phrase = "".join(_LETTERS.findall(HTTPStatus(status).phrase)).lower()
    except ValueError:
        return False
    return not letters.replace(phrase, "").replace("error", "").replace("http", "")


def content_class(content_type: str) -> str:
    kind = str(content_type or "").split(";")[0].strip().lower()
    if kind.endswith("json"):
        return "json"
    if kind in ("text/html", "application/xhtml+xml"):
        return "html"
    if kind.endswith("xml"):
        return "xml"
    return "text" if kind.startswith("text/") else "other"


def _status(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 999 else 0


def item_for(broken, values) -> Optional[dict]:
    """The request item of one break, or None when its page has nothing to read."""
    text = shown_text(broken.text, values)
    if nothing_to_read(text, broken.status):
        return None
    return {"text": text, "status": _status(broken.status), "normal_status": _status(broken.normal_status),
            "content_class": closed(content_class(broken.content_type), CONTENT_CLASSES, "other"),
            "trigger": closed(broken.trigger, TRIGGERS, "quote")}


def _validate(data, n: int) -> Optional[List[Tuple[str, int]]]:
    if not isinstance(data, dict) or not isinstance(data.get("labels"), list) or len(data["labels"]) != n:
        return None
    out = []
    for label in data["labels"]:
        if not isinstance(label, dict):
            return None
        kind, confidence = label.get("kind"), label.get("confidence")
        if not isinstance(kind, str) or kind not in ERROR_KINDS:
            return None
        if not isinstance(confidence, int) or isinstance(confidence, bool) or not 0 <= confidence <= 100:
            return None
        out.append((kind, confidence))
    return out


def best(answers: list) -> Optional[Tuple[str, int]]:
    """One note per field: the surest interpreter error, else the surest of the rest."""
    errors = [a for a in answers if a[0] in INTERPRETER_ERRORS]
    return max(errors or answers, key=lambda a: a[1], default=None)


def jev_error_read_enabled(settings: dict) -> bool:
    """Nothing upstream folds this flag into AI_IN_PIPELINE."""
    return bool(settings.get("AI_IN_PIPELINE") and settings.get("INJECTION_POINT_SCAN_ENABLED")
                and settings.get("INJECTION_POINT_SCAN_JEV_ERRORS"))


def run_for_breaks(fields: list, settings: dict, recon_data: Optional[dict],
                   clock=time.monotonic) -> List[Optional[Tuple[str, int]]]:
    """`fields` is ([Break], values of the request) per field stored as an unexplained
    break. Returns (kind, confidence) or None for each. Never raises."""
    out: List[Optional[Tuple[str, int]]] = [None] * len(fields)
    if not fields or not jev_error_read_enabled(settings):
        return out
    recorder = ShadowRecorder(HOOK, rollout=ROLLOUT)
    try:
        items: dict = {}
        asked_by: dict = {}
        for i, (breaks, values) in enumerate(fields):
            for broken in breaks:
                item = item_for(broken, values)
                if item is not None:
                    key = tuple(item[k] for k in sorted(item))
                    items.setdefault(key, item)
                    asked_by.setdefault(key, []).append(i)
        keys = list(items)[:MAX_TEXTS_PER_SCAN]
        print(f"[*][{_TAG}] {len(fields)} fields with an unexplained break, {len(keys)} distinct texts to ask")
        answers: dict = {}
        read, started = 0, clock()
        for start in range(0, len(keys), BATCH_SIZE):
            if start and clock() - started > TIME_BUDGET_S:
                print(f"[!][{_TAG}] Time budget of {TIME_BUDGET_S}s reached - "
                      f"{len(keys) - start} texts left unasked")
                break
            if start and jev_paused():
                break
            batch = keys[start:start + BATCH_SIZE]
            data = jev_post("injection-error-read", {"errors": [items[k] for k in batch],
                                                     "user_id": os.environ.get("USER_ID", ""),
                                                     "project_id": os.environ.get("PROJECT_ID", "")},
                            _TAG, TIMEOUT)
            labels = _validate(data, len(batch)) if data is not None else None
            if labels is None:
                if data is not None:
                    print(f"[!][{_TAG}] Agent answer failed validation - using the fallback.")
                recorder.fallback()
                continue
            recorder.model = jev_model(data)
            read += len(batch)
            for key, label in zip(batch, labels):
                for i in asked_by[key]:
                    answers.setdefault(i, []).append(label)
        for i, given in sorted(answers.items()):
            note = best(given)
            recorder.decision(f"break_{i}", note[0], note[1], "other", answers=len(given))
            if ROLLOUT == ACT:
                out[i] = note
        print(f"[+][{_TAG}] {read} distinct texts read")
    except Exception as e:  # noqa: BLE001 - a note is never worth breaking the scan
        print(f"[!][{_TAG}] Pass failed ({type(e).__name__}) - the breaks stay without a note.")
        recorder.fallback()
        out = [None] * len(fields)
    finally:
        recorder.finish(recon_data)
    return out
