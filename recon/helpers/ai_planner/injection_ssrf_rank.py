"""
SSRF lead ranking on TypeSafe Jev (injection point scan, helper 3)
=================================================================
An `ssrf` lead says that the server may open the address in a field. Nothing was
sent to find out, so a name like `logo_link` reads the same whether the server
downloads the picture or prints the link. This hook asks Jev one noul per lead: does
the server itself likely open that address?

ROLLOUT is ACT: an answered lead gets `injection_jev_fetch` (0-100) and
`injection_jev_source`, and the ssrf leads are ordered by it in their own slots,
which is also how the agent's lead query reads them. No lead is dropped, added or
re-classified and no confidence changes: an unanswered lead follows the answered ones
in the old order, so with Jev off, out of credit or down nothing differs.

Items with a list of sibling names blur when several share one state (jev-1.13.0), so
the agent asks one request per lead; recon sends BATCH_SIZE per call. Names, shapes
and closed words only, never a value. Log lines carry counts.

Runs without a test switch: it needs the labels only.
"""

import os
import time
from typing import List, Optional

from recon.helpers.ai_planner.injection_field_rank import (
    cache_key, field_item, shown_name, validate_scores)
from recon.helpers.ai_planner.jev_shadow import ACT, ShadowRecorder, jev_model, jev_paused, jev_post

ROLLOUT = ACT

HOOK = "injection_ssrf_rank"
_TAG = "InjectionSsrf-Jev"

MAX_LEADS_PER_SCAN = 200
BATCH_SIZE = 4
TIME_BUDGET_S = 60
TIMEOUT = 30
MAX_SIBLINGS = 20
MAX_SIBLING_CHARS = 60

#: Literal: test_jev_item_contract holds it equal to the agent's request model.
REASONS = ("name", "value_is_url", "declared_url", "route")


def _item(target, field) -> dict:
    siblings = [shown_name(f.name)[:MAX_SIBLING_CHARS] for f in target.fields.values()
                if (f.name, f.position) != (field.name, field.position)]
    return {**field_item(target, field),
            "reasons": [r for r in field.hint_reasons if r in REASONS],
            "siblings": siblings[:MAX_SIBLINGS]}


def _key(item: dict) -> tuple:
    return cache_key({k: tuple(v) if isinstance(v, list) else v for k, v in item.items()})


def jev_ssrf_rank_enabled(settings: dict) -> bool:
    """Nothing upstream folds this flag into AI_IN_PIPELINE."""
    return bool(settings.get("AI_IN_PIPELINE") and settings.get("INJECTION_POINT_SCAN_ENABLED")
                and settings.get("INJECTION_POINT_SCAN_JEV_SSRF"))


def run_for_leads(leads: list, settings: dict, recon_data: Optional[dict],
                  clock=time.monotonic) -> List[Optional[int]]:
    """`leads` is (target, field) per ssrf lead. Returns the score (0-100) of each, None
    where Jev did not answer. Never raises."""
    out: List[Optional[int]] = [None] * len(leads)
    if not leads or not jev_ssrf_rank_enabled(settings):
        return out
    recorder = ShadowRecorder(HOOK, rollout=ROLLOUT)
    try:
        unique: dict = {}
        items: dict = {}
        for i, (target, field) in enumerate(leads):
            item = _item(target, field)
            unique.setdefault(_key(item), []).append(i)
            items.setdefault(_key(item), item)
        keys = list(unique)[:MAX_LEADS_PER_SCAN]
        print(f"[*][{_TAG}] {len(leads)} SSRF leads, {len(keys)} distinct to ask")
        answered, started = 0, clock()
        for start in range(0, len(keys), BATCH_SIZE):
            if start and clock() - started > TIME_BUDGET_S:
                print(f"[!][{_TAG}] Time budget of {TIME_BUDGET_S}s reached - "
                      f"{len(keys) - start} leads left unasked")
                break
            if start and jev_paused():
                break
            batch = keys[start:start + BATCH_SIZE]
            data = jev_post("injection-ssrf-rank", {"leads": [items[k] for k in batch],
                                                    "user_id": os.environ.get("USER_ID", ""),
                                                    "project_id": os.environ.get("PROJECT_ID", "")},
                            _TAG, TIMEOUT)
            scores = validate_scores(data, len(batch)) if data is not None else None
            if scores is None:
                if data is not None:
                    print(f"[!][{_TAG}] Agent answer failed validation - using the fallback.")
                recorder.fallback()
                continue
            recorder.model = jev_model(data)
            answered += len(batch)
            for key, score in zip(batch, scores):
                for i in unique[key]:
                    target, field = leads[i]
                    recorder.decision(f"lead_{i}", "opens" if score >= 0.5 else "does_not_open",
                                      round(score * 100), "opens", name=field.name, path=target.path)
                    if ROLLOUT == ACT:
                        out[i] = round(score * 100)
        print(f"[+][{_TAG}] {answered} distinct leads scored")
    except Exception as e:  # noqa: BLE001 - an order is never worth breaking the scan
        print(f"[!][{_TAG}] Pass failed ({type(e).__name__}) - the leads stand as found.")
        recorder.fallback()
    finally:
        recorder.finish(recon_data)
    return out


def order_leads(findings: list) -> None:
    """The scored ssrf leads, highest first, in the slots ssrf leads already hold. The
    other findings keep their places."""
    slots = [i for i, f in enumerate(findings) if f.get("injection_class") == "ssrf"]
    ranked = sorted((findings[i] for i in slots),
                    key=lambda f: -f.get("injection_jev_fetch", -1))
    for i, finding in zip(slots, ranked):
        findings[i] = finding
