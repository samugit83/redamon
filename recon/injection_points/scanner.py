"""Injection Point Scan: which input fields may be injectable, and which the server may fetch.

GROUP 6 Phase A. With the main switch alone it labels the fields recon found
and writes SSRF leads for the agent, and sends nothing.

Logs are counts only: the orchestrator reads the drawer's phase out of stdout,
and a URL, a field name or an exception text could move it.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone

from recon.helpers.isolated_result import TopLevelKeys
from recon.injection_points import classify, collect, normalizers

SOURCE = normalizers.SOURCE


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _note_degraded(reason: str) -> None:
    try:
        from recon.helpers import circuit_breaker
        circuit_breaker.note_degraded(SOURCE, sources=(SOURCE,), reason=reason)
    except Exception:  # noqa: BLE001
        pass


def in_scope(combined_result: dict, settings: dict):
    """url -> bool: the run's hosts minus the RoE exclusions, without a DNS
    lookup, so that labelling stays silent."""
    from recon.main_recon_modules.js_recon import _endpoint_probe_scope, _in_probe_scope

    by_url = (combined_result.get("http_probe") or {}).get("by_url") or {}
    reached = [{"url": str(e.get("url") or u)} for u, e in by_url.items() if isinstance(e, dict)]
    scope = _endpoint_probe_scope(combined_result, reached, settings)
    return lambda url: _in_probe_scope(url, scope)


def _run(combined_result: dict, settings: dict, started: str) -> dict:
    found = collect.collect(combined_result)
    allowed = in_scope(combined_result, settings)
    targets = [t for t in found.targets if allowed(t.url)]
    for target in targets:
        classify.classify(target)
    fields = [(t, f) for t in targets for f in t.open_fields()]
    leads = [normalizers.ssrf_lead(t, f) for t, f in fields if classify.is_ssrf_lead(f)]

    if "resource_enum" in ((combined_result.get("metadata") or {}).get("phase_errors") or {}):
        # Fewer fields were found, not fewer exist.
        _note_degraded("the crawl failed")
    result = normalizers.build_result(
        findings=leads,
        fields=[normalizers.field_entry(t, f) for t, f in fields],
        endpoints=[{"baseurl": t.baseurl, "path": t.path, "method": t.method, "body_format": t.body_format}
                   for t in targets if t.body_format in ("json", "form")],
        summary={"targets": len(targets), "names_dropped": found.dropped_names,
                 "format_unknown": sum(1 for t in targets if not t.body_format
                                       and any(f.position == collect.BODY for f in t.open_fields())),
                 "started_at": started, "finished_at": _now()})
    hosts = len({t.baseurl for t in targets})
    print(f"[*][InjectionPoints] {len(fields)} field(s) on {hosts} host(s) labelled, nothing sent")
    s = result["summary"]
    if s["leads"] or s["findings"]:
        print(f"[+][InjectionPoints] {s['leads']} lead(s) for the agent, {s['findings']} proven finding(s)")
    else:
        print("[-][InjectionPoints] no injection point found")
    return result


def run_injection_point_scan(combined_result: dict, settings: dict) -> dict:
    """Mutate combined_result["injection_point_scan"] in place and return combined_result.

    Shared entry of the full pipeline AND partial recon. Never raises.
    """
    settings = settings or {}
    if not settings.get("INJECTION_POINT_SCAN_ENABLED", False):
        print("[-][InjectionPoints] disabled")
        return combined_result
    started = _now()
    try:
        combined_result[SOURCE] = _run(combined_result, settings, started)
    except Exception as e:  # noqa: BLE001
        # Type only: a message can quote a URL. Degraded, or the prune would
        # delete last run's findings as gone.
        _note_degraded("the injection point scan failed")
        print(f"[!][InjectionPoints] Error ({type(e).__name__}) - no results this run")
        combined_result[SOURCE] = normalizers.build_result(
            summary={"started_at": started, "finished_at": _now()}, error=type(e).__name__)
    return combined_result


def run_injection_point_scan_isolated(combined_result: dict, settings: dict) -> TopLevelKeys:
    """Thread-safe: deep-copies first and returns only this tool's payload."""
    snapshot = copy.deepcopy(combined_result)
    run_injection_point_scan(snapshot, settings)
    return TopLevelKeys(injection_point_scan=snapshot.get(SOURCE, {}))
