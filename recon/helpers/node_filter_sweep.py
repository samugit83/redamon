"""The scan-time node-filter sweep: once, at the end of a recon run.

Full recon and partial recon both call `run_node_filter_sweep` in a `finally`,
so a run that returned early or raised still sweeps what it managed to write.
It is housekeeping, so it NEVER raises and never changes the job's exit code:
a failure prints `[!][NODE-FILTER] sweep failed: ...` and is returned as the
stats' `error`, and the unswept nodes are reconciled by the next scan or by
"apply to current graph".

Scope is what this run wrote: nodes stamped after the run started AND carrying
one of this pipeline's own sources, so a GVM or supply-chain scan writing into
the same window alongside is never filtered by a recon sweep.

The same registered sweep then re-attaches the agent's own findings
(`run_agent_reanchor`): the run's clear deleted the recon nodes they hung off.
It shares this module's client factory and its never-raise contract.
"""
from __future__ import annotations


def _default_fetch(project_id):
    from recon.project_settings import fetch_node_filters
    return fetch_node_filters(project_id)


def _default_client():
    from graph_db import Neo4jClient
    return Neo4jClient()


class SharedClient:
    """One graph client for a run's end: the rule sweep and the re-anchor each
    take it as their `client_factory`, since every Neo4jClient built re-runs
    the whole schema DDL. Built on first use (a run with nothing to do builds
    none) and closed by close(), which never raises."""

    def __init__(self, factory=None):
        self._factory = factory
        self._manager = None
        self._client = None

    def __call__(self):
        return self

    def __enter__(self):
        if self._manager is None:
            manager = (self._factory or _default_client)()
            self._client = manager.__enter__()
            self._manager = manager
        return self._client

    def __exit__(self, *exc):
        return False

    def close(self) -> None:
        manager, self._manager, self._client = self._manager, None, None
        if manager is not None:
            try:
                manager.__exit__(None, None, None)
            except Exception:  # noqa: BLE001 - closing must not fail the scan
                pass


def run_node_filter_sweep(user_id: str, project_id: str, touched_since, sources, *,
                          fetch=None, client_factory=None, log=print) -> dict:
    """Apply the project's armed rules to what this run wrote. Never raises."""
    try:
        if not touched_since:
            # Unscoped would mean the whole graph; a scan has no business doing that.
            log("[*][NODE-FILTER] no run start time, so no scan sweep")
            return {"skipped": "no run start time"}
        node_filter = (fetch or _default_fetch)(project_id)
        if not node_filter or not node_filter.get("applyToScans"):
            return {"skipped": "not armed"}
        with (client_factory or _default_client)() as client:
            stats = client.apply_node_filters(
                user_id, project_id,
                {"mode": node_filter.get("mode", "denylist"), "rules": node_filter.get("rules")},
                exemptions=[tuple(pair) for pair in node_filter.get("exemptions") or []],
                touched_since=touched_since, sources=list(sources or []), log=log,
            )
        return summarize(stats, node_filter.get("revision"))
    except Exception as e:  # noqa: BLE001 - housekeeping must not fail the scan
        log(f"[!][NODE-FILTER] sweep failed: {e}")
        return {"error": str(e)[:500]}


def run_injection_relink(user_id: str, project_id: str, *, client_factory=None, log=print) -> int:
    """Hang the injection point findings this run kept but did not write from the
    pages and fields it wrote: its clear deleted the old ones. Never raises.

    The module's own writer does the same, but it does not run when the module or
    domain discovery is off, or when the run was stopped before it. Writes no
    `updated_at`, so a later prune does not read them as seen.
    """
    try:
        with (client_factory or _default_client)() as client:
            linked = client.relink_injection_findings(user_id, project_id)
    except Exception as e:  # noqa: BLE001 - housekeeping must not fail the scan
        log(f"[!][InjectionPoints] kept findings not linked again: {type(e).__name__}: {str(e)[:300]}")
        return 0
    if linked:
        log(f"[*][InjectionPoints] {linked} kept finding(s) linked to this run's pages")
    return linked


def run_agent_reanchor(user_id: str, project_id: str, *, roots=None,
                       client_factory=None, log=print) -> dict:
    """Re-attach the project's agent findings to what recon holds now. Never raises.

    After the rule sweep: that sweep reaches only this pipeline's own sources
    written since the run started, and an agent finding is neither (the
    re-anchor writes no `updated_at`), so the order changes nothing for the
    rules; sweeping first keeps the rules inside a stopped run's grace window,
    which a large re-anchor could use up. `roots` narrows a partial run to the
    hosts its roots cover (None: every finding). A failure is only logged: the
    next recon run or triage start re-anchors.
    """
    try:
        with (client_factory or _default_client)() as client:
            stats = client.reanchor_agent_vulnerabilities(user_id, project_id, roots=roots)
    except Exception as e:  # noqa: BLE001 - housekeeping must not fail the scan
        log(f"[!][AGENT-VULN] re-anchor failed: {type(e).__name__}: {str(e)[:300]}")
        return {"error": str(e)[:500]}
    counts = ", ".join(f"{name} {stats.get(name, 0)}" for name in
                       ("exact", "coarse", "host_gone", "unanchored", "moved"))
    if stats.get("unanchored"):
        log(f"[!][AGENT-VULN] re-anchored {stats.get('selected', 0)} agent findings ({counts}): "
            f"{stats['unanchored']} have no recon node to hang off, not even a Domain")
    else:
        log(f"[*][AGENT-VULN] re-anchored {stats.get('selected', 0)} agent findings ({counts})")
    return stats


def summarize(stats: dict, revision=None) -> dict:
    """Counts only, for the run's metadata. Never finding text."""
    if not stats.get("ok", False):
        return {"error": stats.get("error", "rules unusable"), "revision": revision}
    return {
        "revision": revision,
        "mode": stats.get("mode"),
        "partial": stats.get("partial", False),
        "totals": stats.get("totals", {}),
        "kinds": {k: {"muted": v["muted"], "unmuted": v["unmuted"], "guarded": v["guarded"],
                      "exempt": v["exempt"]}
                  for k, v in (stats.get("kinds") or {}).items()},
    }
