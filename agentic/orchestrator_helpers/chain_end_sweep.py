"""The chain-end mute-rule sweep: the project's armed rules, over the agent's own findings.

Recon's end-of-run sweep reaches only recon's own sources, so the findings the
agent promotes (`Vulnerability {source: "agent"}`) were reached by a rule only
through "Apply to current graph". When a chat's attack chain is closed, this
applies the project's rules that are active on new scans to the agent findings
seen since the chat began: `source = 'agent'` and `updated_at` at or after the
chain's `created_at`. That window also holds what another chat of the project
recorded meanwhile; a finding a failed sweep missed is reached again only when
this chat's next task, or "Apply to current graph", re-reads it.

Three things are load-bearing:

- **The exemptions travel with the rules.** An exempt node is one a person
  unmuted, and a rule must not mute it again. The rules and the exemptions are
  read together from the project's `nodeFilter` (`GET /api/projects/{id}` with
  the internal key, the answer recon's `fetch_node_filters` reads), and a
  payload without an exemptions list is refused rather than read as "none":
  read as none, every chain end would re-mute what a person brought back. The
  same answer names the project's owner, and a sweep whose tenant is not that
  owner (the project changed hands during the chat) writes nothing.
- **Never on the chain writer's thread.** That one thread carries every chain
  write of every session; a 30 s HTTP fetch and a paged sweep there would hold
  them all. The writer only hands the sweep off (`queue_behind_writes`), after
  the chain's earlier writes, so the promotions it made are in the graph when
  the sweep reads; the sweep itself runs on its own worker, bounded by a
  deadline.
- **Housekeeping, so it never raises.** A failure is logged and returned; the
  same chat's next task or "Apply to current graph" reconciles what it missed.

The recon package is not in the agent image, so recon/helpers/node_filter_sweep.py
is mirrored here, not imported.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable, Optional

logger = logging.getLogger(__name__)

#: The finding sources this sweep reaches: only the agent's own. A recon or GVM
#: finding is swept by its own scan.
SWEEP_SOURCES = ("agent",)

#: The sweep's own bound, checked per page by apply_node_filters; past it the
#: stats are marked partial and the rest waits for the next sweep or apply.
SWEEP_DEADLINE_S = 60.0

#: The project read, as fetch_agent_settings' and recon's.
FETCH_TIMEOUT_S = 30

#: Sweeps queued beyond this are dropped: each chain end queues at most one, and
#: a backlog this deep means the graph is down, where a sweep can do nothing.
MAX_PENDING_SWEEPS = 50

_pool: Optional[ThreadPoolExecutor] = None
_pool_lock = threading.Lock()
_pending = 0
_pending_lock = threading.Lock()

_client = None
_client_lock = threading.Lock()


def _headers() -> dict:
    return {"X-Internal-Key": os.environ.get("INTERNAL_API_KEY", "")}


def fetch_project(project_id: str, webapp_url: Optional[str] = None) -> dict:
    """The project as the internal key reads it, now. Raises on a failed request."""
    import requests

    base = (webapp_url or os.environ.get("WEBAPP_API_URL", "http://webapp:3000")).rstrip("/")
    response = requests.get(f"{base}/api/projects/{project_id}", headers=_headers(),
                            timeout=FETCH_TIMEOUT_S)
    response.raise_for_status()
    project = response.json()
    if not isinstance(project, dict):
        raise ValueError("the project answer is not an object")
    return project


def node_filter_of(project: dict) -> Optional[dict]:
    """The project's node-filter rules and exemptions; None when it has none.

    Raises on a `nodeFilter` that arrived without its exemptions list.
    """
    node_filter = project.get("nodeFilter")
    if node_filter is None:
        return None
    if not isinstance(node_filter, dict) or not isinstance(node_filter.get("exemptions"), list):
        raise ValueError("the project's node filters arrived without their exemptions")
    return node_filter


def _default_client():
    """One graph client for the process's sweeps: every Neo4jClient built runs the
    schema DDL and opens a Bolt pool, so it is built once, on the sweep worker."""
    global _client
    with _client_lock:
        if _client is None:
            from graph_db.neo4j_client import Neo4jClient
            _client = Neo4jClient()
        return _client


_CHAIN_START_QUERY = """
MATCH (ac:AttackChain {chain_id: $chain_id, user_id: $user_id, project_id: $project_id})
RETURN toString(ac.created_at) AS started
"""


def chain_started_at(client, user_id: str, project_id: str, chain_id: str) -> Optional[str]:
    """When the chain began, tenant-scoped; None when there is no such chain."""
    with client.driver.session() as session:
        record = session.run(_CHAIN_START_QUERY, chain_id=chain_id, user_id=user_id,
                             project_id=project_id).single()
    started = record["started"] if record else None
    return started or None


def summarize(stats: dict, revision=None) -> dict:
    """Counts only, for the log. Never finding text."""
    if not stats.get("ok", False):
        return {"error": stats.get("error", "rules unusable"), "revision": revision}
    totals = stats.get("totals") or {}
    return {
        "revision": revision,
        "partial": bool(stats.get("partial")),
        "muted": int(totals.get("muted", 0)),
        "unmuted": int(totals.get("unmuted", 0)),
        "guarded": int(totals.get("guarded", 0)),
        "exempt": int(totals.get("exempt", 0)),
        "scanned": int(totals.get("scanned", 0)),
    }


def _log(line: str) -> None:
    logger.info(line)


def run_chain_end_sweep(user_id: str, project_id: str, chain_id: str, *,
                        fetch: Optional[Callable[[str], dict]] = None,
                        client_factory: Optional[Callable[[], object]] = None,
                        deadline_s: float = SWEEP_DEADLINE_S) -> dict:
    """Apply the project's armed rules to the agent findings seen since this chat began.

    `user_id` is the tenant (the project's owner); `fetch(project_id)` returns
    the project answer. Never raises.
    """
    try:
        if not user_id or not project_id or not chain_id:
            return {"skipped": "no tenant"}
        project = (fetch or fetch_project)(project_id)
        if project.get("userId") != user_id:
            logger.warning("[%s/%s] chain-end mute sweep for %s refused: the project's owner "
                           "is not this tenant", user_id, project_id, chain_id)
            return {"refused": "tenant_mismatch"}
        node_filter = node_filter_of(project)
        if not node_filter or not node_filter.get("applyToScans"):
            return {"skipped": "not armed"}
        client = (client_factory or _default_client)()
        started = chain_started_at(client, user_id, project_id, chain_id)
        if not started:
            # Unscoped would mean every agent finding of the project.
            return {"skipped": "no chain start"}
        stats = client.apply_node_filters(
            user_id, project_id,
            {"mode": node_filter.get("mode", "denylist"), "rules": node_filter.get("rules")},
            exemptions=[tuple(pair) for pair in node_filter["exemptions"]],
            touched_since=started, sources=list(SWEEP_SOURCES),
            deadline=time.monotonic() + deadline_s, log=_log,
        )
        summary = summarize(stats, node_filter.get("revision"))
        logger.info("[%s/%s] chain-end mute sweep %s: %s", user_id, project_id, chain_id, summary)
        return summary
    except Exception as e:  # noqa: BLE001 - housekeeping must not fail anything
        logger.warning("[%s/%s] chain-end mute sweep failed for %s: %s: %s",
                       user_id, project_id, chain_id, type(e).__name__, str(e)[:300])
        return {"error": str(e)[:500]}


def _get_pool() -> ThreadPoolExecutor:
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="chain-end-sweep")
        return _pool


def pending_sweeps() -> int:
    """Sweeps queued or running (diagnostics and tests)."""
    return _pending


def schedule_chain_end_sweep(user_id: str, project_id: str, chain_id: str,
                             **kwargs) -> Optional[Future]:
    """Queue the sweep on its own worker; None when it was not queued. Never raises."""
    global _pending
    # The slot is taken under the lock, so two chain ends cannot both pass a full
    # queue, and given back when the submit fails: a slot only a finished sweep
    # releases would leak with every failed submit, until every sweep is dropped.
    with _pending_lock:
        if _pending >= MAX_PENDING_SWEEPS:
            logger.warning("[%s/%s] chain-end mute sweep for %s dropped: %d already queued",
                           user_id, project_id, chain_id, _pending)
            return None
        _pending += 1

    def _release(_future=None):
        global _pending
        with _pending_lock:
            _pending -= 1

    try:
        future = _get_pool().submit(run_chain_end_sweep, user_id, project_id, chain_id, **kwargs)
    except Exception as e:  # noqa: BLE001 - housekeeping must not fail the chain write
        _release()
        logger.warning("chain-end mute sweep not queued for %s: %s", chain_id, type(e).__name__)
        return None
    future.add_done_callback(_release)
    return future


def queue_behind_writes(submit: Callable[[Callable[[], object]], Optional[Future]],
                        user_id: str, project_id: str, chain_id: str, **kwargs) -> None:
    """Hand the sweep off from the chain writer, after the writes queued before it.

    `submit` is the writer's own queue (chain_graph_writer._submit). What runs
    on the writer is only the hand-off, which queues the sweep on its own worker
    and returns at once. With the writer's backlog full the sweep is queued
    directly: its findings may then be read before the last promotions land,
    and the next sweep or apply reconciles them. Never raises.
    """
    def hand_off():
        schedule_chain_end_sweep(user_id, project_id, chain_id, **kwargs)

    try:
        if submit(hand_off) is not None:
            return
    except Exception as e:  # noqa: BLE001
        logger.warning("chain-end mute sweep hand-off failed for %s: %s", chain_id, type(e).__name__)
    schedule_chain_end_sweep(user_id, project_id, chain_id, **kwargs)
