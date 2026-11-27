"""What stops a rule muting a finding, projected once and re-checked on write.

Guards only ever BLOCK muting. A guarded node's target state is "not
rule-muted", so a finding that became guarded while a rule had it muted (a
person judged it, the agent proved it) is released at the next sweep instead
of staying hidden for good. `set_human_verdict` and the agent's CONFIRMS
writer both match muted nodes, so that can happen.

A person releases `g_human` with Reset: `set_human_verdict(..., 'unreviewed')`
removes `triage_source`, so a reset finding may be rule-muted like any other.

An operator's own mute is a separate case: it is neither muted nor unmuted by a
rule, ever. That is decided from `muted` / `muted_by`, not here.
"""
from __future__ import annotations

#: An agent finding the agent demonstrated: graph_db.agent_vulnerability's
#: PROVEN_CYPHER, copied because this module imports nothing (tests load it by
#: path under a stubbed graph_db). test_node_filters_engine pins the two equal.
AGENT_PROVEN = "(n.source = 'agent' AND coalesce(n.agent_proven, false) = true)"

#: Projected with every row. Kept as columns rather than one boolean so the
#: preview can say WHY a node was kept. `g_agent` is an agent finding the
#: agent demonstrated: its proof is a flag on the node, not a CONFIRMS edge.
GUARD_COLUMNS = f"""coalesce(n.triage_source, '') = 'human' AS g_human,
       (coalesce(n.triage_status, '') = 'confirmed' OR n.triage_proof IS NOT NULL) AS g_confirmed,
       EXISTS {{ MATCH (:ChainFinding)-[:CONFIRMS]->(n) }} AS g_chain,
       {AGENT_PROVEN} AS g_agent"""

#: The same guards, re-checked inside the mute write: a verdict set between the
#: read and the write must never be hidden by it.
GUARD_WRITE_CHECK = f"""coalesce(n.triage_source, '') <> 'human'
  AND coalesce(n.triage_status, '') <> 'confirmed'
  AND n.triage_proof IS NULL
  AND NOT EXISTS {{ MATCH (:ChainFinding)-[:CONFIRMS]->(n) }}
  AND NOT {AGENT_PROVEN}"""

#: The positive form of GUARD_WRITE_CHECK: a finding the stale-prune must KEEP
#: (stamp stale_since, never DELETE) because a person judged it or the agent
#: proved it. The same reasons a rule may not mute it apply here: deleting an
#: agent-confirmed finding because a later run stopped reporting it would destroy
#: proof. Used by base_mixin.prune_unseen_findings, which never names the agent's
#: source, so the agent arm only keeps the three checks in step.
GUARD_KEEP_CHECK = f"""coalesce(n.triage_source, '') = 'human'
  OR coalesce(n.triage_status, '') = 'confirmed'
  OR n.triage_proof IS NOT NULL
  OR EXISTS {{ MATCH (:ChainFinding)-[:CONFIRMS]->(n) }}
  OR {AGENT_PROVEN}"""

GUARD_KEYS = ("g_human", "g_confirmed", "g_chain", "g_agent")


def guard_reasons(row) -> list:
    """Which guards hold for a projected row: human, confirmed, chain, agent."""
    return [key[2:] for key in GUARD_KEYS if row.get(key)]


def is_guarded(row) -> bool:
    return any(row.get(key) for key in GUARD_KEYS)
