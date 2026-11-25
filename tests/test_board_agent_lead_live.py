"""LIVE-Neo4j proof that the board row's `agent_lead` is agentCandidateConfirmedOrNA.

Insights and the client report count a finding only when the webapp's
`agentCandidateConfirmedOrNA(n)` (webapp/src/lib/graphMute.ts) holds; the
Priority Board lists every unmuted finding and marks the others `agent_lead`.
For "board total = counted + agent leads + no longer reported" to hold, the
flag must be true on exactly the rows the WHERE drops. This runs the webapp's
predicate, rebuilt from its TypeScript source, and the board query side by side
on one throwaway tenant, the edge cases included (a confirmed lead, a lead with
no `source`, a non-candidate source asking for confirmation).

Skipped unless the neo4j driver is importable AND a database answers. To run it:

  docker run --rm --network redamon-network -v "$PWD:/repo" -w /repo \\
    -e PYTHONPATH=/repo:/repo/agentic -e NEO4J_URI=bolt://redamon-neo4j:7687 \\
    -e NEO4J_USER -e NEO4J_PASSWORD \\
    redamon-agent python -m unittest tests.test_board_agent_lead_live

Everything it creates is scoped to a throwaway tenant and deleted in tearDown.
"""

import os
import re
import sys
import unittest
import uuid

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (_REPO, os.path.join(_REPO, "agentic")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_SKIP_REASON = None
try:
    import neo4j as _neo4j  # noqa: F401
except ImportError:
    _SKIP_REASON = "neo4j driver not installed"

_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
_USER = os.getenv("NEO4J_USER", "neo4j")
_PASSWORD = os.getenv("NEO4J_PASSWORD")

if _SKIP_REASON is None and not _PASSWORD:
    _SKIP_REASON = "NEO4J_PASSWORD not set"


def _probe():
    if _SKIP_REASON:
        return False
    try:
        drv = _neo4j.GraphDatabase.driver(_URI, auth=(_USER, _PASSWORD))
        with drv.session() as s:
            s.run("RETURN 1").single()
        drv.close()
        return True
    except Exception:
        return False


_ALIVE = _probe()

_TS = os.path.join(_REPO, "webapp", "src", "lib", "graphMute.ts")


def _ts_predicate(variable: str) -> str:
    """agentCandidateConfirmedOrNA, rebuilt from its TypeScript template literals."""
    with open(_TS, encoding="utf-8") as fh:
        src = fh.read()
    sources = re.search(r"AGENT_CANDIDATE_SOURCES\s*=\s*\[([^\]]*)\]", src).group(1)
    joined = ", ".join(f"'{s}'" for s in re.findall(r"'([a-z_]+)'", sources))
    body = re.search(r"export function agentCandidateConfirmedOrNA[\s\S]*?\n}", src).group(0)
    returned = body[body.index("return"):]
    template = "".join(re.findall(r"`([^`]*)`", returned))
    return template.replace("${variable}", variable).replace("${sources}", joined)


# id, source, needs_agent_confirmation, confirmed by a ChainFinding
_ROWS = [
    ("lead-route", "route_exposure", True, False),
    ("lead-serial", "serialized_scan", True, False),
    ("confirmed-route", "route_exposure", True, True),
    ("signature-route", "route_exposure", False, False),
    ("nuclei-asks", "nuclei", True, False),
    ("no-source", None, True, False),
    ("plain", "nuclei", None, False),
]


@unittest.skipUnless(_ALIVE, _SKIP_REASON or "no Neo4j reachable")
class LiveAgentLeadCase(unittest.TestCase):
    def setUp(self):
        from graph_db.mixins.recon.triage_mixin import TriageMixin

        run = uuid.uuid4().hex[:8]
        self.uid = f"lead-{run}"
        self.pid = f"LEAD_{run}"
        self.driver = _neo4j.GraphDatabase.driver(_URI, auth=(_USER, _PASSWORD))

        class _Client(TriageMixin):
            def __init__(self, driver):
                self.driver = driver

        self.client = _Client(self.driver)
        with self.driver.session() as s:
            for node_id, source, needs, confirmed in _ROWS:
                s.run("CREATE (v:Vulnerability {id: $id, user_id: $u, project_id: $p, "
                      "severity: 'info', name: $id}) "
                      "SET v.source = $source, v.needs_agent_confirmation = $needs",
                      id=node_id, u=self.uid, p=self.pid, source=source, needs=needs)
                if confirmed:
                    s.run("MATCH (v:Vulnerability {id: $id, user_id: $u, project_id: $p}) "
                          "CREATE (:ChainFinding {id: $cf, user_id: $u, project_id: $p, "
                          "finding_type: 'vulnerability_confirmed'})-[:CONFIRMS]->(v)",
                          id=node_id, cf=f"cf-{node_id}", u=self.uid, p=self.pid)
            # Stale and still listed by the board: the third column of the reconciliation.
            s.run("CREATE (v:Vulnerability {id: 'stale-one', user_id: $u, project_id: $p, "
                  "severity: 'high', name: 'stale-one', source: 'nuclei', "
                  "stale_since: datetime()})", u=self.uid, p=self.pid)

    def tearDown(self):
        with self.driver.session() as s:
            s.run("MATCH (n) WHERE n.user_id = $u AND n.project_id = $p DETACH DELETE n",
                  u=self.uid, p=self.pid)
        self.driver.close()

    def _counted(self):
        pred = _ts_predicate("n")
        with self.driver.session() as s:
            return {r["id"]: r["counted"] for r in s.run(
                f"MATCH (n:Vulnerability) WHERE n.user_id = $u AND n.project_id = $p "
                f"RETURN n.id AS id, CASE WHEN {pred} THEN true ELSE false END AS counted",
                u=self.uid, p=self.pid)}

    def test_agent_lead_is_exactly_the_rows_the_webapp_does_not_count(self):
        counted = self._counted()
        rows = {r["id"]: r for r in self.client.list_triage_findings(self.uid, self.pid)}
        self.assertEqual(set(rows), set(counted))
        for node_id, row in rows.items():
            self.assertIs(row["agent_lead"], not counted[node_id], node_id)
        self.assertEqual({k for k, r in rows.items() if r["agent_lead"]},
                         {"lead-route", "lead-serial", "no-source"})

    def test_the_board_total_reconciles(self):
        rows = self.client.list_triage_findings(self.uid, self.pid)
        leads = sum(1 for r in rows if r["agent_lead"])
        stale = sum(1 for r in rows if r["stale_since"])
        counted = sum(1 for r in rows if not r["agent_lead"] and not r["stale_since"])
        with self.driver.session() as s:
            webapp_counted = s.run(
                f"MATCH (n:Vulnerability) WHERE n.user_id = $u AND n.project_id = $p "
                f"AND NONE(l IN labels(n) WHERE l = 'Muted') AND n.stale_since IS NULL "
                f"AND {_ts_predicate('n')} RETURN count(n) AS c",
                u=self.uid, p=self.pid).single()["c"]
        self.assertEqual(counted, webapp_counted)
        self.assertEqual(len(rows), counted + leads + stale)


if __name__ == "__main__":
    unittest.main()
