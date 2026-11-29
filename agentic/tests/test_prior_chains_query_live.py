"""LIVE-Neo4j proof of what a new chat's cross-session read returns (query_prior_chains).

It seeds AttackChain nodes under one throwaway tenant in two projects, plus the
current chat's own chain, and checks the read returns only the same project's
chains, never the current one, only `completed` / `aborted`, newest first, at most
five, with only the critical and high findings and the failure lessons.

Skipped unless the neo4j driver is importable AND a database answers. To run it:

  docker run --rm --network redamon-network -v "$PWD:/repo" -w /repo/agentic \\
    -e PYTHONPATH=/repo/agentic:/repo -e NEO4J_URI=bolt://redamon-neo4j:7687 \\
    -e NEO4J_USER -e NEO4J_PASSWORD \\
    redamon-agent python -m pytest tests/test_prior_chains_query_live.py -q

Everything it creates carries the throwaway tenant id and is deleted in tearDown.
"""
import os
import sys
import unittest
import uuid
from pathlib import Path

_AGENTIC_DIR = str(Path(__file__).resolve().parents[1])
if _AGENTIC_DIR not in sys.path:
    sys.path.insert(0, _AGENTIC_DIR)

_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
_USER = os.getenv("NEO4J_USER", "neo4j")
_PASSWORD = os.getenv("NEO4J_PASSWORD")

_SKIP_REASON = None
try:
    import neo4j as _neo4j
except Exception:  # pragma: no cover - only outside the agent image
    _neo4j = None
    _SKIP_REASON = "neo4j driver unavailable"
if _neo4j is not None and not _PASSWORD:
    _SKIP_REASON = "NEO4J_PASSWORD not set"

_ALIVE = False
if _SKIP_REASON is None:
    try:
        with _neo4j.GraphDatabase.driver(_URI, auth=(_USER, _PASSWORD)) as _drv:
            _drv.verify_connectivity()
        _ALIVE = True
    except Exception as exc:  # noqa: BLE001
        _SKIP_REASON = f"no Neo4j reachable: {type(exc).__name__}"

SEED = """
UNWIND $chains AS c
CREATE (ac:AttackChain {chain_id: c.id, user_id: $tenant, project_id: c.project, status: c.status,
                        title: c.title, created_at: datetime(c.created)})
WITH ac, c
UNWIND c.steps AS s
CREATE (st:ChainStep {step_id: s.id, chain_id: c.id, user_id: $tenant, project_id: c.project})
CREATE (ac)-[:HAS_STEP]->(st)
FOREACH (f IN s.findings |
  CREATE (st)-[:PRODUCED]->(:ChainFinding {finding_id: f.id, chain_id: c.id, user_id: $tenant,
                                          project_id: c.project, title: f.title, severity: f.severity}))
FOREACH (l IN s.lessons |
  CREATE (st)-[:FAILED_WITH]->(:ChainFailure {failure_id: l.id, chain_id: c.id, user_id: $tenant,
                                             project_id: c.project, lesson_learned: l.text}))
"""


@unittest.skipUnless(_ALIVE, _SKIP_REASON or "no Neo4j reachable")
class PriorChainsQuery(unittest.TestCase):
    def setUp(self):
        from orchestrator_helpers import chain_graph_writer as cg
        self.cg = cg
        self.tenant = f"live-prior-{uuid.uuid4().hex[:12]}"
        self.pid, self.other = f"{self.tenant}-p1", f"{self.tenant}-p2"
        self.current = f"{self.tenant}-current"
        self.driver = _neo4j.GraphDatabase.driver(_URI, auth=(_USER, _PASSWORD))
        self.addCleanup(self.driver.close)
        self.addCleanup(self._purge)

        def chain(name, status, day, project=None, findings=(), lessons=()):
            cid = f"{self.tenant}-{name}"
            return {"id": cid, "project": project or self.pid, "status": status, "title": name,
                    "created": f"2026-01-{day:02d}T10:00:00Z",
                    "steps": [{"id": f"{cid}-s1",
                               "findings": [{"id": f"{cid}-f{i}", "title": t, "severity": sev}
                                            for i, (t, sev) in enumerate(findings)],
                               "lessons": [{"id": f"{cid}-l{i}", "text": t} for i, t in enumerate(lessons)]}]}

        chains = [chain(f"done-{d}", "completed", d) for d in (1, 2, 3, 4)]
        chains += [
            chain("aborted-5", "aborted", 5, findings=[("crit one", "critical"), ("low one", "low")],
                  lessons=["try the other port"]),
            chain("done-6", "completed", 6, findings=[("high one", "high")]),
            chain("stuck-7", "active", 7),
            chain("current", "completed", 8),
            chain("other-project-9", "completed", 9, project=self.other),
        ]
        chains[-2]["id"] = self.current
        with self.driver.session() as session:
            session.run(SEED, chains=chains, tenant=self.tenant).consume()

    def _purge(self):
        with self.driver.session() as session:
            session.run("MATCH (n) WHERE n.user_id = $t DETACH DELETE n", t=self.tenant).consume()

    def read(self, project):
        return self.cg.query_prior_chains(_URI, _USER, _PASSWORD, self.tenant, project, self.current)

    def test_only_this_project_s_finished_chains_newest_first_never_the_current_one(self):
        rows = self.read(self.pid)
        self.assertEqual([r["title"] for r in rows], ["done-6", "aborted-5", "done-4", "done-3", "done-2"])
        self.assertNotIn(self.current, [r["chain_id"] for r in rows])

    def test_findings_are_critical_or_high_and_lessons_come_with_them(self):
        by_title = {r["title"]: r for r in self.read(self.pid)}
        self.assertEqual({f["title"] for f in by_title["aborted-5"]["findings"]}, {"crit one"})
        self.assertEqual([fl["lesson"] for fl in by_title["aborted-5"]["failures"]], ["try the other port"])
        self.assertEqual({f["severity"] for f in by_title["done-6"]["findings"]}, {"high"})

    def test_another_project_and_another_tenant_see_none_of_it(self):
        self.assertEqual([r["title"] for r in self.read(self.other)], ["other-project-9"])
        stranger = self.cg.query_prior_chains(_URI, _USER, _PASSWORD, f"{self.tenant}-x", self.pid, self.current)
        self.assertEqual(stranger, [])

    def test_the_rows_format_into_one_fenced_block(self):
        from state import format_prior_chains
        text = format_prior_chains(self.read(self.pid))
        self.assertTrue(text.startswith("5 earlier session(s) of this project, newest first."))
        self.assertEqual(text.count("<<<UNTRUSTED_PRIOR_SESSIONS id="), 1)
        self.assertIn("• [CRITICAL] crit one", text)
        self.assertIn("⚠ Lesson: try the other port", text)


if __name__ == "__main__":
    unittest.main()
