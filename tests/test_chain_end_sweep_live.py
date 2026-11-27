"""LIVE-Neo4j proof of the chain-end mute sweep over the agent's own findings.

agentic/tests/test_chain_end_sweep.py pins the decisions against a fake graph.
This runs the real reads and writes: the chain start read for the tenant, the
`touched_since` and `source` scope, the exemptions, the guard on a finding the
agent demonstrated, and the tenant fence.

Skipped unless the neo4j driver is importable AND a database answers. Run it only
against a throwaway Neo4j, never a database with data you keep:

  docker run --rm --network <net> -v "$PWD:/repo" -w /repo \\
    -e PYTHONPATH=/repo:/repo/agentic -e NEO4J_URI=bolt://<neo4j>:7687 -e NEO4J_USER -e NEO4J_PASSWORD \\
    redamon-agent python -m pytest tests/test_chain_end_sweep_live.py -v

Seeds only example.test and 192.0.2.0/24 under a random tenant, deletes it all.
"""

import os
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

LOW = {"id": "a9low01", "name": "Undemonstrated low", "enabled": True,
       "all": [{"field": "agent_proven", "op": "is_false"},
               {"field": "severity", "op": "lte", "value": "low"}]}
ANY_LOW = {"id": "a9any01", "name": "Any low", "enabled": True,
           "all": [{"field": "severity", "op": "lte", "value": "low"}]}


def node_filter(*rules, apply_to_scans=True, exemptions=()):
    return {"mode": "denylist", "applyToScans": apply_to_scans, "revision": 1,
            "rules": {"version": 1, "kinds": {"vuln.agent": {
                "enabled": True, "action": "mute", "rules": list(rules)}}},
            "exemptions": [list(e) for e in exemptions]}


@unittest.skipUnless(_ALIVE, _SKIP_REASON or "no Neo4j reachable")
class ChainEndSweepLive(unittest.TestCase):
    def setUp(self):
        from graph_db.mixins.base_mixin import BaseMixin
        from graph_db.mixins.node_filter_mixin import NodeFilterMixin
        from orchestrator_helpers import chain_end_sweep as ces

        run = uuid.uuid4().hex[:8]
        self.ces = ces
        self.uid, self.pid, self.chain = f"ces-{run}", f"CES_{run}", f"chain-{run}"
        self.driver = _neo4j.GraphDatabase.driver(_URI, auth=(_USER, _PASSWORD))

        class _Client(NodeFilterMixin, BaseMixin):
            def __init__(self, driver):
                self.driver = driver

        self.client = _Client(self.driver)
        with self.driver.session() as s:
            s.run("""
                CREATE (ac:AttackChain {chain_id: $chain, user_id: $u, project_id: $p,
                                        created_at: datetime() - duration('PT1H')})
                CREATE (bu:BaseURL {url: 'https://app.example.test', user_id: $u, project_id: $p})
                WITH bu
                UNWIND $rows AS r
                CREATE (v:Vulnerability {id: r.id, user_id: $u, project_id: $p, name: r.id,
                        severity: r.sev, source: r.source, agent_proven: r.proven,
                        host: 'app.example.test',
                        updated_at: datetime() - duration({minutes: r.age})})
                CREATE (bu)-[:HAS_VULNERABILITY]->(v)
                """, chain=self.chain, u=self.uid, p=self.pid, rows=[
                    {"id": "agent-low", "sev": "low", "source": "agent", "proven": False, "age": 5},
                    {"id": "agent-exempt", "sev": "low", "source": "agent", "proven": False, "age": 5},
                    {"id": "agent-proven", "sev": "low", "source": "agent", "proven": True, "age": 5},
                    {"id": "agent-high", "sev": "high", "source": "agent", "proven": False, "age": 5},
                    {"id": "agent-before", "sev": "low", "source": "agent", "proven": False, "age": 600},
                    {"id": "nuclei-low", "sev": "low", "source": "nuclei", "proven": False, "age": 5},
                ]).consume()

    def tearDown(self):
        with self.driver.session() as s:
            s.run("MATCH (n) WHERE n.user_id = $u DETACH DELETE n", u=self.uid).consume()
        self.driver.close()

    def muted(self):
        with self.driver.session() as s:
            return sorted(r["id"] for r in s.run(
                "MATCH (v:Vulnerability:Muted {user_id: $u, project_id: $p}) RETURN v.id AS id",
                u=self.uid, p=self.pid))

    def sweep(self, nf, owner=None):
        project = {"id": self.pid, "userId": owner or self.uid, "nodeFilter": nf}
        return self.ces.run_chain_end_sweep(self.uid, self.pid, self.chain,
                                            fetch=lambda _pid: project,
                                            client_factory=lambda: self.client)

    def test_it_mutes_what_the_chain_touched_and_spares_the_exempt_the_proven_and_the_rest(self):
        out = self.sweep(node_filter(LOW, exemptions=[("Vulnerability", "agent-exempt")]))
        self.assertNotIn("error", out)
        self.assertEqual(out["muted"], 1)
        self.assertEqual(self.muted(), ["agent-low"])

    def test_a_rule_never_mutes_a_finding_the_agent_demonstrated(self):
        out = self.sweep(node_filter(ANY_LOW))
        self.assertEqual(self.muted(), ["agent-exempt", "agent-low"])
        self.assertGreaterEqual(out["guarded"], 1)

    def test_rules_not_active_on_new_scans_mute_nothing(self):
        self.assertEqual(self.sweep(node_filter(LOW, apply_to_scans=False)), {"skipped": "not armed"})
        self.assertEqual(self.muted(), [])

    def test_a_project_another_owner_holds_mutes_nothing(self):
        self.assertEqual(self.sweep(node_filter(LOW), owner="someone-else"), {"refused": "tenant_mismatch"})
        self.assertEqual(self.muted(), [])

    def test_another_tenant_s_chain_id_scopes_nothing(self):
        out = self.ces.run_chain_end_sweep(
            "another-tenant", self.pid, self.chain,
            fetch=lambda _pid: {"userId": "another-tenant", "nodeFilter": node_filter(LOW)},
            client_factory=lambda: self.client)
        self.assertEqual(out, {"skipped": "no chain start"})
        self.assertEqual(self.muted(), [])


if __name__ == "__main__":
    unittest.main()
