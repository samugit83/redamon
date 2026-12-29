"""LIVE-Neo4j: only a skill that owns the class confirms an injection point lead.

Through the agent's real writer into a throwaway tenant, deleted afterwards:
  1. for every class, an owner's proof lands the CONFIRMS edge and score()
     puts the lead at T1; every other skill's id writes nothing;
  2. with the module off no skill confirms a lead, its owner included;
  3. a finding recon proved itself may be re-checked from any skill;
  4. the read-only twin that decides a duplicate board row counts the same.
Self-skips unless the driver imports and a database answers; run it as
test_route_exposure_confirm_live.py says.
"""

import os
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

_SKIP_REASON = None
try:
    import neo4j as _neo4j
except ImportError:
    _neo4j = None
    _SKIP_REASON = "neo4j driver not installed"

_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
_USER = os.getenv("NEO4J_USER", "neo4j")
_PASSWORD = os.getenv("NEO4J_PASSWORD")
if _neo4j is not None and not _PASSWORD:
    _SKIP_REASON = "NEO4J_PASSWORD not set"


def _alive() -> bool:
    if _SKIP_REASON:
        return False
    try:
        drv = _neo4j.GraphDatabase.driver(_URI, auth=(_USER, _PASSWORD), connection_timeout=3)
        drv.verify_connectivity()
        drv.close()
        return True
    except Exception:
        return False


_ALIVE = _alive()


@unittest.skipUnless(_ALIVE, _SKIP_REASON or "no Neo4j reachable")
class OnlyAnOwnerConfirmsALead(unittest.TestCase):
    def setUp(self):
        from cypherfix_triage import fact_queries, score_model
        from orchestrator_helpers import chain_graph_writer as writer
        self.writer, self.fact_queries, self.score_model = writer, fact_queries, score_model
        self.uid = f"ipl-live-{uuid.uuid4().hex[:10]}"
        self.pid = f"ipl-live-{uuid.uuid4().hex[:10]}"
        self.driver = _neo4j.GraphDatabase.driver(_URI, auth=(_USER, _PASSWORD))
        self.chain, self.step = f"chain-{self.uid}", f"step-{self.uid}"
        with self.driver.session() as s:
            s.run("CREATE (:AttackChain {chain_id: $c, user_id: $u, project_id: $p})"
                  "-[:HAS_STEP]->(:ChainStep {step_id: $s, chain_id: $c, user_id: $u, project_id: $p})",
                  c=self.chain, s=self.step, u=self.uid, p=self.pid)

    def tearDown(self):
        with self.driver.session() as s:
            s.run("MATCH (n) WHERE n.user_id = $u AND n.project_id = $p DETACH DELETE n", u=self.uid, p=self.pid)
        self.driver.close()
        self.writer.close_driver()

    def _finding(self, injection_class, lead=True):
        props = {"id": f"injection_point_{uuid.uuid4().hex[:24]}", "user_id": self.uid, "project_id": self.pid,
                 "source": "injection_point_scan", "injection_class": injection_class, "type": injection_class,
                 "severity": "info" if lead else "low", "needs_agent_confirmation": lead,
                 "injection_field": "u", "injection_position": "query",
                 "matched_at": "http://192.0.2.10/fetch", "host": "192.0.2.10"}
        with self.driver.session() as s:
            s.run("CREATE (v:Vulnerability) SET v = $props", props=props)
        return props

    def _record(self, vid, skill, module=True):
        self.writer._write_finding(
            _URI, _USER, _PASSWORD,
            finding_id=f"cf-{uuid.uuid4().hex[:12]}", chain_id=self.chain, step_id=self.step,
            user_id=self.uid, project_id=self.pid, finding_type="vulnerability_confirmed", severity="high",
            title="Lead proven", description="", evidence="callback from 192.0.2.10", confidence=90,
            phase="exploitation", iteration=1, related_cves=[], related_ips=[],
            related_finding_ids=[vid], skill=skill, injection_point_on=module)

    def _confirmable(self, vid, skill, module=True):
        with self.driver.session() as s:
            return self.writer._confirmable_count(s, [vid], self.uid, self.pid, skill=skill,
                                                  injection_point_on=module)

    def _confirms(self, vid):
        with self.driver.session() as s:
            row = s.run("MATCH (cf:ChainFinding)-[:CONFIRMS]->(v:Vulnerability {id: $v, user_id: $u, project_id: $p}) "
                        "RETURN collect(cf.finding_type) AS types", v=vid, u=self.uid, p=self.pid).single()
        return row["types"]

    def _facts(self):
        query = next(q["query"] for q in self.fact_queries.PROJECT_FACT_QUERIES if q["name"] == "proof")
        with self.driver.session() as s:
            rows = [r.data() for r in s.run(query, userId=self.uid, projectId=self.pid)]
        return self.fact_queries.build_project_facts({"proof": rows})

    def test_each_class_is_confirmed_by_its_owners_alone(self):
        skills = ("ssrf", "sql_injection", "rce", "xss", "access_control", "", "user_skill:x")
        for injection_class, owners in self.writer.INJECTION_POINT_LEAD_OWNERS.items():
            for skill in skills:
                with self.subTest(injection_class=injection_class, skill=skill):
                    lead = self._finding(injection_class)
                    expected = 1 if skill in owners else 0
                    self.assertEqual(self._confirmable(lead["id"], skill), expected)
                    self._record(lead["id"], skill)
                    self.assertEqual(len(self._confirms(lead["id"])), expected)

    def test_a_proven_lead_reaches_t1_and_a_refused_one_does_not(self):
        proven, refused = self._finding("ssrf"), self._finding("ssrf")
        self._record(proven["id"], "ssrf")
        self._record(refused["id"], "rce")
        facts = self._facts()
        tier = lambda f: self.score_model.score({**f, "label": "Vulnerability"}, facts).tier  # noqa: E731
        self.assertEqual(tier(proven), "T1")
        self.assertNotEqual(tier(refused), "T1")

    def test_with_the_module_off_nobody_confirms_a_lead(self):
        for injection_class, owners in self.writer.INJECTION_POINT_LEAD_OWNERS.items():
            lead = self._finding(injection_class)
            for skill in owners:
                self.assertEqual(self._confirmable(lead["id"], skill, module=False), 0)
                self._record(lead["id"], skill, module=False)
            self.assertEqual(self._confirms(lead["id"]), [], injection_class)
            # The lead did not change while the module was off: its owner can prove it again.
            self._record(lead["id"], owners[0], module=True)
            self.assertEqual(len(self._confirms(lead["id"])), 1, injection_class)

    def test_a_class_nobody_owns_is_never_confirmed_as_a_lead(self):
        for injection_class in ("open_redirect", "made_up", None):
            lead = self._finding(injection_class)
            self._record(lead["id"], "ssrf")
            self.assertEqual(self._confirms(lead["id"]), [], injection_class)

    def test_what_recon_proved_may_be_re_checked_from_any_skill(self):
        for injection_class in ("open_redirect", "verbose_error"):
            finding = self._finding(injection_class, lead=False)
            self._record(finding["id"], "xss", module=False)
            self.assertEqual(self._confirms(finding["id"]), ["vulnerability_confirmed"])


if __name__ == "__main__":
    unittest.main()
