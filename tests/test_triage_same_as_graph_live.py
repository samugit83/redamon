"""LIVE-Neo4j proof of the Priority Board's "Same as" on a RedAmon agent finding.

test_triage_mixin.py pins the Cypher's shape; this proves Neo4j runs it as
meant. On a throwaway tenant, after a real layered publish:

- the decision rescores the agent finding through the run's own combine: score
  0, Track, state `duplicate`, decided by the person, Resolved on the board,
  excluded; `updated_at` and `triaged_at` never move;
- the agent finding's detail names the recon finding, and the recon finding's
  detail lists the agent finding; a prune that removes the target leaves the
  decision standing and the detail says the target is gone;
- a Reset clears the decision and its pointer and ranks the finding again, and a
  later run's publish keeps a standing "Same as";
- it is refused, writing nothing, on a scanner finding, onto another agent
  finding, onto a muted finding, onto another project's finding, and over MCP.

Skipped unless the neo4j driver is importable AND a database answers. Run it
only against a throwaway Neo4j:

  docker run --rm --network <net> -v "$PWD:/repo" -w /repo \\
    -e PYTHONPATH=/repo:/repo/agentic -e NEO4J_URI=bolt://<neo4j>:7687 -e NEO4J_USER -e NEO4J_PASSWORD \\
    redamon-agent python -m pytest tests/test_triage_same_as_graph_live.py -v

Seeds only example.test names under a random tenant and deletes them all.
"""

import os
import sys
import unittest
import uuid

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (_REPO, os.path.join(_REPO, "agentic"), os.path.join(_REPO, "tests")):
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

RECON = {"id": "nuclei-sqli-1", "label": "Vulnerability", "source": "nuclei", "severity": "high",
         "name": "SQL injection in id", "matcher_status": True, "extracted_results": ["error in your SQL syntax"],
         "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "host": "app.example.test"}
AGENT = {"id": "agent-" + "a" * 40, "label": "Vulnerability", "source": "agent", "type": "agent_finding",
         "severity": "high", "name": "SQL injection in the login form", "category": "sqli",
         "host": "app.example.test", "agent_confidence": 80, "agent_proven": False,
         "agent_finding_type": "vulnerability_confirmed", "evidence": "id=1' OR '1'='1 returns every row"}
OTHER_AGENT = {**AGENT, "id": "agent-" + "b" * 40, "name": "Another agent finding"}
MUTED = {**RECON, "id": "nuclei-muted-1", "name": "Muted scanner finding"}
LEAD = {"id": "injection_point_" + "c" * 24, "label": "Vulnerability", "source": "injection_point_scan",
        "severity": "info", "name": "Possible SQL injection in id", "injection_class": "sql_injection",
        "needs_agent_confirmation": True, "host": "app.example.test"}
OTHER_LEAD = {**LEAD, "id": "injection_point_" + "d" * 24, "name": "Possible SQL injection in q"}


@unittest.skipUnless(_ALIVE, _SKIP_REASON or "no Neo4j reachable")
class LiveSameAsCase(unittest.TestCase):
    def setUp(self):
        from cypherfix_triage.layers import combine_props
        from graph_db.mixins.recon.triage_mixin import TriageMixin
        from triage_layers_live_support import PUBLISH_COMBINE, layer_row

        run = uuid.uuid4().hex[:8]
        self.uid, self.pid, self.other_pid = f"same-{run}", f"SAME_{run}", f"SAME_{run}_other"
        self.driver = _neo4j.GraphDatabase.driver(_URI, auth=(_USER, _PASSWORD))
        self.combine = combine_props

        class _Client(TriageMixin):
            def __init__(self, driver):
                self.driver = driver

        self.client = _Client(self.driver)
        self.addCleanup(self._delete)
        with self.driver.session() as s:
            for pid in (self.pid, self.other_pid):
                for f in (RECON, AGENT, OTHER_AGENT, MUTED, LEAD, OTHER_LEAD):
                    props = {k: v for k, v in f.items() if k != "label"}
                    s.run("CREATE (v:Vulnerability) SET v = $props, v.user_id = $u, v.project_id = $p, "
                          "v.updated_at = datetime('2026-11-01T00:00:00Z')",
                          props=props, u=self.uid, p=pid)
            s.run("MATCH (v:Vulnerability {id: $id, user_id: $u, project_id: $p}) SET v:Muted, v.muted_by = $u",
                  id=MUTED["id"], u=self.uid, p=self.pid).consume()
        self.client.publish_triage_layers(
            self.uid, self.pid, [layer_row(f) for f in (RECON, AGENT, OTHER_AGENT, LEAD, OTHER_LEAD)], PUBLISH_COMBINE,
            guard_updated_at=False)

    def _delete(self):
        with self.driver.session() as s:
            s.run("MATCH (n) WHERE n.user_id = $u DETACH DELETE n", u=self.uid).consume()
        self.driver.close()

    # -- helpers --------------------------------------------------------------
    def props(self, node_id, pid=None):
        with self.driver.session() as s:
            rec = s.run("MATCH (n:Vulnerability {id: $id, user_id: $u, project_id: $p}) RETURN properties(n) AS p",
                        id=node_id, u=self.uid, p=pid or self.pid).single()
        return dict(rec["p"]) if rec else {}

    def same_as(self, node_id=AGENT["id"], target=RECON["id"], **kw):
        return self.client.set_human_verdict(self.uid, self.pid, node_id, "duplicate", "the scanner found it first",
                                             combine=self.combine, duplicate_of=target, **kw)

    def row(self, node_id):
        return {r["id"]: r for r in self.client.list_triage_findings(self.uid, self.pid)}[node_id]

    # -- tests ----------------------------------------------------------------
    def test_it_rescores_the_agent_finding_and_points_at_the_recon_one(self):
        before = self.props(AGENT["id"])
        result = self.same_as()
        self.assertTrue(result["updated"], result)
        self.assertTrue(result["rescored"])
        after = self.props(AGENT["id"])
        self.assertEqual((after["triage_status"], after["triage_source"], after["triage_duplicate_of"],
                          after["triage_duplicate_of_label"]),
                         ("duplicate", "human", RECON["id"], "Vulnerability"))
        self.assertEqual((after["triage_priority_score"], after["triage_tier"], after["triage_state"],
                          after["triage_decided_by"], after["triage_disposition"]),
                         (0.0, "T4", "duplicate", "person", "excluded"))
        self.assertEqual(after["updated_at"], before["updated_at"], "the writer's last seen, never triage's")
        self.assertEqual(after["triaged_at"], before["triaged_at"], "only a run's publish moves it")
        self.assertEqual(self.row(AGENT["id"])["section"], 3)
        self.assertEqual(self.row(AGENT["id"])["triage_duplicate_of"], RECON["id"])
        recon = self.props(RECON["id"])
        self.assertNotEqual(recon.get("triage_status"), "duplicate")
        self.assertNotIn("triage_duplicate_of", recon, "the recon finding is not written")

    def test_the_two_details_name_each_other(self):
        self.same_as()
        agent = self.client.get_triage_detail(self.uid, self.pid, AGENT["id"])
        self.assertEqual(agent["duplicate_of"], {"id": RECON["id"], "label": "Vulnerability",
                                                 "name": RECON["name"], "muted": False, "gone": False})
        recon = self.client.get_triage_detail(self.uid, self.pid, RECON["id"])
        self.assertEqual([d["id"] for d in recon["agent_duplicates"]], [AGENT["id"]])
        self.assertEqual(recon["agent_duplicates"][0]["name"], AGENT["name"])
        self.assertNotIn("duplicate_of", recon)

    def test_a_lead_of_the_injection_point_scan_leaves_the_counts_for_the_other_scanners_finding(self):
        self.assertTrue(self.same_as(LEAD["id"])["updated"])
        after = self.props(LEAD["id"])
        self.assertEqual((after["triage_status"], after["triage_duplicate_of"], after["triage_state"],
                          after["triage_disposition"]), ("duplicate", RECON["id"], "duplicate", "excluded"))
        listed = self.client.get_triage_detail(self.uid, self.pid, RECON["id"])["agent_duplicates"]
        self.assertEqual([(d["id"], d["source"]) for d in listed], [(LEAD["id"], LEAD["source"])])

    def test_a_pruned_target_leaves_the_decision_and_says_so(self):
        self.same_as()
        with self.driver.session() as s:
            s.run("MATCH (n:Vulnerability {id: $id, user_id: $u, project_id: $p}) DETACH DELETE n",
                  id=RECON["id"], u=self.uid, p=self.pid).consume()
        self.assertEqual(self.props(AGENT["id"])["triage_status"], "duplicate")
        detail = self.client.get_triage_detail(self.uid, self.pid, AGENT["id"])
        self.assertEqual((detail["duplicate_of"]["id"], detail["duplicate_of"]["gone"]), (RECON["id"], True))

    def test_a_reset_clears_it_and_ranks_the_finding_again(self):
        ranked = self.props(AGENT["id"])["triage_priority_score"]
        self.same_as()
        self.client.set_human_verdict(self.uid, self.pid, AGENT["id"], "unreviewed", combine=self.combine)
        after = self.props(AGENT["id"])
        self.assertEqual(after["triage_status"], "unreviewed")
        for gone in ("triage_duplicate_of", "triage_duplicate_of_label", "triage_source"):
            self.assertNotIn(gone, after)
        self.assertEqual((after["triage_state"], after["triage_priority_score"]), ("open", ranked))
        self.assertNotIn("agent_duplicates", self.client.get_triage_detail(self.uid, self.pid, RECON["id"]))

    def test_another_decision_drops_the_pointer(self):
        self.same_as()
        self.client.set_human_verdict(self.uid, self.pid, AGENT["id"], "confirmed", combine=self.combine)
        after = self.props(AGENT["id"])
        self.assertEqual((after["triage_status"], after["triage_state"]), ("confirmed", "open"))
        self.assertNotIn("triage_duplicate_of", after)

    def test_a_later_run_keeps_it(self):
        from triage_layers_live_support import PUBLISH_COMBINE, layer_row
        self.same_as()
        self.client.publish_triage_layers(self.uid, self.pid, [layer_row(AGENT, run_id="run-2")],
                                          PUBLISH_COMBINE, guard_updated_at=False)
        after = self.props(AGENT["id"])
        self.assertEqual((after["triage_status"], after["triage_state"], after["triage_priority_score"],
                          after["triage_duplicate_of"]), ("duplicate", "duplicate", 0.0, RECON["id"]))

    def test_every_refusal_writes_nothing(self):
        untouched = {f["id"]: self.props(f["id"]) for f in (RECON, AGENT, OTHER_AGENT, LEAD, OTHER_LEAD)}
        cases = (
            (dict(node_id=RECON["id"]), "not_agent"),
            (dict(target=OTHER_AGENT["id"]), "duplicate_target_agent"),
            (dict(node_id=LEAD["id"], target=AGENT["id"]), "duplicate_target_agent"),
            (dict(node_id=LEAD["id"], target=OTHER_LEAD["id"]), "duplicate_target_same_scan"),
            (dict(target=AGENT["id"]), "duplicate_self"),
            (dict(target=MUTED["id"]), "duplicate_target_muted"),
            (dict(target="nuclei-nowhere"), "duplicate_target_not_found"),
            (dict(channel="mcp"), "duplicate_in_app_only"),
        )
        for kwargs, reason in cases:
            with self.subTest(reason=reason):
                self.assertEqual(self.same_as(**kwargs)["reason"], reason)
        for node_id, props in untouched.items():
            self.assertEqual(self.props(node_id), props)

    def test_another_project_s_finding_is_not_a_target(self):
        """The other project holds a recon finding with the same id; only this
        project's is ever matched, and it is deleted here, so nothing is."""
        with self.driver.session() as s:
            s.run("MATCH (n:Vulnerability {id: $id, user_id: $u, project_id: $p}) DETACH DELETE n",
                  id=RECON["id"], u=self.uid, p=self.pid).consume()
        self.assertEqual(self.same_as()["reason"], "duplicate_target_not_found")
        self.assertNotIn("triage_duplicate_of", self.props(AGENT["id"], self.other_pid))


if __name__ == "__main__":
    unittest.main()
