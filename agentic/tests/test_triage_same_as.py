"""The Priority Board's "Same as": a person marks the RedAmon agent's finding the same as a recon finding.

It is a DECISION, like Real and False positive, so the person's layer is the
only thing it writes and `combine_layers` alone turns it into final values: the
agent row leaves the ranking (score 0, Track, state `duplicate`, decided by the
person) and is excluded from every count, because the finding it names is
counted instead. It is not a judgement of the detector (the detector priors
read Real and False positive only), a resolved base still wins over it, and a
run never reviews over it. The agent's verdict op passes the target through and
refuses it on every other op.

Run: ./agentic/run_tests.sh tests/test_triage_same_as.py
"""
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cypherfix_triage import evidence, layers  # noqa: E402
from cypherfix_triage import score_model as sm  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
HASH = "b" * 40
GATES_OPEN = {"reachable_now": True, "attributed": True, "controlled": None, "impactful": None}


def base(state="open", proven=False, tier="T2", score=62.5):
    factors = {k: {"value": v, "evidence": f"{k} evidence"}
               for k, v in (("C", 0.8), ("L", 0.6), ("I", 0.7), ("R", 0.9))}
    return sm.BaseLayer(factors=factors, tier=tier, tier_rule="likely real, likely exploited, real impact, reachable",
                        state=state, inputs=sm.TierInputs(proven=proven, gates=dict(GATES_OPEN)),
                        score=score, risk=0.5)


class TestTheDecision(unittest.TestCase):
    def test_it_is_a_person_s_decision(self):
        self.assertIn("duplicate", sm.DECISION_STATUSES)
        self.assertTrue(evidence.person_decided("duplicate", "human"))
        for source in ("ai", "", None):
            with self.subTest(source=source):
                self.assertFalse(evidence.person_decided("duplicate", source))

    def test_the_layers_read_it_off_the_node(self):
        props = {"triage_status": "duplicate", "triage_source": "human",
                 "triage_duplicate_of": "nuclei-sqli-1"}
        self.assertEqual(layers.decision_from_props(props), sm.DecisionLayer("duplicate"))
        self.assertIsNone(layers.decision_from_props({"triage_status": "duplicate"}))


class TestTheFinalValues(unittest.TestCase):
    def test_it_leaves_the_ranking_decided_by_the_person(self):
        final = sm.combine_layers(base(), None, sm.DecisionLayer("duplicate"), HASH)
        self.assertEqual((final.score, final.tier, final.risk, final.state, final.decided_by),
                         (0.0, "T4", 0.0, sm.STATE_DUPLICATE, "person"))
        self.assertEqual(final.tier_rule, sm.TIER_RULE_DUPLICATE)
        self.assertEqual((final.disposition, final.blocker), ("excluded", None))

    def test_the_factors_stay_the_rules_own(self):
        """Nothing about the flaw changed, only where it is ranked."""
        final = sm.combine_layers(base(), None, sm.DecisionLayer("duplicate"), HASH)
        self.assertEqual({k: v["value"] for k, v in final.factors.items()},
                         {"C": 0.8, "L": 0.6, "I": 0.7, "R": 0.9})

    def test_it_wins_over_any_review_and_over_proof(self):
        for verdict in sm.REVIEW_VERDICTS:
            review = sm.ReviewLayer(verdict=verdict, evidence_hash=HASH)
            with self.subTest(verdict=verdict):
                final = sm.combine_layers(base(), review, sm.DecisionLayer("duplicate"), HASH)
                self.assertEqual((final.state, final.score, final.decided_by),
                                 (sm.STATE_DUPLICATE, 0.0, "person"))
        proven = sm.combine_layers(base(proven=True, tier="T1"), None, sm.DecisionLayer("duplicate"),
                                   HASH, proven_now=True)
        self.assertEqual((proven.state, proven.disposition), (sm.STATE_DUPLICATE, "excluded"))

    def test_a_resolved_base_still_wins(self):
        for state in sorted(sm.RESOLVED_STATES):
            with self.subTest(state=state):
                final = sm.combine_layers(base(state=state), None, sm.DecisionLayer("duplicate"), HASH)
                self.assertEqual((final.state, final.decided_by), (state, "rules"))
                self.assertEqual(final.disposition, "excluded")

    def test_a_reset_ranks_it_from_the_rules_again(self):
        final = sm.combine_layers(base(), None, None, HASH)
        self.assertEqual((final.state, final.score, final.decided_by), ("open", 62.5, "rules"))

    def test_the_stored_props_combine_the_same_way(self):
        props = {"triage_status": "duplicate", "triage_source": "human",
                 "triage_base_factors": '{"C": {"value": 0.8, "evidence": ""}, "L": {"value": 0.6, "evidence": ""},'
                                        ' "I": {"value": 0.7, "evidence": ""}, "R": {"value": 0.9, "evidence": ""}}',
                 "triage_base_tier": "T2", "triage_base_tier_rule": "likely real",
                 "triage_base_state": "open", "triage_math_score": 62.5,
                 "triage_tier_inputs": '{"proven": false, "kev": false}'}
        final = layers.combine_props(props)
        self.assertEqual((final["state"], final["score"], final["decided_by"]),
                         (sm.STATE_DUPLICATE, 0.0, "person"))


class TestTheDisposition(unittest.TestCase):
    def test_a_person_s_duplicate_is_excluded_whatever_else_is_true(self):
        for tier_rule in (sm.TIER_RULE_PROVEN, sm.TIER_RULE_NO_IMPACT, "credible"):
            with self.subTest(tier_rule=tier_rule):
                self.assertEqual(
                    sm.disposition_of(sm.STATE_OPEN, tier_rule, "duplicate", sm.TierInputs(public_client_key=True)),
                    ("excluded", None))
        self.assertEqual(sm.disposition_of(sm.STATE_DUPLICATE, "", None, sm.TierInputs()), ("excluded", None))


class TestItTeachesNoDetector(unittest.TestCase):
    """A "Same as" says where a flaw is counted, not whether the detector was
    right: the priors and the panel's detector counts read Real and False
    positive only."""

    def test_the_priors_read_real_and_false_positive_only(self):
        src = (REPO / "agentic" / "cypherfix_triage" / "fact_queries.py").read_text()
        self.assertIn("AND n.triage_status IN ['confirmed', 'likely_noise']", src)
        self.assertNotIn("'duplicate'", src)

    def test_no_review_is_written_over_it(self):
        self.assertEqual(evidence.not_reviewable_reason(
            state=sm.STATE_DUPLICATE, proven=False,
            decided=evidence.person_decided("duplicate", "human"), source="agent", bundle="x"),
            "decided_by_person")


class _VerdictClient:
    driver = None

    def __init__(self):
        self.calls = []

    def set_human_verdict(self, user_id, project_id, node_id, status, reason, **kwargs):
        self.calls.append((node_id, status, kwargs))
        return {"updated": True, "label": "Vulnerability", "before": {}, "after": {}}


class TestTheAgentVerdictOp(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        import api
        self.api = api
        self.client = _VerdictClient()
        for patch in (mock.patch.object(api, "_triage_graph_client", lambda: self.client),
                      mock.patch.object(api, "master_key_is_weak", lambda: False)):
            patch.start()
            self.addCleanup(patch.stop)

    def req(self, **kw):
        fields = dict(op="human_verdict", user_id="owner-1", project_id="p1", node_id="agent-abc",
                      status="duplicate", duplicate_of="nuclei-sqli-1")
        fields.update(kw)
        return self.api.GraphTriageRequest(**fields)

    async def test_the_target_reaches_the_mixin(self):
        await self.api.graph_triage(self.req(duplicate_of_label="Vulnerability"))
        node_id, status, kwargs = self.client.calls[0]
        self.assertEqual((node_id, status), ("agent-abc", "duplicate"))
        self.assertEqual((kwargs["duplicate_of"], kwargs["duplicate_of_label"]),
                         ("nuclei-sqli-1", "Vulnerability"))
        self.assertIsNotNone(kwargs["combine"], "rescored through combine_layers, never a final written")

    async def test_any_other_verdict_carries_no_target(self):
        await self.api.graph_triage(self.req(status="confirmed", duplicate_of=None))
        self.assertEqual(self.client.calls[0][2]["duplicate_of"], "")

    async def test_a_target_is_refused_anywhere_else(self):
        cases = (dict(status="confirmed"),
                 dict(op="mute"),
                 dict(duplicate_of="not an id!"),
                 dict(duplicate_of_label="Domain"),
                 dict(status="likely_noise", duplicate_of=None, duplicate_of_label="Vulnerability"))
        for case in cases:
            with self.subTest(**case):
                resp = await self.api.graph_triage(self.req(**case))
                self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.client.calls, [])


class TestTheEvalSkipsDuplicates(unittest.TestCase):
    """The finding a duplicate names carries its grade; grading the duplicate
    too would count one flaw twice, at the bottom of the board."""

    def setUp(self):
        sys.path.insert(0, str(REPO / "tooling" / "scripts"))
        import triage_eval
        self.te = triage_eval

    def test_only_a_person_s_duplicate_is_left_out(self):
        self.assertTrue(self.te.is_person_duplicate({"triage_status": "duplicate", "triage_source": "human"}))
        self.assertFalse(self.te.is_person_duplicate({"triage_status": "duplicate", "triage_source": "ai"}))
        self.assertFalse(self.te.is_person_duplicate({"triage_status": "likely_noise", "triage_source": "human"}))

    def test_evaluate_grades_the_named_finding_once(self):
        truth = [{"template": "sqli-x", "grade": 3}, {"agent": "sqli", "grade": 3}]
        recon = {"id": "n1", "source": "nuclei", "template_id": "sqli-x", "triage_status": "unreviewed"}
        duplicate = {"id": "agent-1", "source": "agent", "category": "sqli",
                     "triage_status": "duplicate", "triage_source": "human"}
        self.assertEqual(self.te.grade_of(duplicate, truth), 3, "the truth file does grade it")
        with_duplicate = self.te.evaluate([recon, duplicate], truth)
        self.assertEqual(with_duplicate, self.te.evaluate([recon], truth))
        self.assertEqual((with_duplicate["graded"], [r["id"] for r in with_duplicate["ranks"]]), (1, ["n1"]))


class TestTheMixinsLists(unittest.TestCase):
    """The mixin's own copies of the decision lists (graph_db cannot import
    the agent's model)."""

    def test_they_equal_the_model_s(self):
        from graph_db.mixins.recon import triage_mixin as tm
        self.assertEqual(tm._DECISIONS, sm.DECISION_STATUSES)
        self.assertIn("duplicate", tm.VALID_TRIAGE_STATUS)
        self.assertIn(sm.STATE_DUPLICATE, tm.VALID_TRIAGE_STATE)
        self.assertEqual(re.findall(r"'(\w+)'", tm._PERSON_DECIDED.split("IN")[-1]),
                         list(sm.DECISION_STATUSES))


if __name__ == "__main__":
    unittest.main()
