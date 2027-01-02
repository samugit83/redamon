"""Injection point triage: tiers, classes, review skip and grouping.

A lead sits at the T4 floor until a proof-typed CONFIRMS edge promotes it. Its
class is read from `type`, the only one of its properties the scorer's fixed
projection carries.
"""

import re
import unittest

import agentic.cypherfix_triage.score_model as sm
from agentic.cypherfix_triage import evidence, fact_queries, grouping

#: injection_class (stored as `type` too) -> (class, likelihood, impact, capped)
CLASSES = {
    "sql_injection": ("sqli", 0.7, 0.75, False),
    "query_injection": ("sqli", 0.7, 0.75, False),
    "template_injection": ("ssti", 0.7, 0.75, False),
    "ssrf": ("ssrf", 0.7, 0.75, False),
    "nosql_injection": ("nosql_injection", 0.7, 0.75, False),
    "ldap_injection": ("ldap_injection", 0.7, 0.75, False),
    "xpath_injection": ("xpath_injection", 0.7, 0.75, False),
    "open_redirect": ("open_redirect", 0.3, 0.3, True),
    "verbose_error": ("info_disclosure", 0.3, 0.3, True),
}


def _projected_row(**values) -> dict:
    """A row with EXACTLY the projection's keys, as the scorer receives it."""
    query = next(q for q in fact_queries.FINDING_QUERIES if q["name"] == "vulnerabilities")["query"]
    row = {alias: None for alias in re.findall(r"\bAS (\w+)", query)}
    unknown = set(values) - set(row)
    assert not unknown, f"not in the projection: {unknown}"
    row.update(values)
    return row


def _lead(**over):
    base = {"id": "ip1", "label": "Vulnerability", "source": "injection_point_scan", "severity": "info",
            "type": "nosql_injection", "matched_at": "http://h1/shop/search"}
    base.update(over)
    return _projected_row(**base)


class TestDetectorKey(unittest.TestCase):
    def test_a_false_positive_teaches_only_its_own_class(self):
        guessed, tested = _lead(type="ssrf"), _lead(type="sql_injection")
        self.assertEqual(sm.detector_key(guessed), "injection_point_scan:ssrf")
        noisy = sm.ProjectFacts(detector_labels={sm.detector_key(guessed): {"real": 0, "fp": 30}})
        self.assertLess(sm.confidence(guessed, noisy).value, sm.confidence(guessed, sm.ProjectFacts()).value)
        self.assertEqual(sm.confidence(tested, noisy).value, sm.confidence(tested, sm.ProjectFacts()).value)


class TestTiering(unittest.TestCase):
    def test_confidence_row(self):
        self.assertEqual(sm.CONFIDENCE_BY_SOURCE["injection_point_scan"], 0.75)

    def test_a_pending_lead_of_any_class_is_t4(self):
        for kind in set(CLASSES) - {"open_redirect", "verbose_error"}:
            with self.subTest(kind=kind):
                result = sm.score(_lead(type=kind), sm.ProjectFacts(live_hosts={"h1"}))
                self.assertEqual(result.tier, "T4")

    def test_a_proven_lead_is_t1(self):
        self.assertEqual(sm.score(_lead(), sm.ProjectFacts(proven_finding_ids={"ip1"})).tier, "T1")

    def test_what_recon_proves_itself_never_outranks_a_proven_lead(self):
        proven = sm.score(_lead(), sm.ProjectFacts(proven_finding_ids={"ip1"}))
        for kind in ("open_redirect", "verbose_error"):
            with self.subTest(kind=kind):
                result = sm.score(_lead(type=kind, severity="low"), sm.ProjectFacts(live_hosts={"h1"}))
                self.assertIn(result.tier, ("T3", "T4"))
                self.assertLess(result.score, proven.score)


class TestClasses(unittest.TestCase):
    def test_one_class_per_type(self):
        self.assertEqual(set(sm.INJECTION_POINT_CLASSES), set(CLASSES))
        for kind, (name, likelihood, impact, capped) in CLASSES.items():
            with self.subTest(kind=kind):
                klass = sm._class_for(_lead(type=kind))
                self.assertEqual((klass.name, klass.likelihood, klass.impact, klass.caps_impact),
                                 (name, likelihood, impact, capped))

    def test_nosql_is_not_read_as_sql(self):
        """The exploitable-class loop matches substrings, and `nosql_injection`
        holds `sql_injection`: another scanner's finding still goes that way."""
        self.assertEqual(sm._class_for(_lead(type="nosql_injection")).name, "nosql_injection")
        self.assertIn("sql", sm._class_for({"label": "Vulnerability", "source": "nuclei",
                                            "type": "nosql_injection"}).name)

    def test_an_unknown_type_falls_back(self):
        self.assertIs(sm._class_for(_lead(type="something_new")), sm.CLASS_DEFAULT)
        self.assertIs(sm._class_for(_lead(type=None)), sm.CLASS_DEFAULT)


class TestReview(unittest.TestCase):
    def test_the_builtin_review_never_judges_a_lead(self):
        self.assertIn("injection_point_scan", evidence.SKIP_REVIEW_SOURCES)


class TestGrouping(unittest.TestCase):
    def _key(self, **finding):
        return grouping.group_key({"source": "injection_point_scan", "id": "x", **finding})

    def test_the_fields_of_one_page_are_one_group(self):
        a = grouping.group_key(_lead(id="a", type="sql_injection", matched_at="http://a.example/shop/search"))
        b = grouping.group_key(_lead(id="b", type="sql_injection", matched_at="http://a.example/shop/search"))
        self.assertEqual(a, b)
        self.assertEqual(a, "injection:sql_injection:a.example:/shop/search")

    def test_another_class_host_or_page_is_another_group(self):
        base = self._key(type="ssrf", matched_at="http://a.example/hook")
        for other in ({"type": "sql_injection", "matched_at": "http://a.example/hook"},
                      {"type": "ssrf", "matched_at": "http://b.example/hook"},
                      {"type": "ssrf", "matched_at": "http://a.example/feed"}):
            with self.subTest(**other):
                self.assertNotEqual(base, self._key(**other))

    def test_id_segments_collapse(self):
        keys = {self._key(type="ssrf", matched_at=f"http://h/orders/{seg}/hook") for seg in ("42", "43")}
        self.assertEqual(keys, {"injection:ssrf:h:/orders/:id/hook"})

    def test_never_raises_on_missing_fields(self):
        self.assertTrue(self._key())
        self.assertTrue(self._key(type="ssrf", matched_at="http://[bad"))
        self.assertTrue(self._key(matched_at=None, type=None))


if __name__ == "__main__":
    unittest.main()
