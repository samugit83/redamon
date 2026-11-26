"""Triage writes the remediation names the webapp reads (CypherFix bug 1).

remediation.py stores `remediationType` and `fixComplexity` on every fix item.
The webapp takes its labels, its icons and its Start CodeFix gate from
webapp/src/lib/cypherfix-vocab.json. When the two disagreed, every package item
(`dependency_upgrade`) showed a raw type and "requires manual intervention"
instead of Start CodeFix. The vitest side is webapp/src/lib/cypherfix-vocab.test.ts.

Run: ./agentic/run_tests.sh tests/test_cypherfix_vocab_parity.py
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cypherfix_triage import remediation  # noqa: E402

_VOCAB = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                      "webapp", "src", "lib", "cypherfix-vocab.json")


def _load():
    with open(_VOCAB, encoding="utf-8") as fh:
        return json.load(fh)


class TestTheTwoListsAgree(unittest.TestCase):
    def setUp(self):
        self.vocab = _load()

    def test_remediation_types_equal_the_webapp_s_in_order(self):
        self.assertEqual(remediation.REMEDIATION_TYPES, tuple(self.vocab["remediationTypes"]))

    def test_fix_complexities_equal_the_webapp_s_in_order(self):
        self.assertEqual(remediation.FIX_COMPLEXITIES, tuple(self.vocab["fixComplexities"]))

    def test_every_default_type_is_one_the_webapp_knows(self):
        for key in ("pkg:lodash", "malpkg:evil", "check:hsts", "secret:abc", "ghfile:x",
                    "cve:cve-2021-0001", "anything:else"):
            with self.subTest(key=key):
                self.assertIn(remediation._default_type(key), self.vocab["remediationTypes"])

    def test_a_package_item_gets_a_type_codefix_can_work_on(self):
        """The bug's visible effect: package items had no Start CodeFix."""
        types = self.vocab["remediationTypes"]
        for key in ("pkg:lodash", "malpkg:evil"):
            with self.subTest(key=key):
                self.assertTrue(types[remediation._default_type(key)]["codefix"])

    def test_a_model_answer_lands_on_a_name_the_webapp_knows(self):
        group = {"key": "pkg:lodash", "members": [{"id": "v1", "host": "a.example.test"}],
                 "live_members": [{"id": "v1"}]}
        row = remediation.build_remediation(group, 1, "run", "acme/app", "main",
                                            prose={"remediationType": "Dependency Upgrade",
                                                   "fixComplexity": "TRIVIAL"})
        self.assertEqual(row["remediationType"], "dependency_upgrade")
        self.assertEqual(row["fixComplexity"], "trivial")
        self.assertIn(row["remediationType"], self.vocab["remediationTypes"])
        self.assertIn(row["fixComplexity"], self.vocab["fixComplexities"])


class TestTheLegacyAliases(unittest.TestCase):
    """The webapp reads the pre-rewrite LLM triage's names through these. A
    name triage writes today must never be an alias, or the webapp would read
    a current row as something else."""

    def setUp(self):
        self.vocab = _load()

    def test_every_alias_lands_on_a_current_name(self):
        aliases = self.vocab["legacyAliases"]
        for legacy, current in aliases["remediationType"].items():
            with self.subTest(legacy=legacy):
                self.assertIn(current, remediation.REMEDIATION_TYPES)
                self.assertNotIn(legacy, remediation.REMEDIATION_TYPES)
        for legacy, current in aliases["fixComplexity"].items():
            with self.subTest(legacy=legacy):
                self.assertIn(current, remediation.FIX_COMPLEXITIES)
                self.assertNotIn(legacy, remediation.FIX_COMPLEXITIES)


if __name__ == "__main__":
    unittest.main()
