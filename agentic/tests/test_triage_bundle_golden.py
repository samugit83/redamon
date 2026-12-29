"""Every existing source's evidence bundle, byte for byte.

A review is valid only while its evidence hash equals the finding's current
one, and the hash is `bundle_hash(build_bundle(row))`. Adding a source's branch
to `_build` (as the agent's own findings' did) must leave every other
bundle exactly as it was, or every stored review of that source expires at the
next run and is paid for again.

fixtures/triage_bundle_golden.json holds one row per branch of `_build` with
the bundle, its hash and the legacy (v3.1) bundle, generated from the
evidence.py BEFORE the agent branch existed. Regenerate it only for a
deliberate bundle change, together with a REVIEW_PROMPT_VERSION decision.

Run: ./agentic/run_tests.sh tests/test_triage_bundle_golden.py
"""

import json
import os
import sys
import unittest

_TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_TESTS))

from cypherfix_triage import evidence  # noqa: E402

with open(os.path.join(_TESTS, "fixtures", "triage_bundle_golden.json"), encoding="utf-8") as fh:
    GOLDEN = json.load(fh)


class TestEveryExistingBundleIsUnchanged(unittest.TestCase):
    def test_the_fixture_covers_every_branch(self):
        sources = {case["row"].get("source") for case in GOLDEN.values()}
        labels = {case["row"].get("label") for case in GOLDEN.values()}
        for source in ("nuclei", "gvm", "takeover_scan", "cache_poisoning", "graphql_scan",
                       "ai_attack", "route_exposure", "injection_point_scan", "security_check", "osv"):
            self.assertIn(source, sources)
        for label in ("ExploitGvm", "Secret", "GithubSecret", "GithubSensitiveFile",
                      "MultiscannerFinding", "JsReconFinding", "MalPackageFinding"):
            self.assertIn(label, labels)
        self.assertNotIn("agent", sources)

    def test_the_bundle_and_its_hash(self):
        for name, case in GOLDEN.items():
            with self.subTest(case=name):
                bundle = evidence.build_bundle(case["row"])
                self.assertEqual(bundle, case["bundle"])
                self.assertEqual(evidence.bundle_hash(bundle), case["hash"])

    def test_the_legacy_bundle(self):
        for name, case in GOLDEN.items():
            with self.subTest(case=name):
                self.assertEqual(evidence.build_bundle_legacy(case["row"]), case["legacy_bundle"])


if __name__ == "__main__":
    unittest.main()
