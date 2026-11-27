"""analyzer_dispatch.run_analyzer_job's `recorder` argument (Logs Management, plan §5.2).

Recon passes tool_log.record and the supply-chain scanner its own recorder; both
rely on one contract: called once per job, with keyword arguments tool (the job
mode), argv (the `docker run` it ran), rc, duration_s, stdout, stderr,
timed_out and files ([<work_dir>/out.json]); a recorder that raises is ignored.

No binaries, no network: the runner is injected.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from supply_chain_common import analyzer_dispatch as ad  # noqa: E402

_ARTIFACT = {"schema_version": 1, "mode": "js-dir",
             "packages": [{"purl": "pkg:npm/jquery@3.4.1", "name": "jquery",
                           "version": "3.4.1", "ecosystem": "npm", "source": "retirejs"}],
             "malicious": [], "vulnerable": [], "suspicious": [], "errors": []}
_NET = "redamon-supply-chain-net"


class TestRecorder(unittest.TestCase):

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="sc-recorder-test-")
        self.argvs = []

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _runner(self, exit_code=0, artifact=_ARTIFACT, stdout="ran", stderr="",
                timed_out=False, error=None):
        def run(argv, timeout=None, **_kw):
            self.argvs.append(list(argv))
            if artifact is not None:
                with open(os.path.join(self.work, "out.json"), "w") as fh:
                    json.dump(artifact, fh)
            return {"stdout": stdout, "stderr": stderr, "exit_code": exit_code,
                    "timed_out": timed_out, "error": error}
        return run

    def _job(self, **kw):
        return ad.run_analyzer_job({"mode": "js-dir", "target": "/work/js"}, self.work,
                                   "/host/sc_common", network=_NET, **kw)

    def test_called_once_with_the_argv_it_ran_and_the_contract_keywords(self):
        calls = []
        res = self._job(runner=self._runner(stderr="note"),
                        recorder=lambda **kw: calls.append(kw))
        self.assertIsNone(res["error"])
        self.assertEqual(len(calls), 1)
        (call,) = calls
        self.assertEqual(set(call), {"tool", "argv", "rc", "duration_s", "stdout", "stderr",
                                     "timed_out", "files"})
        (ran,) = self.argvs
        self.assertEqual(call["argv"], ran)
        self.assertEqual(call["argv"], ad.analyzer_docker_argv(self.work, "/host/sc_common",
                                                               network=_NET))
        self.assertEqual(call["tool"], "js-dir")
        self.assertEqual((call["rc"], call["stdout"], call["stderr"], call["timed_out"]),
                         (0, "ran", "note", False))
        self.assertIsInstance(call["duration_s"], float)
        self.assertGreaterEqual(call["duration_s"], 0.0)
        self.assertEqual(call["files"], [os.path.join(self.work, "out.json")])

    def test_the_artifact_is_still_on_disk_when_the_recorder_runs(self):
        seen = []

        def recorder(**kw):
            with open(kw["files"][0]) as fh:
                seen.append(json.load(fh)["mode"])

        self._job(runner=self._runner(), recorder=recorder)
        self.assertEqual(seen, ["js-dir"])

    def test_a_timeout_is_recorded_with_no_exit_code(self):
        calls = []
        res = self._job(runner=self._runner(exit_code=None, artifact=None, stdout="partial",
                                            timed_out=True, error="timeout after 600s"),
                        recorder=lambda **kw: calls.append(kw))
        self.assertIsNone(res["artifact"])
        (call,) = calls
        self.assertIsNone(call["rc"])
        self.assertTrue(call["timed_out"])
        self.assertEqual(call["stdout"], "partial")

    def test_the_network_checks_before_the_job_are_not_recorded(self):
        calls = []
        ad.run_analyzer_job({"mode": "purls", "target": "/work"}, self.work, "/host/sc_common",
                            runner=self._runner(), recorder=lambda **kw: calls.append(kw))
        self.assertEqual(len(self.argvs), 2, "network inspect, then the job")
        self.assertEqual(self.argvs[0][:3], ["docker", "network", "inspect"])
        (call,) = calls
        self.assertEqual(call["argv"], self.argvs[1])
        self.assertEqual(call["tool"], "purls")

    def test_a_recorder_that_raises_changes_nothing(self):
        plain = self._job(runner=self._runner(exit_code=3, stderr="boom"))

        def boom(**_kw):
            raise RuntimeError("detail disk gone")

        recorded = self._job(runner=self._runner(exit_code=3, stderr="boom"), recorder=boom)
        self.assertEqual(recorded, plain)
        self.assertIn("analyzer exit 3: boom", recorded["error"])

    def test_no_recorder_is_the_previous_behaviour(self):
        res = self._job(runner=self._runner())
        self.assertIsNone(res["error"])
        self.assertEqual(len(res["artifact"]["packages"]), 1)


if __name__ == "__main__":
    unittest.main()
