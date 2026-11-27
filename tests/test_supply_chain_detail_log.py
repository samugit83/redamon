"""The supply-chain scan's analyzer-job recorder (scanners/supply_chain_scan/main.py).

At Verbose each analyzer job is one line in <detail>/tools.jsonl, recon's tool_log
line plus the artifact's size, with header values and credential-flag arguments
masked; at Debug the job's artifact is copied too; both stop at their caps with a
marker; nothing at normal, nothing printed, and nothing raises.

`run_analyzer_job` is faked to the recorder contract it takes (step P4-B): it calls
`recorder(tool=, argv=, rc=, duration_s=, stdout=, stderr=, timed_out=, files=)`
once per job.
"""

import io
import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
for p in (str(REPO_ROOT), str(REPO_ROOT / "scanners")):
    if p not in sys.path:
        sys.path.insert(0, p)

import graph_db  # noqa: E402
from supply_chain_common import analyzer_dispatch, intel  # noqa: E402
from supply_chain_common.artifact import empty_artifact  # noqa: E402
from supply_chain_scan import main as sc_main  # noqa: E402

ARTIFACT = {"tool": "guarddog", "suspicious": [], "note": "x" * 200}


class _Graph:
    def __call__(self, *a, **k):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def verify_connection(self):
        return False


class _Runner:
    """The offline OSV pass, faked: one malicious npm package, so deep analysis
    has a job to send."""

    def __init__(self, **_kw):
        self.stats = {"packages": 1, "malicious": 1, "vulnerable": 0}

    def run(self):
        art = empty_artifact("lockfile")
        art["malicious"].append({
            "name": "left-pad-evil", "version": "1.0.0", "ecosystem": "npm",
            "purl": "pkg:npm/left-pad-evil@1.0.0", "advisory_id": "MAL-1",
            "severity": "high", "confidence": "malicious"})
        return art


class RecorderTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.folder = self.tmp / "detail"
        self.folder.mkdir()
        self.artifact = self.tmp / "work" / "out.json"
        self.artifact.parent.mkdir()
        self.artifact.write_text(json.dumps(ARTIFACT))

    def env(self, level, folder=None, **extra):
        values = {"REDAMON_LOG_LEVEL": level,
                  "REDAMON_DETAIL_DIR": str(self.folder if folder is None else folder)}
        values.update(extra)
        return mock.patch.dict(os.environ, values)

    def record(self, recorder, **overrides):
        call = {"tool": "purls", "argv": ["docker", "run", "--rm", "img", "sc-analyze"],
                "rc": 0, "duration_s": 1.23456, "stdout": "ok", "stderr": "warn",
                "timed_out": False, "files": [str(self.artifact)]}
        call.update(overrides)
        recorder(**call)

    def lines(self):
        path = self.folder / "tools.jsonl"
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


class TestWhenItRecords(RecorderTestCase):
    def test_normal_and_a_missing_folder_record_nothing(self):
        with self.env("normal"):
            self.assertIsNone(sc_main._JobRecorder.from_env())
        with self.env("verbose", folder=self.tmp / "absent"):
            self.assertIsNone(sc_main._JobRecorder.from_env())
        with self.env("verbose"):
            self.assertIsNotNone(sc_main._JobRecorder.from_env())


class TestTheLine(RecorderTestCase):
    def test_verbose_writes_one_tool_log_line_per_job_and_no_artifact(self):
        out = io.StringIO()
        with self.env("verbose"), redirect_stdout(out):
            recorder = sc_main._JobRecorder.from_env()
            self.record(recorder, stderr="e" * 6000)
            self.record(recorder, rc=None, timed_out=True, files=[])
        self.assertEqual(out.getvalue(), "")
        first, second = self.lines()
        self.assertEqual(set(first), {"seq", "tool", "argv", "rc", "timed_out", "duration_s",
                                      "stdout_bytes", "stderr_tail", "artifact_bytes"})
        self.assertEqual((first["seq"], first["tool"], first["rc"]), (1, "purls", 0))
        self.assertEqual(first["argv"], ["docker", "run", "--rm", "img", "sc-analyze"])
        self.assertEqual(first["duration_s"], 1.235)
        self.assertEqual(first["stdout_bytes"], 2)
        self.assertEqual(len(first["stderr_tail"]), 4096)
        self.assertEqual(first["artifact_bytes"], self.artifact.stat().st_size)
        self.assertEqual((second["seq"], second["rc"], second["timed_out"]), (2, None, True))
        self.assertIsNone(second["artifact_bytes"])
        self.assertEqual(sorted(os.listdir(self.folder)), ["tools.jsonl"])

    def test_header_values_and_credential_arguments_are_masked(self):
        argv = ["tool", "-H", "Authorization: Bearer abc123", "--header=X-Api-Key: k3y",
                "--token", "t0k", "--api-key=s3cr3t", "-auth", "user:pw",
                "-e", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db", "--target", "/work"]
        with self.env("verbose"):
            self.record(sc_main._JobRecorder.from_env(), argv=argv)
        self.assertEqual(self.lines()[0]["argv"], [
            "tool", "-H", "Authorization: [REDACTED]", "--header=X-Api-Key: [REDACTED]",
            "--token", "[REDACTED]", "--api-key=[REDACTED]", "-auth", "[REDACTED]",
            "-e", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db", "--target", "/work"])
        text = (self.folder / "tools.jsonl").read_text()
        for secret in ("abc123", "k3y", "t0k", "s3cr3t", "user:pw"):
            self.assertNotIn(secret, text)

    def test_debug_also_copies_the_artifact(self):
        with self.env("debug"):
            self.record(sc_main._JobRecorder.from_env())
        copy = self.folder / "1_purls_out.json"
        self.assertEqual(copy.read_bytes(), self.artifact.read_bytes())
        self.assertEqual(self.lines()[0]["tool"], "purls")


class TestCaps(RecorderTestCase):
    def test_an_artifact_over_the_file_cap_is_cut_with_a_marker(self):
        self.artifact.write_text(json.dumps({"blob": "z" * 5000}))
        with self.env("debug", LOGS_DETAIL_MAX_FILE_MB="0.002"):
            self.record(sc_main._JobRecorder.from_env())
        copy = (self.folder / "1_purls_out.json").read_bytes()
        self.assertLessEqual(len(copy), int(0.002 * 1024 * 1024))
        self.assertIn(b"detail cap reached", copy)

    def test_tools_jsonl_stops_at_its_cap_with_a_json_marker(self):
        with self.env("verbose", LOGS_DETAIL_MAX_FILE_MB="0.002"):
            recorder = sc_main._JobRecorder.from_env()
            for _ in range(40):
                self.record(recorder, stderr="e" * 300)
        data = (self.folder / "tools.jsonl").read_bytes()
        self.assertLessEqual(len(data), int(0.002 * 1024 * 1024))
        lines = self.lines()
        self.assertEqual(lines[-1], {"capped": True})
        self.assertLess(len(lines), 40)

    def test_less_room_than_the_marker_still_writes_what_fits_of_it(self):
        limit = int(0.004 * 1024 * 1024)
        (self.folder / "scanner.log").write_bytes(b"x" * (limit - 10))
        with self.env("verbose", LOGS_DETAIL_MAX_RUN_MB="0.004"):
            recorder = sc_main._JobRecorder.from_env()
            self.record(recorder)
            self.record(recorder)
        marker = json.dumps({"capped": True}).encode() + b"\n"
        self.assertEqual((self.folder / "tools.jsonl").read_bytes(), marker[:10])

    def test_no_room_at_all_creates_no_file(self):
        limit = int(0.004 * 1024 * 1024)
        (self.folder / "scanner.log").write_bytes(b"x" * limit)
        with self.env("debug", LOGS_DETAIL_MAX_RUN_MB="0.004"):
            self.record(sc_main._JobRecorder.from_env())
        self.assertEqual(sorted(os.listdir(self.folder)), ["scanner.log"])

    def test_the_run_cap_counts_every_file_in_the_folder(self):
        (self.folder / "scanner.log").write_bytes(b"x" * 4000)
        self.artifact.write_text(json.dumps({"blob": "z" * 3000}))
        with self.env("debug", LOGS_DETAIL_MAX_RUN_MB="0.005"):
            self.record(sc_main._JobRecorder.from_env())
        total = sum(p.stat().st_size for p in self.folder.iterdir())
        self.assertLessEqual(total, int(0.005 * 1024 * 1024))


class TestNeverRaises(RecorderTestCase):
    def test_bad_input_and_a_vanished_folder_are_swallowed(self):
        with self.env("debug"):
            recorder = sc_main._JobRecorder.from_env()
            self.record(recorder, argv=None, files=["/nonexistent/out.json"], duration_s=None)
            for p in self.folder.iterdir():
                p.unlink()
            self.folder.rmdir()
            self.record(recorder)


class TestThroughTheScan(RecorderTestCase):
    """run_supply_chain_scan with the OSV pass, the analyzer and the graph faked: the
    recorder reaches run_analyzer_job only at Verbose / Debug, and stdout is the
    same at every level."""

    def scan(self, level):
        jobs = []

        def run_analyzer_job(job, work_dir, sc_common, **kwargs):
            jobs.append(kwargs)
            out = os.path.join(work_dir, "out.json")
            with open(out, "w") as fh:
                json.dump(ARTIFACT, fh)
            recorder = kwargs.get("recorder")
            if recorder:
                recorder(tool=job["mode"], argv=["docker", "run", "img", "sc-analyze"],
                         rc=0, duration_s=0.5, stdout="", stderr="", timed_out=False,
                         files=[out])
            return {"artifact": empty_artifact("purls"), "exit_code": 0, "error": None}

        settings = {"SUPPLY_CHAIN_INPUT_MODE": "upload", "SUPPLY_CHAIN_SBOM_FILE": "lock.json",
                    "SUPPLY_CHAIN_DEEP_ANALYSIS_ENABLED": True}
        out = io.StringIO()
        with self.env(level, SUPPLY_CHAIN_OUTPUT_DIR=str(self.tmp / "out")), \
                mock.patch.object(sc_main, "get_setting",
                                  side_effect=lambda k, d=None: settings.get(k, d)), \
                mock.patch.object(sc_main, "SupplyChainRunner", _Runner), \
                mock.patch.object(analyzer_dispatch, "run_analyzer_job", run_analyzer_job), \
                mock.patch.object(analyzer_dispatch, "new_work_dir",
                                  side_effect=lambda **_k: tempfile.mkdtemp(dir=self.tmp)), \
                mock.patch.object(intel, "load_intel",
                                  return_value=types.SimpleNamespace(available=True)), \
                mock.patch.object(intel, "enrich_findings"), \
                mock.patch.object(graph_db, "Neo4jClient", _Graph()), \
                redirect_stdout(out):
            result = sc_main.run_supply_chain_scan("p1")
        listing = sorted(os.listdir(self.folder))
        for p in self.folder.iterdir():
            p.unlink()
        return result, out.getvalue(), jobs, listing

    def test_stdout_is_byte_identical_at_every_level(self):
        normal = self.scan("normal")
        self.assertIn("Deep analysis:  scanned=1", normal[1])
        for level in ("verbose", "debug"):
            with self.subTest(level=level):
                self.assertEqual(self.scan(level)[1], normal[1])

    def test_the_recorder_is_passed_only_when_there_is_detail(self):
        _r, _out, jobs, listing = self.scan("normal")
        self.assertNotIn("recorder", jobs[0])
        self.assertEqual(listing, [])
        _r, _out, jobs, listing = self.scan("verbose")
        self.assertIsInstance(jobs[0]["recorder"], sc_main._JobRecorder)
        self.assertTrue(jobs[0]["allow_registry_egress"], "the job's own arguments still pass")
        self.assertEqual(listing, ["tools.jsonl"])
        self.assertEqual(self.scan("debug")[3], ["1_purls_out.json", "tools.jsonl"])

    def test_the_real_dispatch_records_the_analyzer_argv_it_built(self):
        """Through the real run_analyzer_job: only the docker call is faked."""
        argvs = []
        written = json.dumps(empty_artifact("purls")).encode()

        def run_argv(argv, timeout=None, **_kw):
            if argv[:3] == ["docker", "network", "inspect"]:
                return {"exit_code": 0}
            argvs.append(list(argv))
            work = next(a.rsplit(":", 2)[0] for a in argv if a.endswith(":/work:rw"))
            Path(work, "out.json").write_bytes(written)
            return {"stdout": "analyzed", "stderr": "", "exit_code": 0,
                    "timed_out": False, "error": None}

        work_dir = self.tmp / "job"
        settings = {"SUPPLY_CHAIN_INPUT_MODE": "upload", "SUPPLY_CHAIN_SBOM_FILE": "lock.json",
                    "SUPPLY_CHAIN_DEEP_ANALYSIS_ENABLED": True}

        with self.env("debug", SUPPLY_CHAIN_OUTPUT_DIR=str(self.tmp / "out")), \
                mock.patch.object(sc_main, "get_setting",
                                  side_effect=lambda k, d=None: settings.get(k, d)), \
                mock.patch.object(sc_main, "SupplyChainRunner", _Runner), \
                mock.patch.object(analyzer_dispatch, "run_argv", run_argv), \
                mock.patch.object(analyzer_dispatch, "new_work_dir",
                                  side_effect=lambda **_k: (work_dir.mkdir(), str(work_dir))[1]), \
                mock.patch.object(intel, "load_intel",
                                  return_value=types.SimpleNamespace(available=True)), \
                mock.patch.object(intel, "enrich_findings"), \
                mock.patch.object(graph_db, "Neo4jClient", _Graph()), \
                redirect_stdout(io.StringIO()):
            sc_main.run_supply_chain_scan("p1")
        (line,) = self.lines()
        self.assertEqual(line["argv"], argvs[0])
        self.assertEqual(line["argv"][-4:], ["--job", "/work/job.json", "--out", "/work/out.json"])
        self.assertEqual((line["tool"], line["rc"], line["stdout_bytes"]), ("purls", 0, 8))
        self.assertEqual(line["artifact_bytes"], len(written))
        self.assertEqual((self.folder / "1_purls_out.json").read_bytes(), written)


if __name__ == "__main__":
    unittest.main()
