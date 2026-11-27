"""The chain-end mute-rule sweep over the agent's own findings.

What is pinned:
  - the project's exemptions reach apply_node_filters with the rules, scoped to
    the agent's source and to what the chain touched since it started, under a
    deadline;
  - no sweep when the rules are not armed, when the project has no filters,
    when the filters arrive without their exemptions list, and when the
    project's owner is not the sweep's tenant;
  - it never raises, and a failed queueing never leaks a queue slot;
  - it never runs on the chain writer's thread: the writer only hands it off,
    after the writes queued before it, and returns at once.

Run: ./agentic/run_tests.sh tests/test_chain_end_sweep.py
"""
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orchestrator_helpers import chain_end_sweep as ces  # noqa: E402

TENANT, PROJECT, CHAIN = "owner-1", "p1", "session-1"
STARTED = "2026-11-20T10:00:00Z"
ARMED = {
    "mode": "denylist", "applyToScans": True, "revision": 4,
    "rules": {"version": 1, "kinds": {"vuln.agent": {"enabled": True, "action": "mute", "rules": []}}},
    "exemptions": [["Vulnerability", "agent-a1"], ["Secret", "s9"]],
}
PROJECT_ANSWER = {"id": PROJECT, "userId": TENANT, "nodeFilter": ARMED}
STATS = {"ok": True, "partial": False,
         "totals": {"muted": 2, "unmuted": 1, "guarded": 1, "exempt": 1, "scanned": 9},
         "kinds": {"vuln.agent": {"rules": {"r1": {"samples": [{"name": "FINDING-TEXT"}]}}}}}


class FakeSession:
    def __init__(self, started):
        self.started = started
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, query, **params):
        self.calls.append((query, params))
        started = self.started

        class Result:
            def single(self_inner):
                return {"started": started} if started is not None else None
        return Result()


class FakeClient:
    def __init__(self, started=STARTED, stats=None, raises=None):
        self.session = FakeSession(started)
        self.driver = mock.Mock()
        self.driver.session.return_value = self.session
        self.applied = []
        self.stats = stats if stats is not None else STATS
        self.raises = raises
        self.threads = []

    def apply_node_filters(self, *args, **kwargs):
        self.threads.append(threading.current_thread().name)
        self.applied.append((args, kwargs))
        if self.raises:
            raise self.raises
        return self.stats


def answer(node_filter=ARMED, **over):
    return {**PROJECT_ANSWER, "nodeFilter": node_filter, **over}


def sweep(fetch_result=None, client=None, **kwargs):
    client = client or FakeClient()
    fetch = mock.Mock(return_value=PROJECT_ANSWER if fetch_result is None else fetch_result)
    out = ces.run_chain_end_sweep(TENANT, PROJECT, CHAIN, fetch=fetch,
                                  client_factory=lambda: client, **kwargs)
    return out, client, fetch


class TheSweepCarriesTheExemptions(unittest.TestCase):
    def test_the_exemptions_rules_scope_and_deadline_reach_the_sweep(self):
        before = time.monotonic()
        out, client, fetch = sweep()
        fetch.assert_called_once_with(PROJECT)
        [(args, kwargs)] = client.applied
        self.assertEqual(args, (TENANT, PROJECT, {"mode": "denylist", "rules": ARMED["rules"]}))
        self.assertEqual(kwargs["exemptions"], [("Vulnerability", "agent-a1"), ("Secret", "s9")])
        self.assertEqual(kwargs["sources"], ["agent"])
        self.assertEqual(kwargs["touched_since"], STARTED)
        self.assertGreater(kwargs["deadline"], before)
        self.assertLessEqual(kwargs["deadline"], time.monotonic() + ces.SWEEP_DEADLINE_S)
        self.assertEqual(out, {"revision": 4, "partial": False, "muted": 2, "unmuted": 1,
                               "guarded": 1, "exempt": 1, "scanned": 9})

    def test_the_chain_start_is_read_for_this_tenant_only(self):
        _, client, _ = sweep()
        [(query, params)] = client.session.calls
        self.assertIn("AttackChain {chain_id: $chain_id, user_id: $user_id, project_id: $project_id}", query)
        self.assertEqual(params, {"chain_id": CHAIN, "user_id": TENANT, "project_id": PROJECT})

    def test_the_summary_carries_counts_never_finding_text(self):
        out, _, _ = sweep()
        self.assertNotIn("FINDING-TEXT", repr(out))

    def test_rules_the_sweep_could_not_use_are_an_error_not_counts(self):
        out, _, _ = sweep(client=FakeClient(stats={"ok": False, "error": "rules unusable: x"}))
        self.assertEqual(out, {"error": "rules unusable: x", "revision": 4})


class NoSweepWithoutArmedRulesAndExemptions(unittest.TestCase):
    def test_rules_not_active_on_new_scans_sweep_nothing(self):
        out, client, _ = sweep(fetch_result=answer({**ARMED, "applyToScans": False}))
        self.assertEqual(out, {"skipped": "not armed"})
        self.assertEqual(client.applied, [])
        self.assertEqual(client.session.calls, [])

    def test_a_project_with_no_filters_sweeps_nothing(self):
        out, client, _ = sweep(fetch_result=answer(None))
        self.assertEqual(out, {"skipped": "not armed"})
        self.assertEqual(client.applied, [])

    def test_filters_without_their_exemptions_list_are_refused_never_read_as_none(self):
        for payload in ({k: v for k, v in ARMED.items() if k != "exemptions"},
                        {**ARMED, "exemptions": None}, {**ARMED, "exemptions": "agent-a1"}):
            with self.subTest(exemptions=payload.get("exemptions", "missing")):
                response = mock.Mock()
                response.json.return_value = answer(payload)
                client = FakeClient()
                with mock.patch("requests.get", return_value=response):
                    out = ces.run_chain_end_sweep(TENANT, PROJECT, CHAIN,
                                                  client_factory=lambda: client)
                self.assertIn("without their exemptions", out["error"])
                self.assertEqual(client.applied, [])

    def test_a_project_another_owner_holds_now_is_refused(self):
        # The project changed hands while the chat ran: the sweep's tenant no
        # longer owns that graph, and its rules are no longer that tenant's.
        for owner in ("someone-else", None, ""):
            with self.subTest(owner=owner):
                out, client, _ = sweep(fetch_result=answer(userId=owner))
                self.assertEqual(out, {"refused": "tenant_mismatch"})
                self.assertEqual(client.applied, [])
                self.assertEqual(client.session.calls, [])

    def test_no_chain_start_means_no_sweep_rather_than_the_whole_project(self):
        out, client, _ = sweep(client=FakeClient(started=None))
        self.assertEqual(out, {"skipped": "no chain start"})
        self.assertEqual(client.applied, [])

    def test_no_tenant_reads_nothing(self):
        fetch = mock.Mock(return_value=PROJECT_ANSWER)
        for ids in (("", PROJECT, CHAIN), (TENANT, "", CHAIN), (TENANT, PROJECT, "")):
            self.assertEqual(ces.run_chain_end_sweep(*ids, fetch=fetch,
                                                     client_factory=FakeClient),
                             {"skipped": "no tenant"})
        fetch.assert_not_called()


class TheFetch(unittest.TestCase):
    def test_it_reads_the_project_with_the_internal_key(self):
        response = mock.Mock()
        response.json.return_value = PROJECT_ANSWER
        with mock.patch.dict("os.environ", {"INTERNAL_API_KEY": "k" * 32}), \
                mock.patch("requests.get", return_value=response) as get:
            self.assertEqual(ces.fetch_project(PROJECT, "http://webapp:3000/"), PROJECT_ANSWER)
        get.assert_called_once_with("http://webapp:3000/api/projects/p1",
                                    headers={"X-Internal-Key": "k" * 32},
                                    timeout=ces.FETCH_TIMEOUT_S)
        response.raise_for_status.assert_called_once_with()

    def test_no_node_filter_is_none_and_a_whole_one_is_returned(self):
        self.assertIsNone(ces.node_filter_of(answer(None)))
        self.assertEqual(ces.node_filter_of(PROJECT_ANSWER), ARMED)


class ItNeverRaises(unittest.TestCase):
    def test_a_failed_fetch_is_an_error(self):
        client = FakeClient()
        fetch = mock.Mock(side_effect=OSError("connection refused"))
        out = ces.run_chain_end_sweep(TENANT, PROJECT, CHAIN, fetch=fetch,
                                      client_factory=lambda: client)
        self.assertEqual(out, {"error": "connection refused"})
        self.assertEqual(client.applied, [])

    def test_a_failed_sweep_is_an_error(self):
        out, _, _ = sweep(client=FakeClient(raises=RuntimeError("deadlock")))
        self.assertEqual(out, {"error": "deadlock"})

    def test_a_client_that_cannot_be_built_is_an_error(self):
        def broken():
            raise RuntimeError("neo4j down")
        out = ces.run_chain_end_sweep(TENANT, PROJECT, CHAIN,
                                      fetch=mock.Mock(return_value=PROJECT_ANSWER),
                                      client_factory=broken)
        self.assertEqual(out, {"error": "neo4j down"})


class NeverOnTheWriterThread(unittest.TestCase):
    def setUp(self):
        self.writer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="chain-graph-writer")

    def tearDown(self):
        self.writer.shutdown(wait=True)

    def test_the_writer_only_hands_off_and_the_sweep_runs_on_its_own_worker(self):
        release = threading.Event()
        fetched_on = []

        def slow_fetch(project_id):
            fetched_on.append(threading.current_thread().name)
            release.wait(5)
            return PROJECT_ANSWER

        client = FakeClient()
        handed = []

        def submit(fn):
            future = self.writer.submit(fn)
            handed.append(future)
            return future

        ces.queue_behind_writes(submit, TENANT, PROJECT, CHAIN, fetch=slow_fetch,
                                client_factory=lambda: client)
        # The writer's job returns while the sweep is still blocked in its fetch.
        handed[0].result(timeout=5)
        self.assertEqual(client.applied, [])
        release.set()
        deadline = time.monotonic() + 5
        while (ces.pending_sweeps() or not client.applied) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(client.applied), 1)
        for name in fetched_on + client.threads:
            self.assertTrue(name.startswith("chain-end-sweep"), name)
            self.assertFalse(name.startswith("chain-graph-writer"), name)

    def test_the_hand_off_waits_behind_the_writes_queued_before_it(self):
        order = []
        gate = threading.Event()
        self.writer.submit(lambda: (gate.wait(5), order.append("promotion")))

        def fetch(project_id):
            order.append("sweep")
            return PROJECT_ANSWER

        ces.queue_behind_writes(self.writer.submit, TENANT, PROJECT, CHAIN, fetch=fetch,
                                client_factory=FakeClient)
        time.sleep(0.05)
        self.assertEqual(order, [])
        gate.set()
        deadline = time.monotonic() + 5
        while len(order) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(order, ["promotion", "sweep"])

    def test_a_full_writer_backlog_queues_the_sweep_directly(self):
        client = FakeClient()
        done = threading.Event()
        real = ces.run_chain_end_sweep

        def run(*args, **kwargs):
            try:
                return real(*args, **kwargs)
            finally:
                done.set()

        with mock.patch.object(ces, "run_chain_end_sweep", side_effect=run):
            ces.queue_behind_writes(lambda fn: None, TENANT, PROJECT, CHAIN,
                                    fetch=mock.Mock(return_value=PROJECT_ANSWER),
                                    client_factory=lambda: client)
            self.assertTrue(done.wait(5))
        self.assertEqual(len(client.applied), 1)

    def test_a_failed_queueing_gives_its_slot_back(self):
        # Every failed submit used to keep its slot, so after MAX_PENDING_SWEEPS of
        # them every later sweep was dropped.
        broken = mock.Mock()
        broken.submit.side_effect = RuntimeError("cannot schedule new futures after shutdown")
        before = ces.pending_sweeps()
        with mock.patch.object(ces, "_get_pool", return_value=broken):
            for _ in range(ces.MAX_PENDING_SWEEPS + 5):
                self.assertIsNone(ces.schedule_chain_end_sweep(
                    TENANT, PROJECT, CHAIN, fetch=mock.Mock(), client_factory=FakeClient))
        self.assertEqual(broken.submit.call_count, ces.MAX_PENDING_SWEEPS + 5)
        self.assertEqual(ces.pending_sweeps(), before)
        client = FakeClient()
        future = ces.schedule_chain_end_sweep(TENANT, PROJECT, CHAIN,
                                              fetch=mock.Mock(return_value=PROJECT_ANSWER),
                                              client_factory=lambda: client)
        self.assertIsNotNone(future)
        future.result(timeout=5)
        self.assertEqual(len(client.applied), 1)

    def test_a_backlog_of_sweeps_drops_rather_than_grows(self):
        with mock.patch.object(ces, "_pending", ces.MAX_PENDING_SWEEPS):
            self.assertIsNone(ces.schedule_chain_end_sweep(TENANT, PROJECT, CHAIN,
                                                           fetch=mock.Mock(), client_factory=FakeClient))


if __name__ == "__main__":
    unittest.main()
