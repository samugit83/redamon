"""log_archive.policy: each project's log policy, fetched from the webapp.

What these pin (LOGS_MANAGEMENT §8.4, §10, §14.1):
  * the cache: an answer is reused within CACHE_TTL_S and fetched again after;
  * a failed fetch gives `track` the defaults (on, normal), one warning a minute and
    no new request for RETRY_AFTER_FAILURE_S; `strict=True` (the sweeper) always asks
    and raises PolicyUnavailable;
  * fetch_from_webapp: the request it builds (path, ids, batches, key, timeout), the
    30 columns read back into each group with every value checked again, and an
    answer that is all or nothing;
  * archiver.start installs that fetch before it adopts; a group turned off through
    it tracks nothing, and track records the group's level in the meta.
"""
import asyncio
import json
import logging
import os
import shutil
import tempfile
import unittest
import urllib.parse
from unittest import mock

import container_manager as cm
from log_archive import archiver as arch, layout, policy
from log_archive.policy import GroupPolicy, PolicyCache, PolicyFetchError, PolicyUnavailable
from tests.log_archive_fakes import FakeLogClient, FakeLogContainer, stamp

PID = "p1"
LOG_ID = "0123456789abcdef0123456789abcdef"
WEBAPP = "http://webapp.test:3000"
ENV = {"WEBAPP_API_URL": WEBAPP, "INTERNAL_API_KEY": "test-internal-key"}


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def route_entry(**columns) -> dict:
    """One project as the route answers it: every column at its Prisma default."""
    entry = {"exists": True}
    for stem in policy.COLUMN_STEMS.values():
        entry.update({f"log{stem}Enabled": True, f"log{stem}Level": "normal",
                      f"log{stem}RetentionDays": 30})
    entry.update(columns)
    return entry


# ---------------------------------------------------------------------------
class TestTheCache(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.calls = []

    def cache(self, answer=None, error=None):
        def fetcher(ids):
            self.calls.append(list(ids))
            if error is not None:
                raise error
            return {pid: (answer or {}) for pid in ids}
        return PolicyCache(fetcher, clock=self.clock)

    def test_an_answer_is_reused_for_sixty_seconds_then_fetched_again(self):
        cache = self.cache({"gvm": GroupPolicy(level="verbose")})
        self.assertEqual(cache.policy_for(PID)["gvm"].level, "verbose")
        self.clock.t += 59
        cache.policy_for(PID)
        self.assertEqual(self.calls, [[PID]], "a hit within the minute asks nothing")
        cache.policies_for([PID, "p2"])
        self.assertEqual(self.calls[-1], ["p2"], "only the project not cached is asked")
        self.clock.t += 2
        cache.policy_for(PID)
        self.assertEqual(self.calls[-1], [PID], "stale after sixty seconds")

    def test_every_group_is_answered_and_a_malformed_one_reads_as_the_default(self):
        cache = self.cache({"gvm": GroupPolicy(enabled=False), "recon": GroupPolicy(level="loud"),
                            "nope": GroupPolicy(level="debug"), "agent": "debug"})
        got = cache.policy_for(PID)
        self.assertEqual(set(got), set(layout.GROUPS))
        self.assertFalse(got["gvm"].enabled)
        self.assertEqual((got["recon"], got["agent"]), (policy.DEFAULT_GROUP_POLICY,) * 2)

    def test_a_failed_fetch_gives_track_the_defaults_and_one_warning_a_minute(self):
        cache = self.cache(error=PolicyFetchError("the webapp did not answer the log policies"))
        with self.assertLogs(policy.logger, logging.WARNING) as logged:
            self.assertEqual(cache.policy_for(PID), policy.defaults())
            self.clock.t += 30
            self.assertEqual(cache.policy_for(PID), policy.defaults())
            self.assertEqual(len(self.calls), 1, "no new request within a minute of the failure")
            self.clock.t += 31
            cache.policy_for(PID)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(len(logged.records), 2)
        self.assertIn("the webapp did not answer the log policies", logged.records[0].getMessage())
        self.assertIn("using the defaults (on, normal)", logged.records[0].getMessage())

    def test_strict_always_asks_and_raises_without_falling_back(self):
        cache = self.cache(error=OSError("refused"))
        with self.assertLogs(policy.logger, logging.WARNING):
            cache.policy_for(PID)
        self.clock.t += 1
        with self.assertNoLogs(policy.logger, logging.WARNING):
            with self.assertRaises(PolicyUnavailable):
                cache.policy_for(PID, strict=True)
        self.assertEqual(len(self.calls), 2, "strict asked although the last fetch failed")

    def test_a_success_after_a_failure_counts_at_once(self):
        state = {"down": True}

        def fetcher(ids):
            if state["down"]:
                raise OSError("down")
            return {pid: {"gvm": GroupPolicy(enabled=False)} for pid in ids}

        cache = PolicyCache(fetcher, clock=self.clock)
        with self.assertLogs(policy.logger, logging.WARNING):
            cache.policy_for(PID)
        state["down"] = False
        self.assertFalse(cache.policy_for(PID, strict=True)["gvm"].enabled)
        self.assertFalse(cache.policy_for("p2")["gvm"].enabled, "the failure is forgotten")

    def test_no_fetcher_is_the_defaults_even_when_strict(self):
        cache = PolicyCache(clock=self.clock)
        self.assertEqual(cache.policy_for(PID, strict=True), policy.defaults())


# ---------------------------------------------------------------------------
class TestFetchFromWebapp(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ, ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.requests = []

    def answering(self, answer_for):
        def request_json(url, key, method="GET", payload=None, timeout=15.0, tag="webapp"):
            self.requests.append({"url": url, "key": key, "method": method, "payload": payload,
                                  "timeout": timeout, "tag": tag})
            ids = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["projectIds"][0].split(",")
            return answer_for(ids)
        return mock.patch.object(policy.webapp_client, "request_json", request_json)

    def test_the_request_built_and_the_answer_read(self):
        answer = {"projects": {
            PID: route_entry(logGvmEnabled=False, logReconLevel="debug", logAgentRetentionDays=0,
                             logTriageLevel="verbose", logCodefixRetentionDays=3650),
            "p2": {"exists": False},
        }}
        with self.answering(lambda ids: answer):
            got = policy.fetch_from_webapp([PID, "p2", PID])
        (req,) = self.requests
        parts = urllib.parse.urlsplit(req["url"])
        self.assertEqual(f"{parts.scheme}://{parts.netloc}{parts.path}",
                         f"{WEBAPP}/api/internal/logs/policies")
        self.assertEqual(urllib.parse.parse_qs(parts.query), {"projectIds": [f"{PID},p2"]})
        self.assertEqual((req["key"], req["method"], req["payload"], req["timeout"], req["tag"]),
                         ("test-internal-key", "GET", None, policy.FETCH_TIMEOUT_S, "logs"))
        p1 = got[PID]
        self.assertEqual(set(p1), set(layout.GROUPS))
        self.assertEqual(p1["gvm"], GroupPolicy(enabled=False))
        self.assertEqual(p1["recon"], GroupPolicy(level="debug"))
        self.assertEqual(p1["agent"], GroupPolicy(retention_days=0))
        self.assertEqual(p1["triage"], GroupPolicy(level="verbose"))
        self.assertEqual(p1["codefix"], GroupPolicy(retention_days=3650))
        self.assertEqual(p1["github_hunt"], policy.DEFAULT_GROUP_POLICY)
        self.assertEqual(got["p2"], policy.defaults(), "a gone project gets the defaults")

    def test_a_value_outside_its_domain_reads_as_its_default(self):
        cases = [
            ({"logReconEnabled": "false"}, "recon", GroupPolicy()),
            ({"logReconEnabled": None}, "recon", GroupPolicy()),
            ({"logGvmLevel": "TRACE"}, "gvm", GroupPolicy()),
            ({"logGvmLevel": ["debug"]}, "gvm", GroupPolicy()),
            ({"logAiAttackRetentionDays": 5000}, "ai_attack", GroupPolicy(retention_days=3650)),
            ({"logAiAttackRetentionDays": -3}, "ai_attack", GroupPolicy(retention_days=0)),
            ({"logAiAttackRetentionDays": "7"}, "ai_attack", GroupPolicy()),
            ({"logAiAttackRetentionDays": True}, "ai_attack", GroupPolicy()),
            ({"logAiAttackRetentionDays": 12.5}, "ai_attack", GroupPolicy()),
        ]
        for columns, group, expected in cases:
            with self.subTest(columns=columns), \
                    self.answering(lambda ids, c=columns: {"projects": {PID: route_entry(**c)}}):
                self.assertEqual(policy.fetch_from_webapp([PID])[PID][group], expected)

    def test_ids_go_in_batches_and_an_id_the_layout_refuses_is_never_asked(self):
        ids = [f"p{i:03d}" for i in range(250)]
        with self.answering(lambda asked: {"projects": {pid: route_entry() for pid in asked}}):
            got = policy.fetch_from_webapp(ids + ["../etc", ""])
        sizes = [len(urllib.parse.parse_qs(urllib.parse.urlsplit(r["url"]).query)["projectIds"][0].split(","))
                 for r in self.requests]
        self.assertEqual(sizes, [100, 100, 50])
        self.assertEqual(sorted(got), ids)

    def test_the_answer_is_all_or_nothing(self):
        broken = [
            lambda ids: None,                                              # refused or unreachable
            lambda ids: {"projects": []},                                  # malformed
            lambda ids: {"projects": {ids[0]: route_entry()}},             # a project left out
            lambda ids: {"projects": {pid: "yes" for pid in ids}},         # an entry not an object
        ]
        for answer_for in broken:
            with self.subTest(answer_for=answer_for), self.answering(answer_for):
                with self.assertRaises(PolicyFetchError):
                    policy.fetch_from_webapp([PID, "p2"])

    def test_a_later_batch_failing_fails_the_whole_fetch(self):
        ids = [f"p{i:03d}" for i in range(150)]
        with self.answering(lambda asked: {"projects": {pid: route_entry() for pid in asked}}
                            if asked[0] == "p000" else None):
            with self.assertRaises(PolicyFetchError):
                policy.fetch_from_webapp(ids)
        self.assertEqual(len(self.requests), 2)

    def test_without_the_key_nothing_is_asked(self):
        with mock.patch.dict(os.environ, {"INTERNAL_API_KEY": ""}), self.answering(lambda ids: {}):
            with self.assertRaises(PolicyFetchError):
                policy.fetch_from_webapp([PID])
        self.assertEqual(self.requests, [])

    def test_every_group_has_its_columns(self):
        self.assertEqual(set(policy.COLUMN_STEMS), set(layout.GROUPS))


# ---------------------------------------------------------------------------
def gvm_container(cid="c-gvm"):
    return FakeLogContainer(cid, f"redamon-gvm-{PID}", cm.run_labels(PID, LOG_ID, "gvm"))


class TestTheArchiveUsesIt(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.client = FakeLogClient()
        self.addCleanup(policy.set_fetcher, None)
        self.addCleanup(arch.uninstall)
        patcher = mock.patch.dict(os.environ, {**ENV, "WEB_CONCURRENCY": "1"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def route(self, **columns):
        """request_json answering the policies route with these columns for every project."""
        def request_json(url, key, method="GET", payload=None, timeout=15.0, tag="webapp"):
            ids = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["projectIds"][0].split(",")
            return {"projects": {pid: route_entry(**columns) for pid in ids}}
        return mock.patch.object(policy.webapp_client, "request_json", request_json)

    def meta(self, entry_id):
        group, stem = entry_id.split("/")
        with open(os.path.join(self.root, "projects", PID, group, f"{stem}.meta.json"), encoding="utf-8") as f:
            return json.load(f)

    def test_start_installs_the_webapp_fetch_before_it_adopts(self):
        c = self.client.containers.add(gvm_container())
        c.emit(stamp(0), "a")

        async def go():
            started = await arch.start(self.client, root=self.root, reference=self.root)
            ids = started.tracked_ids()
            await started.stop()
            return ids

        with self.route(logGvmEnabled=False):
            self.assertEqual(asyncio.run(go()), set(), "the group is off in the webapp")
        self.assertIs(policy._cache._fetcher, policy.fetch_from_webapp)

    def test_a_group_turned_off_in_the_webapp_tracks_nothing_and_the_others_record_their_level(self):
        archiver = arch.LogArchiver(self.client, self.root)
        self.addCleanup(archiver.executor.shutdown, False)
        policy.set_fetcher(policy.fetch_from_webapp)
        off = self.client.containers.add(gvm_container("c-off"))
        with self.route(logGvmEnabled=False):
            self.assertIsNone(archiver.track(off, "gvm", PID, LOG_ID, "u1"))
        policy.invalidate()
        on = self.client.containers.add(gvm_container("c-on"))
        on.emit(stamp(0), "a")
        with self.route(logGvmLevel="verbose", logReconLevel="debug"):
            entry = archiver.track(on, "gvm", PID, LOG_ID, "u1")
        archiver.tick()
        self.assertEqual(self.meta(entry)["level"], "verbose", "the gvm group's level, not recon's")
        self.assertEqual(off.log_calls, [])

    def test_a_webapp_outage_at_track_saves_the_scan_at_normal(self):
        archiver = arch.LogArchiver(self.client, self.root)
        self.addCleanup(archiver.executor.shutdown, False)
        policy.set_fetcher(policy.fetch_from_webapp)
        c = self.client.containers.add(gvm_container())
        with mock.patch.object(policy.webapp_client, "request_json", lambda *a, **k: None), \
                self.assertLogs(policy.logger, logging.WARNING):
            entry = archiver.track(c, "gvm", PID, LOG_ID, "u1")
        archiver.tick()
        self.assertEqual(self.meta(entry)["level"], "normal")


if __name__ == "__main__":
    unittest.main()
