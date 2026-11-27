"""
The agent's per-run log routing in the logs root (Logs Management, phase 1).

Every record goes to the file of the run it belongs to, named by the
current_log_route ContextVar: a chat session's projects/<pid>/agent/<sid>/session.log
(and events.jsonl), a Triage run's projects/<pid>/triage/<ts>_<logId>.log, a CodeFix
session's projects/<pid>/codefix/<ts>_<sid>.log, and system/agent/ for the rest. The
orchestrator lists, serves and deletes these files, so their paths, metas and owners
are a contract (briefs/CONTRACTS.md §1, §2, §7).

Covers:
  - each route -> its path; no route, a malformed project id, a closed route -> system;
  - a Triage/CodeFix entry's timestamp stays fixed across records and handler eviction;
  - the size comes from the route's policy (LOG_MAX_MB / LOG_BACKUP_COUNT), and a record
    outside any run uses the defaults even after another project loaded (the
    get_setting trap: its fallback there is the last project any task loaded);
  - a file or folder deleted under the handler is written again, not to a dead inode;
  - close_route closes the descriptors and tombstones the route; a late record lands in
    system/agent/; a new run (bind_route) lifts it; the tombstone expires;
  - the metas: written on the first record, merged by update_route_meta, atomically;
  - folders and files go to the owner of the root (0755 / 0644 under the agent's umask 0),
    and a refused chown never raises and is reported once;
  - the one-time copy of the old CodeFix/Triage logs is idempotent and never overwrites.

Run in the gate with: ./agentic/run_tests.sh tests/test_logging_routes.py
"""
from __future__ import annotations

import contextvars
import json
import logging
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_AGENTIC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _AGENTIC_DIR)

import agent_context  # noqa: E402
import logging_config as lc  # noqa: E402
from agent_context import LogPolicy, current_log_policy, current_log_route  # noqa: E402
from log_redaction import REDACTION_VERSION  # noqa: E402

PID = "cm000000000000000000000aa"
STAMP = re.compile(r"^\d{8}T\d{6}Z$")
ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _meta(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class _Book(unittest.TestCase):
    """A routing book on a temporary root, its prose and events handlers on two
    private loggers (never the root logger), and logging_config's module state
    pointed at it for the duration of a test."""

    max_open = 64

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.book = lc._RouteBook(self.root)
        fmt = logging.Formatter("%(message)s")
        self.prose = lc.PerSessionRoutingHandler(self.book, "prose", fmt, max_open=self.max_open)
        self.events = lc.PerSessionRoutingHandler(self.book, "events", fmt, max_open=self.max_open)
        self.logger = self._logger(f"test.routes.{self.id()}", self.prose)
        self.events_logger = self._logger(f"test.routes.events.{self.id()}", self.events)
        self._saved_book = lc._BOOK
        lc._BOOK = self.book
        self.addCleanup(self._restore)
        self._tokens = [current_log_route.set(None), current_log_policy.set(None)]

    def _logger(self, name, handler):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        logger.addHandler(handler)
        return logger

    def _restore(self):
        self.prose.close()
        self.events.close()
        self.logger.handlers.clear()
        self.events_logger.handlers.clear()
        lc._BOOK = self._saved_book
        current_log_route.reset(self._tokens[0])
        current_log_policy.reset(self._tokens[1])

    def log(self, route, message, events=False):
        current_log_route.set(route)
        (self.events_logger if events else self.logger).info(message)

    def flush(self):
        self.prose.flush()
        self.events.flush()

    def session_dir(self, sid, pid=PID) -> Path:
        return self.root / "projects" / pid / "agent" / sid

    def entries(self, group, suffix, pid=PID):
        folder = self.root / "projects" / pid / group
        return sorted(p for p in folder.glob(f"*{suffix}")) if folder.is_dir() else []


# -----------------------------------------------------------------------------
class TestRoutePaths(_Book):
    def test_a_chat_session_writes_its_folder(self):
        self.log((PID, "agent", "session_AAA"), "alpha one")
        self.log((PID, "agent", "session_AAA"), "beta event", events=True)
        self.flush()
        folder = self.session_dir("session_AAA")
        self.assertIn("alpha one", _read(folder / "session.log"))
        self.assertNotIn("beta event", _read(folder / "session.log"))
        self.assertIn("beta event", _read(folder / "events.jsonl"))

    def test_triage_and_codefix_write_a_stamped_entry(self):
        self.log((PID, "triage", "0123abcd"), "a triage line")
        self.log((PID, "codefix", "session_CF"), "a codefix line")
        self.flush()
        [triage] = self.entries("triage", ".log")
        [codefix] = self.entries("codefix", ".log")
        stamp, key = triage.name[:-4].split("_", 1)
        self.assertRegex(stamp, STAMP)
        self.assertEqual(key, "0123abcd")
        self.assertEqual(codefix.name[:-4].split("_", 1)[1], "session_CF")
        self.assertIn("a triage line", _read(triage))
        self.assertIn("a codefix line", _read(codefix))

    def test_a_record_with_no_route_goes_to_the_system_log(self):
        self.log(None, "startup line")
        self.log(None, "an event with no session", events=True)
        self.flush()
        self.assertIn("startup line", _read(self.root / "system" / "agent" / "agent.log"))
        self.assertIn("an event with no session",
                      _read(self.root / "system" / "agent" / "agent.events.jsonl"))
        self.assertFalse((self.root / "projects").exists())

    def test_triage_events_stay_in_the_system_events_file(self):
        # A Triage entry is one log file: its triage_run event is not a second one.
        self.log((PID, "triage", "0123abcd"), '{"kind": "triage_run"}', events=True)
        self.flush()
        self.assertIn("triage_run", _read(self.root / "system" / "agent" / "agent.events.jsonl"))
        self.assertEqual(self.entries("triage", ".jsonl"), [])

    def test_a_malformed_route_never_names_a_folder(self):
        for route in (("../escape", "agent", "s1"), ("p" * 65, "agent", "s1"), ("", "agent", "s1"),
                      (PID, "recon", "s1"), (PID, "agent", ""), ("p 1", "agent", "s1"),
                      (PID, "agent", "s1", "extra"), "not-a-tuple"):
            with self.subTest(route=route):
                self.log(route, f"line for {route!r}")
        self.flush()
        self.assertFalse((self.root / "projects").exists(), sorted(map(str, self.root.rglob("*"))))
        self.assertIn("line for ('../escape'", _read(self.root / "system" / "agent" / "agent.log"))

    def test_a_hostile_session_id_stays_in_its_project(self):
        self.log((PID, "agent", "../../etc/pwn abc"), "sneaky")
        self.flush()
        [folder] = (self.root / "projects" / PID / "agent").iterdir()
        self.assertRegex(folder.name, r"^[A-Za-z0-9_-]+$")
        self.assertEqual(folder.resolve().parent, (self.root / "projects" / PID / "agent").resolve())
        self.assertIn("sneaky", _read(folder / "session.log"))

    def test_a_logs_root_removed_under_the_mount_is_reported_once(self):
        import shutil
        shutil.rmtree(self.root)
        with mock.patch.object(logging.Handler, "handleError") as traceback_per_record, \
                self.assertLogs(lc._logger, level="WARNING") as said:
            for i in range(3):
                self.log((PID, "agent", "session_LOST"), f"line {i}")
                self.log(None, f"system line {i}")
        traceback_per_record.assert_not_called()
        failures = [m for m in said.output if "Could not write an agent log file" in m]
        self.assertEqual(len(failures), 1, said.output)
        self.assertFalse(self.root.exists(), "the agent never recreates the logs root itself")

    def test_redaction_still_applies(self):
        self.log((PID, "agent", "session_SEC"), "authorization: Bearer abcdef1234567890 trailing")
        self.flush()
        text = _read(self.session_dir("session_SEC") / "session.log")
        self.assertIn("[REDACTED]", text)
        self.assertNotIn("abcdef1234567890", text)


class TestTriageStamp(_Book):
    max_open = 2

    def test_the_stamp_is_fixed_by_the_first_record(self):
        later = iter(f"2026010{i}T000000Z" for i in range(1, 10))
        with mock.patch.object(lc, "_utc_stamp", side_effect=lambda: next(later)):
            self.log((PID, "triage", "run1"), "first")
            # Flood past the handler cache so run1's handler is evicted and rebuilt.
            for i in range(4):
                self.log((PID, "agent", f"session_{i}"), "x")
            self.log((PID, "triage", "run1"), "second")
        self.flush()
        [entry] = self.entries("triage", ".log")
        self.assertEqual(entry.name, "20260101T000000Z_run1.log")
        text = _read(entry)
        self.assertLess(text.index("first"), text.index("second"))

    def test_a_meta_update_before_any_record_fixes_it_too(self):
        lc.update_route_meta(PID, "triage", "run2", triage_run_id="tr-1")
        self.log((PID, "triage", "run2"), "after the update")
        self.flush()
        [meta] = self.entries("triage", ".meta.json")
        [log] = self.entries("triage", ".log")
        self.assertEqual(meta.name.replace(".meta.json", ""), log.name.replace(".log", ""))


# -----------------------------------------------------------------------------
class TestPolicy(_Book):
    def _inner(self, parts):
        return self.prose._handlers[parts]

    def test_the_routes_policy_sizes_its_file(self):
        current_log_policy.set(LogPolicy(enabled=True, level="normal", max_bytes=300, backups=2))
        for i in range(60):
            self.log((PID, "agent", "session_SMALL"), f"line {i:03d} " + "x" * 40)
        self.flush()
        folder = self.session_dir("session_SMALL")
        parts = ("projects", PID, "agent", "session_SMALL", "session.log")
        self.assertEqual((self._inner(parts).maxBytes, self._inner(parts).backupCount), (300, 2))
        self.assertTrue((folder / "session.log.1").exists())
        self.assertTrue((folder / "session.log.2").exists())
        self.assertFalse((folder / "session.log.3").exists(), "two backups, never a third")
        for path in folder.glob("session.log*"):
            self.assertLessEqual(path.stat().st_size, 300, path.name)
        self.assertIn("line 059", _read(folder / "session.log"))

    def test_a_record_outside_any_run_uses_the_defaults_even_after_another_project_loaded(self):
        import project_settings as ps

        loaded = dict(ps.DEFAULT_AGENT_SETTINGS, LOG_MAX_MB=1, LOG_BACKUP_COUNT=1)
        saved = (ps._settings, ps._current_project_id)
        self.addCleanup(lambda: (setattr(ps, "_settings", saved[0]),
                                 setattr(ps, "_current_project_id", saved[1])))
        with mock.patch.dict(os.environ, {"WEBAPP_API_URL": "http://webapp.invalid"}), \
                mock.patch.object(ps, "fetch_agent_settings", return_value=loaded):
            run_ctx = contextvars.copy_context()
            run_ctx.run(ps.load_project_settings, "project-big-logs-elsewhere")
        # The run's own context holds its policy...
        self.assertEqual(run_ctx[current_log_policy],
                         LogPolicy(enabled=True, level="normal", max_bytes=1024 * 1024, backups=1))

        def outside_any_run():
            # ...while get_setting here answers the other project's value (the trap).
            assert ps.get_setting("LOG_MAX_MB") == 1
            current_log_route.set((PID, "agent", "session_FRESH"))
            self.logger.info("routed, no policy")
            current_log_route.set(None)
            self.logger.info("unrouted")

        contextvars.Context().run(outside_any_run)
        default = lc.DEFAULT_LOG_POLICY
        self.assertEqual((default.max_bytes, default.backups), (10 * 1024 * 1024, 5))
        for parts in (("projects", PID, "agent", "session_FRESH", "session.log"),
                      ("system", "agent", "agent.log")):
            with self.subTest(parts=parts):
                self.assertEqual((self._inner(parts).maxBytes, self._inner(parts).backupCount),
                                 (default.max_bytes, default.backups))

        def inside_that_run():
            current_log_route.set((PID, "agent", "session_RUN"))
            self.logger.info("routed with the run's policy")
            current_log_route.set(None)
            self.logger.info("the system file is everybody's")

        run_ctx.run(inside_that_run)
        self.assertEqual(self._inner(("projects", PID, "agent", "session_RUN", "session.log")).maxBytes,
                         1024 * 1024)
        self.assertEqual(self._inner(("system", "agent", "agent.log")).maxBytes, default.max_bytes)

    def test_zero_backups_starts_the_file_again(self):
        current_log_policy.set(LogPolicy(enabled=True, level="normal", max_bytes=200, backups=0))
        for i in range(30):
            self.log((PID, "agent", "session_ZERO"), f"line {i:03d} " + "y" * 30)
        self.flush()
        folder = self.session_dir("session_ZERO")
        self.assertEqual(sorted(p.name for p in folder.glob("session.log*")), ["session.log"])
        self.assertLessEqual((folder / "session.log").stat().st_size, 200)
        self.assertIn("line 029", _read(folder / "session.log"))


class TestPolicyFromSettings(unittest.TestCase):
    def test_the_defaults_match_the_agent_settings(self):
        import project_settings as ps
        self.assertEqual(agent_context.DEFAULT_LOG_MAX_MB, ps.DEFAULT_AGENT_SETTINGS["LOG_MAX_MB"])
        self.assertEqual(agent_context.DEFAULT_LOG_BACKUPS, ps.DEFAULT_AGENT_SETTINGS["LOG_BACKUP_COUNT"])
        self.assertEqual(agent_context.log_policy_from_settings({}),
                         agent_context.log_policy_from_settings(ps.DEFAULT_AGENT_SETTINGS))

    def test_the_project_fields_are_bounded(self):
        build = agent_context.log_policy_from_settings
        self.assertEqual(build({"LOG_MAX_MB": 0, "LOG_BACKUP_COUNT": -3}),
                         LogPolicy(True, "normal", 1024 * 1024, 0))
        self.assertEqual(build({"LOG_MAX_MB": 999999, "LOG_BACKUP_COUNT": 999}),
                         LogPolicy(True, "normal", 1024 * 1024 * 1024, 100))
        self.assertEqual(build({"LOG_MAX_MB": "junk", "LOG_BACKUP_COUNT": None}),
                         LogPolicy(True, "normal", 10 * 1024 * 1024, 5))
        self.assertEqual(build({"LOG_MAX_MB": 3, "LOG_BACKUP_COUNT": 7}),
                         LogPolicy(True, "normal", 3 * 1024 * 1024, 7))


# -----------------------------------------------------------------------------
class TestDeletedUnderneath(_Book):
    def test_a_deleted_session_file_is_written_again(self):
        route = (PID, "agent", "session_DEL")
        self.log(route, "before the delete")
        self.flush()
        path = self.session_dir("session_DEL") / "session.log"
        path.unlink()
        self.log(route, "after the delete")
        self.flush()
        self.assertTrue(path.exists(), "the file is recreated, not written to the unlinked inode")
        self.assertEqual(_read(path).strip(), "after the delete")
        held = os.fstat(self.prose._handlers[("projects", PID, "agent", "session_DEL", "session.log")]
                        .stream.fileno())
        self.assertEqual(held.st_nlink, 1, "the descriptor the handler holds is a linked file")
        self.assertEqual((held.st_dev, held.st_ino), (path.stat().st_dev, path.stat().st_ino))

    def test_a_deleted_session_folder_comes_back_with_its_meta(self):
        route = (PID, "agent", "session_GONE")
        self.log(route, "before")
        self.flush()
        folder = self.session_dir("session_GONE")
        for child in folder.iterdir():
            child.unlink()
        folder.rmdir()
        self.log(route, "after")
        self.flush()
        self.assertEqual(_read(folder / "session.log").strip(), "after")
        self.assertEqual(_meta(folder / "meta.json")["session_id"], "session_GONE")


# -----------------------------------------------------------------------------
class TestCloseRoute(_Book):
    def test_close_route_closes_the_files_and_tombstones_the_route(self):
        route = (PID, "agent", "session_STOP")
        self.log(route, "running")
        self.log(route, '{"kind": "decision"}', events=True)
        parts = ("projects", PID, "agent", "session_STOP", "session.log")
        prose_stream = self.prose._handlers[parts].stream
        events_stream = self.events._handlers[parts[:-1] + ("events.jsonl",)].stream
        self.assertFalse(prose_stream.closed)

        lc.close_route(PID, "agent", "session_STOP")
        self.assertTrue(prose_stream.closed, "the session.log descriptor is closed")
        self.assertTrue(events_stream.closed, "and the events.jsonl one")
        self.assertNotIn(parts, self.prose._handlers)

        # The conversation delete removes the folder; the cancelled run logs once more.
        folder = self.session_dir("session_STOP")
        for child in folder.iterdir():
            child.unlink()
        folder.rmdir()
        self.log(route, "a late record")
        self.log(route, '{"kind": "late_event"}', events=True)
        self.flush()
        self.assertFalse(folder.exists(), "a tombstoned route never recreates its folder")
        self.assertIn("a late record", _read(self.root / "system" / "agent" / "agent.log"))
        self.assertIn("late_event", _read(self.root / "system" / "agent" / "agent.events.jsonl"))
        self.assertFalse(lc.update_route_meta(PID, "agent", "session_STOP", note="x"))
        self.assertFalse(folder.exists())

    def test_a_new_run_of_the_route_logs_to_its_folder_again(self):
        route = (PID, "agent", "session_AGAIN")
        self.log(route, "first turn")
        lc.close_route(*route)
        self.log(route, "late")
        bound = lc.bind_route(*route)
        self.assertEqual(bound, route)
        self.logger.info("next turn")
        self.flush()
        text = _read(self.session_dir("session_AGAIN") / "session.log")
        self.assertIn("first turn", text)
        self.assertIn("next turn", text)
        self.assertNotIn("late", text)

    def test_the_tombstone_expires(self):
        route = (PID, "agent", "session_EXPIRE")
        now = [1000.0]
        with mock.patch.object(lc.time, "monotonic", side_effect=lambda: now[0]):
            lc.close_route(*route)
            self.log(route, "inside the ten minutes")
            now[0] += lc.TOMBSTONE_SECONDS + 1
            self.log(route, "after them")
        self.flush()
        text = _read(self.session_dir("session_EXPIRE") / "session.log")
        self.assertEqual(text.strip(), "after them")
        self.assertEqual(lc.TOMBSTONE_SECONDS, 600)

    def test_release_route_closes_without_diverting(self):
        route = (PID, "triage", "run_rel")
        self.log(route, "during the run")
        [entry] = self.entries("triage", ".log")
        parts = ("projects", PID, "triage", entry.name)
        stream = self.prose._handlers[parts].stream
        lc.release_route(*route)
        self.assertTrue(stream.closed)
        self.log(route, "an exception logged after the run")
        self.flush()
        self.assertEqual([p.name for p in self.entries("triage", ".log")], [entry.name])
        self.assertIn("an exception logged after the run", _read(entry))

    def test_every_function_is_a_no_op_before_setup(self):
        lc._BOOK = None
        lc.close_route(PID, "agent", "s")
        lc.release_route(PID, "agent", "s")
        self.assertFalse(lc.update_route_meta(PID, "agent", "s", x=1))
        lc.finish_route(PID, "triage", "t", "completed")
        self.assertEqual(lc.bind_route(PID, "agent", "s"), (PID, "agent", "s"))
        self.assertIsNone(lc.bind_route(PID, "agent", ""))
        self.assertIsNone(current_log_route.get())


# -----------------------------------------------------------------------------
class TestMeta(_Book):
    def test_an_agent_meta_lists_what_the_session_wrote(self):
        self.log((PID, "agent", "session_M"), "prose first")
        folder = self.session_dir("session_M")
        meta = _meta(folder / "meta.json")
        self.assertEqual(meta, {"schema": 1, "id": "agent/session_M", "project_id": PID, "group": "agent",
                                "session_id": "session_M", "started_at": meta["started_at"],
                                "streams": ["session.log"], "migrated": False})
        self.assertRegex(meta["started_at"], ISO)
        self.log((PID, "agent", "session_M"), '{"kind": "decision"}', events=True)
        self.assertEqual(_meta(folder / "meta.json")["streams"], ["session.log", "events.jsonl"])

    def test_the_raw_session_id_is_kept_beside_the_folders_key(self):
        key = lc.route_key("session.with dots")
        self.log((PID, "agent", "session.with dots"), "x")
        meta = _meta(self.session_dir(key) / "meta.json")
        self.assertEqual((meta["id"], meta["session_id"]), (f"agent/{key}", "session.with dots"))
        self.assertEqual(lc.route_key(meta["session_id"]), key, "the meta is trusted only when they agree")

    def test_a_meta_from_an_earlier_process_is_kept(self):
        folder = self.session_dir("session_OLD")
        folder.mkdir(parents=True)
        earlier = {"schema": 1, "id": "agent/session_OLD", "project_id": PID, "group": "agent",
                   "session_id": "session_OLD", "started_at": "2026-01-01T00:00:00Z",
                   "streams": ["session.log"], "migrated": True, "migrated_at": "2026-02-01T00:00:00Z"}
        (folder / "meta.json").write_text(json.dumps(earlier))
        self.log((PID, "agent", "session_OLD"), "after a restart")
        self.log((PID, "agent", "session_OLD"), '{"kind": "decision"}', events=True)
        meta = _meta(folder / "meta.json")
        self.assertEqual(meta, {**earlier, "streams": ["session.log", "events.jsonl"]})

    def test_a_triage_meta_carries_the_contracts_fields(self):
        self.log((PID, "triage", "0123abcd"), "x")
        [path] = self.entries("triage", ".meta.json")
        meta = _meta(path)
        stem = path.name[:-len(".meta.json")]
        self.assertEqual(meta, {"schema": 1, "id": f"triage/{stem}", "project_id": PID, "group": "triage",
                                "kind": "triage", "log_id": "0123abcd", "level": "normal", "status": "running",
                                "started_at": meta["started_at"], "finished_at": None,
                                "redaction": REDACTION_VERSION})
        self.assertNotIn("triage_run_id", meta)

    def test_a_codefix_meta_names_its_session(self):
        self.log((PID, "codefix", "session_CF"), "x")
        [path] = self.entries("codefix", ".meta.json")
        meta = _meta(path)
        self.assertEqual((meta["kind"], meta["codefix_session_id"]), ("codefix", "session_CF"))
        self.assertNotIn("log_id", meta)

    def test_update_route_meta_merges_atomically(self):
        self.log((PID, "triage", "run_u"), "x")
        [path] = self.entries("triage", ".meta.json")
        started = _meta(path)["started_at"]
        self.assertTrue(lc.update_route_meta(PID, "triage", "run_u", triage_run_id="tr-9"))
        self.assertTrue(lc.update_route_meta(PID, "triage", "run_u", status="completed",
                                             finished_at="2026-11-26T10:00:00Z"))
        meta = _meta(path)
        self.assertEqual((meta["triage_run_id"], meta["status"], meta["finished_at"], meta["started_at"],
                          meta["log_id"]), ("tr-9", "completed", "2026-11-26T10:00:00Z", started, "run_u"))
        self.assertEqual([p.name for p in path.parent.iterdir() if p.name.endswith(".tmp")], [],
                         "no temporary file is left beside the meta")

    def test_a_corrupt_meta_is_written_again_whole(self):
        self.log((PID, "triage", "run_c"), "x")
        [path] = self.entries("triage", ".meta.json")
        path.write_text("{not json")
        self.assertTrue(lc.update_route_meta(PID, "triage", "run_c", status="failed"))
        meta = _meta(path)
        self.assertEqual((meta["log_id"], meta["status"]), ("run_c", "failed"))

    def test_no_meta_in_the_flat_layout_or_with_per_session_routing_off(self):
        lc._BOOK = lc._RouteBook(self.root / "flat", "flat")
        self.assertFalse(lc.update_route_meta(PID, "triage", "run_f", status="failed"))
        lc._BOOK = lc._RouteBook(self.root, "projects", prose_routed=False)
        self.assertFalse(lc.update_route_meta(PID, "triage", "run_f", status="failed"))
        self.assertFalse((self.root / "projects").exists())


# -----------------------------------------------------------------------------
class TestOwnership(_Book):
    def setUp(self):
        super().setUp()
        # The agent's lifespan runs with umask 0; the modes must not depend on it.
        old = os.umask(0)
        self.addCleanup(os.umask, old)
        st = os.stat(self.root)
        self.owner = (st.st_uid, st.st_gid)

    def _fchown_recorder(self):
        calls = {}

        def fchown(fd, uid, gid):
            # Recorded by the path the descriptor really names: no link redirected it.
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            calls[path.relative_to(self.root.resolve()).as_posix()] = (uid, gid)

        return calls, fchown

    def test_folders_and_files_go_to_the_owner_of_the_root(self):
        chowned, fchown = self._fchown_recorder()
        with mock.patch.object(lc.os, "fchown", side_effect=fchown):
            self.log((PID, "agent", "session_OWN"), "x")
            self.log((PID, "triage", "run_own"), "y")
            self.log(None, "z")
        self.flush()
        self.assertEqual(set(chowned.values()), {self.owner})
        [triage_log] = self.entries("triage", ".log")
        [triage_meta] = self.entries("triage", ".meta.json")
        for rel in ("projects", f"projects/{PID}", f"projects/{PID}/agent", f"projects/{PID}/agent/session_OWN",
                    f"projects/{PID}/agent/session_OWN/session.log", f"projects/{PID}/triage",
                    f"projects/{PID}/triage/{triage_log.name}", "system", "system/agent", "system/agent/agent.log"):
            with self.subTest(path=rel):
                self.assertIn(rel, chowned)
                mode = stat.S_IMODE((self.root / rel).stat().st_mode)
                self.assertEqual(mode, 0o755 if (self.root / rel).is_dir() else 0o644)
        # A meta is chowned as its temporary file, before it takes the meta's name.
        for meta in (self.session_dir("session_OWN") / "meta.json", triage_meta):
            with self.subTest(meta=meta.name):
                folder = meta.parent.relative_to(self.root).as_posix()
                self.assertTrue(any(re.fullmatch(re.escape(f"{folder}/.{meta.name}.") + r".+\.tmp", key)
                                    for key in chowned), sorted(chowned))
                self.assertEqual(stat.S_IMODE(meta.stat().st_mode), 0o644)

    def test_a_refused_chown_never_raises_and_is_reported_once(self):
        with mock.patch.object(lc.os, "fchown", side_effect=PermissionError("operation not permitted")), \
                self.assertLogs(lc._logger, level="WARNING") as said:
            for sid in ("session_R1", "session_R2", "session_R3"):
                self.log((PID, "agent", sid), f"written by {sid}")
            self.assertTrue(lc.update_route_meta(PID, "triage", "run_r", status="running"))
        self.flush()
        for sid in ("session_R1", "session_R2", "session_R3"):
            self.assertIn(f"written by {sid}", _read(self.session_dir(sid) / "session.log"))
        refusals = [m for m in said.output if "Could not give the agent's log files" in m]
        self.assertEqual(len(refusals), 1, said.output)


# -----------------------------------------------------------------------------
class TestSetupLayout(unittest.TestCase):
    def setUp(self):
        self._root_logger = logging.getLogger()
        self._events_logger = logging.getLogger("session_events")
        self._saved_events = list(self._events_logger.handlers)
        self._saved = (list(self._root_logger.handlers), self._root_logger.level,
                       lc.LOG_ROOT, lc.LOG_DIR, lc._BOOK)
        self.tmp = Path(tempfile.mkdtemp())
        lc.LOG_DIR = self.tmp / "app-logs"
        self.addCleanup(self._restore)
        self._token = current_log_route.set(None)

    def _restore(self):
        for h in list(self._root_logger.handlers):
            h.close()
        self._root_logger.handlers[:] = self._saved[0]
        self._root_logger.setLevel(self._saved[1])
        for h in list(self._events_logger.handlers):
            h.close()
        self._events_logger.handlers[:] = self._saved_events
        lc.LOG_ROOT, lc.LOG_DIR, lc._BOOK = self._saved[2:]
        current_log_route.reset(self._token)

    def test_a_writable_root_gets_the_projects_layout(self):
        lc.LOG_ROOT = self.tmp / "redamon-logs"
        lc.LOG_ROOT.mkdir()
        lc.setup_logging(log_to_console=False, log_to_file=True)
        self.assertEqual((lc._BOOK.layout, lc._BOOK.root), ("projects", lc.LOG_ROOT))
        self.assertFalse(lc.LOG_DIR.exists(), "nothing is written to /app/logs")
        current_log_route.set((PID, "agent", "session_SETUP"))
        logging.getLogger("test.routes.setup").info("routed by the installed handler")
        for h in self._root_logger.handlers:
            h.flush()
        self.assertIn("routed by the installed handler",
                      _read(lc.LOG_ROOT / "projects" / PID / "agent" / "session_SETUP" / "session.log"))

    def test_a_missing_root_keeps_the_flat_layout_under_app_logs(self):
        lc.LOG_ROOT = self.tmp / "no-mount"
        lc.setup_logging(log_to_console=False, log_to_file=True)
        self.assertEqual((lc._BOOK.layout, lc._BOOK.root), ("flat", lc.LOG_DIR))
        self.assertFalse(lc.LOG_ROOT.exists(), "the root is never created by the agent")
        for h in self._root_logger.handlers:
            h.flush()
        self.assertIn("is not a writable folder", _read(lc.LOG_DIR / "agent.log"))


# -----------------------------------------------------------------------------
class TestLegacyCopy(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "root"
        self.root.mkdir()
        self.codefix = self.tmp / "cypherfix_codefix_logs"
        self.triage = self.tmp / "cypherfix_triage_logs"
        self.codefix.mkdir()
        self.triage.mkdir()
        (self.codefix / "codefix.log").write_text("codefix now\n")
        (self.codefix / "codefix.log.1").write_text("codefix before\n")
        (self.codefix / "notes.txt").write_text("not a log\n")
        outside = self.tmp / "outside.txt"
        outside.write_text("never copied\n")
        (self.codefix / "evil.log").symlink_to(outside)
        (self.triage / "triage.log").write_text("triage now\n")
        self.sources = (("cypherfix_codefix", self.codefix), ("cypherfix_triage", self.triage),
                        ("cypherfix_missing", self.tmp / "absent"))
        self.legacy = self.root / "system" / "agent" / "legacy"

    def copy(self):
        return lc.copy_legacy_module_logs(self.root, self.sources)

    def test_copies_each_log_once_under_its_module_name(self):
        with mock.patch.object(lc.os, "fchown") as chown:
            self.assertEqual(self.copy(), 3)
        self.assertEqual(sorted(p.name for p in self.legacy.iterdir()),
                         [lc.LEGACY_COPY_MARKER, "cypherfix_codefix.codefix.log",
                          "cypherfix_codefix.codefix.log.1", "cypherfix_triage.triage.log"])
        self.assertEqual(_read(self.legacy / "cypherfix_codefix.codefix.log.1"), "codefix before\n")
        self.assertTrue((self.codefix / "codefix.log").exists(), "a copy, the source stays")
        owner = os.stat(self.root)
        self.assertTrue(chown.call_args_list)
        self.assertTrue(all(c.args[1:] == (owner.st_uid, owner.st_gid) for c in chown.call_args_list))

    def test_a_second_start_is_a_no_op(self):
        self.copy()
        (self.codefix / "codefix.log").write_text("changed after the copy\n")
        (self.codefix / "codefix.log.2").write_text("new rotated file\n")
        self.assertEqual(self.copy(), 0)
        self.assertEqual(_read(self.legacy / "cypherfix_codefix.codefix.log"), "codefix now\n")
        self.assertFalse((self.legacy / "cypherfix_codefix.codefix.log.2").exists())

    def test_it_never_overwrites(self):
        self.legacy.mkdir(parents=True)
        (self.legacy / "cypherfix_triage.triage.log").write_text("already here\n")
        self.assertEqual(self.copy(), 2)
        self.assertEqual(_read(self.legacy / "cypherfix_triage.triage.log"), "already here\n")

    def test_no_root_or_a_failure_never_fails_startup(self):
        self.assertEqual(lc.copy_legacy_module_logs(self.tmp / "no-root", self.sources), 0)
        self.assertFalse((self.tmp / "no-root").exists())
        with mock.patch.object(lc.shutil, "copyfileobj", side_effect=OSError("disk full")):
            self.assertEqual(self.copy(), 0)
        self.assertFalse((self.legacy / lc.LEGACY_COPY_MARKER).exists(), "a failed copy is retried next start")
        self.assertEqual(self.copy(), 3, "and the retry is not blocked by a half copy")
        self.assertEqual(_read(self.legacy / "cypherfix_codefix.codefix.log"), "codefix now\n")


# -----------------------------------------------------------------------------
class TestRouteKey(_Book):
    """Route keys are injective (CONTRACTS.md §1): the lossy filter they replace made
    `session.abc` and `session_abc` one folder, so one person wrote into, and deleting
    their own chat deleted, another person's log."""

    @staticmethod
    def hashed(raw: str) -> str:
        return "h--" + __import__("hashlib").sha256(raw.encode("utf-8")).hexdigest()[:40]

    def test_the_rule(self):
        self.assertEqual(lc.route_key("session_abc"), "session_abc")
        self.assertEqual(lc.route_key("a" * 120), "a" * 120)
        self.assertEqual(lc.route_key("0123abcd-ef"), "0123abcd-ef")
        for raw in ("session.abc", "h--abc", "h--" + "0" * 40, "a" * 121, "a b", "sessión", "../x", ""):
            with self.subTest(raw=raw):
                self.assertEqual(lc.route_key(raw), self.hashed(raw))
        self.assertNotEqual(lc.route_key("session.abc"), lc.route_key("session_abc"))

    def test_ids_that_used_to_collide_get_folders_of_their_own(self):
        for sid in ("session.abc", "session_abc", "session abc"):
            self.log((PID, "agent", sid), f"written by {sid!r}")
        self.flush()
        folders = sorted(p.name for p in (self.root / "projects" / PID / "agent").iterdir())
        self.assertEqual(folders, sorted({lc.route_key(s) for s in ("session.abc", "session_abc", "session abc")}))
        self.assertEqual(len(folders), 3)
        for sid in ("session.abc", "session_abc", "session abc"):
            folder = self.session_dir(lc.route_key(sid))
            self.assertEqual(_read(folder / "session.log").strip(), f"written by {sid!r}")
            self.assertEqual(_meta(folder / "meta.json")["session_id"], sid)

    def test_triage_and_codefix_stems_use_the_key(self):
        self.log((PID, "triage", "0123abcd"), "safe log id")
        self.log((PID, "codefix", "cf.session"), "unsafe session id")
        self.flush()
        [triage] = self.entries("triage", ".log")
        [codefix] = self.entries("codefix", ".log")
        self.assertTrue(triage.name.endswith("_0123abcd.log"))
        self.assertTrue(codefix.name.endswith(f"_{self.hashed('cf.session')}.log"))
        self.assertLessEqual(len(codefix.name[:-4]), 160)
        [meta] = self.entries("codefix", ".meta.json")
        self.assertEqual(_meta(meta)["codefix_session_id"], "cf.session")

    def test_the_flat_layout_uses_the_key_too(self):
        flat = lc._RouteBook(self.root / "flat", "flat")
        (self.root / "flat").mkdir()
        handler = lc.PerSessionRoutingHandler(flat, "prose", logging.Formatter("%(message)s"))
        self.addCleanup(handler.close)
        logger = self._logger(f"test.routes.flat.{self.id()}", handler)
        for sid in ("session.abc", "session_abc"):
            current_log_route.set((PID, "agent", sid))
            logger.info(sid)
        handler.flush()
        self.assertEqual(_read(self.root / "flat" / "agent.session_abc.log").strip(), "session_abc")
        self.assertEqual(_read(self.root / "flat" / f"agent.{self.hashed('session.abc')}.log").strip(),
                         "session.abc")


# -----------------------------------------------------------------------------
class TestPlantedLinks(_Book):
    """No link or other non-file in a route's path ever makes the agent write outside
    the root: the route's records go to system/agent/, said once."""

    def setUp(self):
        super().setUp()
        self.outside = Path(tempfile.mkdtemp())

    def outside_files(self):
        return sorted(p.relative_to(self.outside).as_posix() for p in self.outside.rglob("*"))

    def system_log(self):
        return _read(self.root / "system" / "agent" / "agent.log")

    def test_a_dangling_link_in_the_session_logs_place(self):
        folder = self.session_dir("s1")
        folder.mkdir(parents=True)
        (folder / "session.log").symlink_to(self.outside / "target.log")
        with self.assertLogs(lc._logger, level="WARNING") as said:
            self.log((PID, "agent", "s1"), "first record")
            self.log((PID, "agent", "s1"), "second record")
        self.flush()
        self.assertEqual(self.outside_files(), [], "nothing is created where the link points")
        self.assertTrue((folder / "session.log").is_symlink(), "the link itself is left alone")
        self.assertIn("first record", self.system_log())
        self.assertIn("second record", self.system_log())
        self.assertEqual(len([m for m in said.output if "A link or another non-file" in m]), 1, said.output)

    def test_a_link_to_an_existing_file(self):
        target = self.outside / "victim.log"
        target.write_text("untouched\n")
        folder = self.session_dir("s2")
        folder.mkdir(parents=True)
        (folder / "session.log").symlink_to(target)
        self.log((PID, "agent", "s2"), "never into the victim")
        self.flush()
        self.assertEqual(target.read_text(), "untouched\n")
        self.assertIn("never into the victim", self.system_log())

    def test_a_link_in_a_folders_place(self):
        for folders, route in ((("projects",), (PID, "agent", "s3")),
                               (("projects", PID), (PID, "triage", "run3")),
                               (("projects", PID, "agent", "s4"), (PID, "agent", "s4"))):
            with self.subTest(link=folders):
                parent = self.root.joinpath(*folders[:-1])
                parent.mkdir(parents=True, exist_ok=True)
                link = parent / folders[-1]
                if not link.is_symlink():
                    if link.exists():
                        __import__("shutil").rmtree(link)
                    link.symlink_to(self.outside, target_is_directory=True)
                self.log(route, f"record of {route[2]}")
                self.flush()
                self.assertEqual(self.outside_files(), [])
                self.assertIn(f"record of {route[2]}", self.system_log())
                link.unlink()

    def test_a_fifo_in_the_files_place_never_blocks(self):
        folder = self.session_dir("s5")
        folder.mkdir(parents=True)
        os.mkfifo(folder / "session.log")
        self.log((PID, "agent", "s5"), "not into the fifo")
        self.flush()
        self.assertIn("not into the fifo", self.system_log())

    def test_a_file_swapped_for_a_link_after_it_was_opened(self):
        route = (PID, "agent", "s6")
        self.log(route, "before the swap")
        path = self.session_dir("s6") / "session.log"
        path.unlink()
        path.symlink_to(self.outside / "swapped.log")
        self.log(route, "after the swap")
        self.flush()
        self.assertEqual(self.outside_files(), [])
        self.assertIn("after the swap", self.system_log())

    def test_a_link_in_the_metas_place_is_replaced_never_written_through(self):
        folder = self.session_dir("s7")
        folder.mkdir(parents=True)
        (folder / "meta.json").symlink_to(self.outside / "meta.json")
        self.log((PID, "agent", "s7"), "x")
        self.assertEqual(self.outside_files(), [])
        self.assertFalse((folder / "meta.json").is_symlink())
        self.assertEqual(_meta(folder / "meta.json")["session_id"], "s7")

    def test_a_link_where_the_legacy_folder_goes(self):
        (self.root / "system" / "agent").mkdir(parents=True)
        (self.root / "system" / "agent" / "legacy").symlink_to(self.outside, target_is_directory=True)
        src = Path(tempfile.mkdtemp())
        (src / "codefix.log").write_text("old\n")
        self.assertEqual(lc.copy_legacy_module_logs(self.root, (("cypherfix_codefix", src),)), 0)
        self.assertEqual(self.outside_files(), [])

    def test_a_new_run_of_the_route_tries_its_place_again(self):
        folder = self.session_dir("s8")
        folder.mkdir(parents=True)
        (folder / "session.log").symlink_to(self.outside / "target.log")
        self.log((PID, "agent", "s8"), "diverted")
        (folder / "session.log").unlink()
        lc.bind_route(PID, "agent", "s8")
        self.logger.info("back home")
        self.flush()
        self.assertEqual(_read(folder / "session.log").strip(), "back home")


# -----------------------------------------------------------------------------
class TestVanishedEntries(_Book):
    """A Triage or CodeFix entry deleted after it was first written (a project teardown,
    a person's delete) is never brought back by the run's later records or meta updates."""

    def test_finish_after_the_folder_was_removed_writes_nothing(self):
        route = (PID, "triage", "run_gone")
        self.log(route, "during the run")
        __import__("shutil").rmtree(self.root / "projects" / PID)
        self.assertFalse(lc.update_route_meta(*route, triage_run_id="tr-1"))
        lc.finish_route(*route, "completed")
        self.log(route, "a late exception line")
        self.flush()
        self.assertFalse((self.root / "projects" / PID).exists(), "the teardown's folder stays removed")
        self.assertIn("a late exception line", _read(self.root / "system" / "agent" / "agent.log"))

    def test_a_deleted_meta_is_not_written_again(self):
        route = (PID, "codefix", "session_M")
        self.log(route, "x")
        [meta] = self.entries("codefix", ".meta.json")
        meta.unlink()
        self.assertFalse(lc.update_route_meta(*route, status="failed"))
        self.assertFalse(meta.exists())

    def test_a_deleted_log_is_not_written_again(self):
        route = (PID, "triage", "run_log")
        self.log(route, "x")
        [log] = self.entries("triage", ".log")
        log.unlink()
        self.log(route, "after the delete")
        self.flush()
        self.assertFalse(log.exists())
        self.assertIn("after the delete", _read(self.root / "system" / "agent" / "agent.log"))

    def test_the_next_run_of_a_codefix_session_starts_a_new_entry(self):
        route = (PID, "codefix", "session_N")
        with mock.patch.object(lc, "_utc_stamp", side_effect=["20260101T000000Z", "20260102T000000Z"]):
            self.log(route, "first fix")
            __import__("shutil").rmtree(self.root / "projects" / PID / "codefix")
            lc.release_route(*route)
            lc.bind_route(*route)
            self.assertTrue(lc.update_route_meta(*route, remediation_id="rem-2"))
            self.logger.info("second fix")
        self.flush()
        [log] = self.entries("codefix", ".log")
        self.assertEqual(log.name, "20260102T000000Z_session_N.log")
        self.assertEqual(_read(log).strip(), "second fix")

    def test_an_agent_session_folder_does_come_back(self):
        # A chat's folder deleted under a running session is recreated (the deleted-file
        # rule); only the conversation delete's tombstone keeps it away.
        route = (PID, "agent", "session_BACK")
        self.log(route, "x")
        __import__("shutil").rmtree(self.session_dir("session_BACK"))
        self.log(route, "y")
        self.flush()
        self.assertEqual(_read(self.session_dir("session_BACK") / "session.log").strip(), "y")


class TestStreamsAfterARecreate(_Book):
    def test_the_meta_lists_both_streams_again(self):
        route = (PID, "agent", "session_S")
        self.log(route, "prose")
        self.log(route, '{"kind": "decision"}', events=True)
        __import__("shutil").rmtree(self.session_dir("session_S"))
        self.log(route, "prose again")
        self.log(route, '{"kind": "decision"}', events=True)
        self.assertEqual(_meta(self.session_dir("session_S") / "meta.json")["streams"],
                         ["session.log", "events.jsonl"])


class TestOnlyARealTurnReopensAClosedRoute(_Book):
    """The Stop button's handler builds a config to read the run's state; it is not a
    new turn, so after a conversation delete's stop its route stays closed."""

    def _cfg(self):
        try:
            from orchestrator_helpers import config as cfg
        except Exception as e:  # pragma: no cover - host without image deps
            self.skipTest(f"orchestrator_helpers.config needs image deps: {e}")
        return cfg

    def test_a_config_built_by_the_stop_handler_keeps_the_route_closed(self):
        cfg = self._cfg()
        lc.close_route(PID, "agent", "session_T")
        cfg.create_config("person", PID, "session_T", "owner", new_turn=False)
        self.logger.info("the stop handler's line")
        self.flush()
        self.assertFalse(self.session_dir("session_T").exists())
        self.assertIn("the stop handler's line", _read(self.root / "system" / "agent" / "agent.log"))

    def test_a_turn_reopens_it(self):
        cfg = self._cfg()
        lc.close_route(PID, "agent", "session_U")
        cfg.create_config("person", PID, "session_U", "owner")
        self.logger.info("the next turn")
        self.flush()
        self.assertIn("the next turn", _read(self.session_dir("session_U") / "session.log"))


# -----------------------------------------------------------------------------
class TestCaseInsensitiveDisks(_Book):
    """route_key keeps mixed-case safe ids, and on a case-insensitive disk (Docker Desktop
    on macOS) `session_x` opens `SESSION_X`: another person's chat. A name made from a
    route key is used only when its folder lists that exact spelling (CONTRACTS.md §1);
    otherwise the route goes to system/agent/, once warned.

    Simulated here: the open succeeds on a real folder or file (it stands for the
    victim's, reached through the other spelling) while os.listdir of its parent
    reports the spelling the disk stored."""

    def listing_says(self, folder: Path, names):
        real = os.listdir
        folder = os.path.realpath(folder)

        def listdir(path="."):
            if isinstance(path, int) and os.readlink(f"/proc/self/fd/{path}") == folder:
                return list(names)
            return real(path)

        return mock.patch.object(lc.os, "listdir", side_effect=listdir)

    def system_log(self):
        return _read(self.root / "system" / "agent" / "agent.log")

    def test_a_case_variant_session_diverts_and_the_victims_folder_gets_nothing(self):
        victim = self.session_dir("session_x")
        victim.mkdir(parents=True)
        (victim / "session.log").write_text("the victim's line\n")
        victim_meta = {"schema": 1, "id": "agent/SESSION_X", "session_id": "SESSION_X"}
        (victim / "meta.json").write_text(json.dumps(victim_meta))
        with self.listing_says(victim.parent, ["SESSION_X"]), \
                self.assertLogs(lc._logger, level="WARNING") as said:
            self.log((PID, "agent", "session_x"), "the attacker's first line")
            self.log((PID, "agent", "session_x"), "the attacker's second line")
            self.log((PID, "agent", "session_x"), '{"kind": "decision"}', events=True)
            self.assertFalse(lc.update_route_meta(PID, "agent", "session_x", note="x"))
        self.flush()
        self.assertEqual(_read(victim / "session.log"), "the victim's line\n")
        self.assertEqual(_meta(victim / "meta.json"), victim_meta)
        self.assertFalse((victim / "events.jsonl").exists())
        self.assertIn("the attacker's first line", self.system_log())
        self.assertIn("the attacker's second line", self.system_log())
        self.assertIn("decision", _read(self.root / "system" / "agent" / "agent.events.jsonl"))
        self.assertEqual(len([m for m in said.output if "another spelling" in m]), 1, said.output)

    def test_a_case_variant_stem_diverts_and_the_victims_entry_gets_nothing(self):
        stamp = "20260101T000000Z"
        folder = self.root / "projects" / PID / "codefix"
        folder.mkdir(parents=True)
        (folder / f"{stamp}_cf_x.log").write_text("the victim's fix\n")
        (folder / f"{stamp}_cf_x.meta.json").write_text('{"codefix_session_id": "CF_X"}')
        with mock.patch.object(lc, "_utc_stamp", return_value=stamp), \
                self.listing_says(folder, [f"{stamp}_CF_X.log", f"{stamp}_CF_X.meta.json"]):
            self.log((PID, "codefix", "cf_x"), "the attacker's fix")
            self.assertFalse(lc.update_route_meta(PID, "codefix", "cf_x", remediation_id="rem-9"))
        self.flush()
        self.assertEqual(_read(folder / f"{stamp}_cf_x.log"), "the victim's fix\n")
        self.assertEqual(_meta(folder / f"{stamp}_cf_x.meta.json"), {"codefix_session_id": "CF_X"})
        self.assertIn("the attacker's fix", self.system_log())

    def test_a_case_variant_meta_alone_is_never_written_over(self):
        stamp = "20260101T000000Z"
        folder = self.root / "projects" / PID / "codefix"
        folder.mkdir(parents=True)
        (folder / f"{stamp}_cf_y.meta.json").write_text('{"codefix_session_id": "CF_Y"}')
        with mock.patch.object(lc, "_utc_stamp", return_value=stamp), \
                self.listing_says(folder, [f"{stamp}_CF_Y.meta.json"]):
            self.assertFalse(lc.update_route_meta(PID, "codefix", "cf_y", remediation_id="rem-9"))
            self.log((PID, "codefix", "cf_y"), "after the refused update")
        self.flush()
        self.assertEqual(_meta(folder / f"{stamp}_cf_y.meta.json"), {"codefix_session_id": "CF_Y"})
        self.assertFalse((folder / f"{stamp}_cf_y.log").exists())
        self.assertIn("after the refused update", self.system_log())

    def test_the_flat_layout_checks_the_exact_name_too(self):
        flat_root = self.root / "flat"
        flat_root.mkdir()
        (flat_root / "agent.session_x.log").write_text("the victim's line\n")
        book = lc._RouteBook(flat_root, "flat")
        handler = lc.PerSessionRoutingHandler(book, "prose", logging.Formatter("%(message)s"))
        self.addCleanup(handler.close)
        logger = self._logger(f"test.routes.flatcase.{self.id()}", handler)
        with self.listing_says(flat_root, ["agent.SESSION_X.log"]):
            current_log_route.set((PID, "agent", "session_x"))
            logger.info("the attacker's line")
        handler.flush()
        self.assertEqual(_read(flat_root / "agent.session_x.log"), "the victim's line\n")
        self.assertIn("the attacker's line", _read(flat_root / "agent.log"))

    def test_on_a_case_sensitive_disk_both_spellings_keep_their_own_folders(self):
        with self.assertNoLogs(lc._logger, level="WARNING"):
            self.log((PID, "agent", "SESSION_X"), "upper")
            self.log((PID, "agent", "session_x"), "lower")
        self.flush()
        self.assertEqual(_read(self.session_dir("SESSION_X") / "session.log").strip(), "upper")
        self.assertEqual(_read(self.session_dir("session_x") / "session.log").strip(), "lower")
        self.assertFalse((self.root / "system").exists())

    def test_the_spelling_is_checked_once_per_open_not_per_record(self):
        self.session_dir("session_c").mkdir(parents=True)       # it exists: its name is checked
        real = os.listdir
        with mock.patch.object(lc.os, "listdir", side_effect=real) as listdir:
            self.log((PID, "agent", "session_c"), "first")
            after_open = listdir.call_count
            for i in range(50):
                self.log((PID, "agent", "session_c"), f"line {i}")
        self.flush()
        self.assertGreater(after_open, 0, "the open did check the spelling")
        self.assertEqual(listdir.call_count, after_open, "no listing per record")
        self.assertIn("line 49", _read(self.session_dir("session_c") / "session.log"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
