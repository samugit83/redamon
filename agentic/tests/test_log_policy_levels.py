"""
Logs Management phase 3, the agent side: each run's log switch and level.

- log_policy_from_settings reads the chat's LOG_AGENT_ENABLED / LOG_AGENT_LEVEL (and
  the keys Triage and CodeFix use), with the Prisma defaults for anything malformed.
- SessionPolicyFilter: normal drops DEBUG, verbose and debug keep it, off drops every
  record (no file, no meta); the events stream follows the switch only.
- A record outside any run's context is written under the defaults, even after
  another project loaded (get_setting there answers with that project's values).
- A route bound where no run's policy is takes its project's last loaded policy, and
  before the first one its records are held (bounded): an off project never gets a
  byte or a meta, an on one loses no line, also across Stop then Query.
- The single-file handler (LOG_PER_SESSION off) keeps the same policy; the console
  cuts a debug run's records and bounds its share.
- load_project_settings: `debug` sets LOG_LLM_VERBOSE and a large
  LOG_TOOL_OUTPUT_MAX_CHARS in that run's settings only; two concurrent runs never
  see each other's values or policies.

Run in the gate with: ./agentic/run_tests.sh tests/test_log_policy_levels.py
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_AGENTIC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _AGENTIC_DIR)

import logging_config as lc  # noqa: E402
import project_settings as ps  # noqa: E402
from agent_context import (  # noqa: E402
    LogPolicy, current_log_policy, current_log_route, current_log_session_id, log_policy_from_settings,
)

PID = "cm000000000000000000000aa"
MB = 1024 * 1024


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def policy(level="normal", enabled=True) -> LogPolicy:
    return LogPolicy(enabled=enabled, level=level, max_bytes=10 * MB, backups=5)


def _restore_events_logger(handlers):
    events = logging.getLogger("session_events")
    for handler in list(events.handlers):
        handler.close()
    events.handlers[:] = handlers


# -----------------------------------------------------------------------------
class TestPolicyFromSettings(unittest.TestCase):
    def test_no_settings_are_on_normal_and_the_default_size(self):
        for settings in (None, {}):
            self.assertEqual(log_policy_from_settings(settings), LogPolicy(True, "normal", 10 * MB, 5))

    def test_the_chat_reads_its_switch_and_level(self):
        got = log_policy_from_settings({"LOG_AGENT_ENABLED": False, "LOG_AGENT_LEVEL": "debug",
                                        "LOG_MAX_MB": 2, "LOG_BACKUP_COUNT": 1})
        self.assertEqual(got, LogPolicy(False, "debug", 2 * MB, 1))
        self.assertEqual(log_policy_from_settings({"LOG_AGENT_LEVEL": "verbose"}).level, "verbose")

    def test_a_malformed_value_reads_as_the_prisma_default(self):
        for enabled in ("false", 0, None, [False]):
            self.assertTrue(log_policy_from_settings({"LOG_AGENT_ENABLED": enabled}).enabled, enabled)
        for level in ("DEBUG", "trace", "", None, ["debug"], 3):
            self.assertEqual(log_policy_from_settings({"LOG_AGENT_LEVEL": level}).level, "normal", level)

    def test_triage_and_codefix_read_their_own_keys_only(self):
        self.assertEqual(lc.run_log_policy({"log_enabled": False, "log_level": "verbose"}),
                         LogPolicy(False, "verbose", 10 * MB, 5))
        chat_only = lc.run_log_policy({"LOG_AGENT_ENABLED": False, "LOG_AGENT_LEVEL": "debug"})
        self.assertEqual((chat_only.enabled, chat_only.level), (True, "normal"))
        self.assertEqual(lc.run_log_policy({}), lc.DEFAULT_LOG_POLICY, "a failed settings load")

    def test_the_chat_keys_are_agent_settings_loaded_from_their_columns(self):
        self.assertIs(ps.DEFAULT_AGENT_SETTINGS["LOG_AGENT_ENABLED"], True)
        self.assertEqual(ps.DEFAULT_AGENT_SETTINGS["LOG_AGENT_LEVEL"], "normal")
        self.assertEqual(ps.AGENT_SETTING_COLUMNS["LOG_AGENT_ENABLED"], "logAgentEnabled")
        self.assertEqual(ps.AGENT_SETTING_COLUMNS["LOG_AGENT_LEVEL"], "logAgentLevel")
        self.assertEqual(lc.DEFAULT_LOG_POLICY, LogPolicy(True, "normal", 10 * MB, 5))


# -----------------------------------------------------------------------------
class _Routed(unittest.TestCase):
    """The prose and events routing handlers on a temporary logs root, each on a
    private logger; logging_config's book pointed at that root for the test."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.book = lc._RouteBook(self.root)
        fmt = logging.Formatter("%(levelname)s %(message)s")
        self.prose = lc.PerSessionRoutingHandler(self.book, "prose", fmt)
        self.events = lc.PerSessionRoutingHandler(self.book, "events", logging.Formatter("%(message)s"))
        self.logger = self._logger(f"test.levels.{self.id()}", self.prose)
        self.events_logger = self._logger(f"test.levels.events.{self.id()}", self.events)
        self._saved_book = lc._BOOK
        lc._BOOK = self.book
        self._tokens = [current_log_route.set(None), current_log_policy.set(None)]
        self.addCleanup(self._restore)

    @staticmethod
    def _logger(name, handler):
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

    def in_run(self, sid, run_policy):
        current_log_route.set((PID, "agent", sid))
        current_log_policy.set(run_policy)

    def flush(self):
        self.prose.flush()
        self.events.flush()

    def session(self, sid) -> Path:
        return self.root / "projects" / PID / "agent" / sid


class TestTheLevelFilter(_Routed):
    def test_normal_drops_debug_and_keeps_info_and_up(self):
        self.in_run("session_N", policy("normal"))
        self.logger.debug("node internals")
        self.logger.info("a decision")
        self.logger.warning("a warning")
        self.flush()
        text = _read(self.session("session_N") / "session.log")
        self.assertIn("INFO a decision", text)
        self.assertIn("WARNING a warning", text)
        self.assertNotIn("node internals", text)

    def test_verbose_and_debug_keep_debug(self):
        for level in ("verbose", "debug"):
            self.in_run(f"session_{level}", policy(level))
            self.logger.debug(f"node internals at {level}")
            self.logger.info(f"a decision at {level}")
        self.flush()
        for level in ("verbose", "debug"):
            text = _read(self.session(f"session_{level}") / "session.log")
            self.assertIn(f"DEBUG node internals at {level}", text)
            self.assertIn(f"INFO a decision at {level}", text)

    def test_off_writes_nothing_not_even_a_meta(self):
        self.in_run("session_OFF", policy("debug", enabled=False))
        self.logger.debug("d")
        self.logger.info("i")
        self.logger.error("e")
        self.events_logger.info(json.dumps({"event": "decision"}))
        self.assertFalse(lc.update_route_meta(PID, "agent", "session_OFF", note="x"))
        current_log_route.set((PID, "triage", "run_OFF"))
        self.logger.info("a triage line")
        lc.finish_route(PID, "triage", "run_OFF", "completed")
        self.flush()
        self.assertFalse((self.root / "projects").exists(), sorted(map(str, self.root.rglob("*"))))
        self.assertFalse((self.root / "system").exists(), "nor is a record of an off run diverted")

    def test_the_events_stream_follows_the_switch_and_ignores_the_level(self):
        self.in_run("session_EVT", policy("normal"))
        self.events_logger.debug(json.dumps({"event": "below_info"}))
        self.events_logger.info(json.dumps({"event": "decision"}))
        self.in_run("session_EVT_OFF", policy("verbose", enabled=False))
        self.events_logger.info(json.dumps({"event": "decision"}))
        self.flush()
        lines = _read(self.session("session_EVT") / "events.jsonl").splitlines()
        self.assertEqual([json.loads(line)["event"] for line in lines], ["below_info", "decision"])
        self.assertFalse(self.session("session_EVT_OFF").exists())

    def test_a_record_of_no_route_in_an_off_run_is_written_nowhere(self):
        current_log_route.set(None)
        current_log_policy.set(policy("normal", enabled=False))
        self.logger.info("a run's line before its route binds")
        current_log_policy.set(None)
        self.logger.info("housekeeping of no run")
        self.flush()
        text = _read(self.root / "system" / "agent" / "agent.log")
        self.assertIn("housekeeping of no run", text)
        self.assertNotIn("before its route binds", text)


class TestHeldUntilTheProjectsFirstPolicy(_Routed):
    """A route bound where no run's policy is takes its project's last loaded policy;
    before the first load since the agent started, its records wait (bounded)."""

    def setUp(self):
        super().setUp()
        patcher = mock.patch.object(lc, "_RUN_POLICIES", lc._RunPolicies())
        patcher.start()
        self.addCleanup(patcher.stop)

    def bound_without_policy(self, sid):
        current_log_route.set((PID, "agent", sid))
        current_log_policy.set(None)

    def test_an_off_project_never_gets_a_byte_nor_a_meta(self):
        self.bound_without_policy("session_OFF")
        self.logger.info("Processing query: the first fifty characters")
        self.events_logger.info(json.dumps({"event": "decision"}))
        self.assertFalse(lc.update_route_meta(PID, "agent", "session_OFF", note="x"))
        self.flush()
        self.assertFalse((self.root / "projects").exists(), "held, not written")
        lc.note_run_policy(PID, "agent", policy("normal", enabled=False))
        self.logger.info("Guidance queued")              # later: the known policy, off
        self.assertFalse(lc.update_route_meta(PID, "agent", "session_OFF", note="y"))
        self.flush()
        self.assertFalse((self.root / "projects").exists(), sorted(map(str, self.root.rglob("*"))))

    def test_an_on_project_loses_no_line(self):
        self.bound_without_policy("session_ON")
        self.logger.info("first")
        self.logger.debug("a detail below normal")
        self.logger.warning("second")
        self.events_logger.info(json.dumps({"event": "decision"}))
        self.flush()
        self.assertFalse(self.session("session_ON").exists())
        lc.note_run_policy(PID, "agent", policy("normal"))
        self.logger.info("third")                        # written at once, the policy is known
        self.flush()
        lines = _read(self.session("session_ON") / "session.log").splitlines()
        self.assertEqual(lines, ["INFO first", "WARNING second", "INFO third"])
        self.assertEqual(_read(self.session("session_ON") / "events.jsonl").splitlines(),
                         [json.dumps({"event": "decision"})])

    def test_a_held_record_keeps_the_text_it_had_when_logged(self):
        self.bound_without_policy("session_ARGS")
        items = ["a"]
        self.logger.info("items: %s", items)
        items.append("b")
        lc.note_run_policy(PID, "agent", policy("normal"))
        self.flush()
        self.assertEqual(_read(self.session("session_ARGS") / "session.log"), "INFO items: ['a']\n")

    def test_a_failed_load_writes_what_was_held_under_the_defaults_and_keeps_a_known_policy(self):
        self.bound_without_policy("session_FAIL")
        self.logger.info("held while the webapp is down")
        lc.note_run_policy(PID, "agent", lc.DEFAULT_LOG_POLICY, remember=False)
        self.flush()
        self.assertIn("held while the webapp is down", _read(self.session("session_FAIL") / "session.log"))

        lc.note_run_policy("p-known-off", "agent", policy(enabled=False))
        lc.note_run_policy("p-known-off", "agent", lc.DEFAULT_LOG_POLICY, remember=False)
        current_log_route.set(("p-known-off", "agent", "session_K"))
        self.logger.info("the known policy still says off")
        self.flush()
        self.assertFalse((self.root / "projects" / "p-known-off").exists())

    def test_a_full_buffer_is_written_under_the_defaults(self):
        self.bound_without_policy("session_FULL")
        with mock.patch.object(lc, "HELD_MAX_RECORDS", 3):
            for i in range(4):
                self.logger.info(f"line {i}")
        self.flush()
        self.assertEqual(_read(self.session("session_FULL") / "session.log").splitlines(),
                         [f"INFO line {i}" for i in range(4)])

    def test_another_projects_load_releases_nothing(self):
        self.bound_without_policy("session_WAIT")
        self.logger.info("waiting for my own project")
        lc.note_run_policy("p-other", "agent", policy("normal"))
        lc.note_run_policy(PID, "triage", policy("normal"))
        self.flush()
        self.assertFalse(self.session("session_WAIT").exists())


class TestStopThenQuery(unittest.TestCase):
    """The websocket's order: Stop builds a config in the receive loop to read the run's
    state, the next query's run task starts from that loop's context, loads the
    project's settings, then binds its route. The root logger and setup_logging as the
    agent runs them, on a temporary logs root."""

    def setUp(self):
        try:
            from orchestrator_helpers.config import create_config
        except Exception as e:  # pragma: no cover - host without image deps
            self.skipTest(f"orchestrator_helpers.config needs image deps: {e}")
        self.create_config = create_config
        self.tmp = Path(tempfile.mkdtemp())
        root = logging.getLogger()
        saved = (list(root.handlers), root.level, lc._BOOK, lc.LOG_ROOT, lc.LOG_DIR)
        self.addCleanup(_restore_events_logger, list(logging.getLogger("session_events").handlers))
        lc.LOG_ROOT = self.tmp / "root"
        lc.LOG_ROOT.mkdir()
        lc.LOG_DIR = self.tmp / "flat"
        for patcher in (mock.patch.object(lc, "_RUN_POLICIES", lc._RunPolicies()),
                        mock.patch.dict(os.environ, {"WEBAPP_API_URL": "http://webapp.invalid"}),
                        mock.patch.object(ps, "_settings", None),
                        mock.patch.object(ps, "_current_project_id", None)):
            patcher.start()
            self.addCleanup(patcher.stop)
        lc.setup_logging(log_to_console=False, log_to_file=True)

        def restore():
            for handler in list(root.handlers):
                handler.close()
            root.handlers.clear()
            handlers, level, book, log_root, log_dir = saved
            for handler in handlers:
                root.addHandler(handler)
            root.setLevel(level)
            lc._BOOK, lc.LOG_ROOT, lc.LOG_DIR = book, log_root, log_dir
        self.addCleanup(restore)

    def stop_then_query(self, project_id, enabled):
        log = logging.getLogger("websocket_api")

        def fetch(_project_id, _url, **_kw):
            return {**ps.DEFAULT_AGENT_SETTINGS, "LOG_AGENT_ENABLED": enabled}

        async def run_task():
            log.info(f"run task starts {project_id}")
            ps.load_project_settings(project_id)
            self.create_config("u1", project_id, "session_S", "u1")
            log.info(f"inside the run {project_id}")

        async def receive_loop():
            self.create_config("u1", project_id, "session_S", "u1", new_turn=False)
            log.info(f"Execution stopped {project_id}")
            log.info(f"Processing query {project_id}: the first fifty characters")
            await asyncio.create_task(run_task())
            log.info(f"Guidance queued {project_id}")

        with mock.patch.object(ps, "fetch_agent_settings", fetch):
            contextvars.copy_context().run(asyncio.run, receive_loop())
        for handler in logging.getLogger().handlers:
            handler.flush()

    def test_the_stop_handlers_config_binds_nothing(self):
        def stop():
            current_log_route.set(None)
            current_log_session_id.set("")
            config = self.create_config("u1", "projoff1", "session_S", "u1", new_turn=False)
            return config["configurable"]["session_id"], current_log_route.get(), current_log_session_id.get()

        self.assertEqual(contextvars.copy_context().run(stop), ("session_S", None, ""))

    def test_an_off_project_gets_no_folder_and_no_meta(self):
        self.stop_then_query("projoff1", enabled=False)
        self.assertFalse((lc.LOG_ROOT / "projects" / "projoff1").exists(),
                         sorted(map(str, lc.LOG_ROOT.rglob("*"))))
        self.assertNotIn("inside the run projoff1", _read(lc.LOG_ROOT / "system" / "agent" / "agent.log"))

    def test_an_on_project_loses_no_line(self):
        self.stop_then_query("projon1", enabled=True)
        session = _read(lc.LOG_ROOT / "projects" / "projon1" / "agent" / "session_S" / "session.log")
        system = _read(lc.LOG_ROOT / "system" / "agent" / "agent.log")
        self.assertIn("inside the run projon1", session)
        for line in ("Execution stopped projon1", "Processing query projon1", "run task starts projon1",
                     "Guidance queued projon1"):
            self.assertIn(line, system + session, line)


class TestTheSingleFileHandler(unittest.TestCase):
    """LOG_PER_SESSION off: every record goes to system/agent/agent.log, under the same
    policy as the routed files."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        root = logging.getLogger()
        saved = (list(root.handlers), root.level, lc._BOOK, lc.LOG_ROOT, lc.get_setting)
        self.addCleanup(_restore_events_logger, list(logging.getLogger("session_events").handlers))
        lc.LOG_ROOT = self.tmp
        lc.get_setting = lambda key, default=None: False if key == "LOG_PER_SESSION" else default
        tokens = [current_log_route.set(None), current_log_policy.set(None)]
        patcher = mock.patch.object(lc, "_RUN_POLICIES", lc._RunPolicies())
        patcher.start()
        self.addCleanup(patcher.stop)
        lc.setup_logging(log_to_console=False, log_to_file=True)

        def restore():
            for handler in list(root.handlers):
                handler.close()
            root.handlers.clear()
            handlers, level, book, log_root, get_setting = saved
            for handler in handlers:
                root.addHandler(handler)
            root.setLevel(level)
            lc._BOOK, lc.LOG_ROOT, lc.get_setting = book, log_root, get_setting
            current_log_route.reset(tokens[0])
            current_log_policy.reset(tokens[1])
        self.addCleanup(restore)
        self.logger = logging.getLogger("test.single_file")

    def text(self):
        for handler in logging.getLogger().handlers:
            handler.flush()
        return _read(self.tmp / "system" / "agent" / "agent.log")

    def test_it_keeps_the_runs_switch_and_level_and_holds_until_the_first_policy(self):
        self.assertFalse(isinstance(logging.getLogger().handlers[0], lc.PerSessionRoutingHandler))
        current_log_route.set((PID, "agent", "session_OFF"))
        current_log_policy.set(policy("debug", enabled=False))
        self.logger.info("an off run's line")
        current_log_route.set((PID, "agent", "session_N"))
        current_log_policy.set(policy("normal"))
        self.logger.debug("a detail below normal")
        self.logger.info("a normal run's line")
        current_log_route.set(("p-first", "agent", "session_F"))
        current_log_policy.set(None)
        self.logger.info("before the project's first load")
        self.assertNotIn("before the project's first load", self.text())
        lc.note_run_policy("p-first", "agent", policy("normal"))
        text = self.text()
        self.assertIn("a normal run's line", text)
        self.assertIn("before the project's first load", text)
        self.assertNotIn("an off run's line", text)
        self.assertNotIn("a detail below normal", text)


class TestTheConsoleUnderDebug(_Routed):
    """A debug run logs the full prompt every iteration and its tools' whole output: the
    console gets a bounded head of each record and a bounded share a minute; the
    session log keeps every character."""

    def setUp(self):
        super().setUp()
        import io
        self.out = io.StringIO()
        self.now = [0.0]
        self.console = lc.ConsoleHandler(self.out, clock=lambda: self.now[0])
        self.console.setFormatter(logging.Formatter("%(message)s"))
        # Before the routing handler, as in setup_logging: a cut there must not reach the file.
        self.logger.handlers.insert(0, self.console)

    def test_a_debug_runs_long_record_is_cut_on_the_console_only(self):
        self.in_run("session_DBG", policy("debug"))
        self.logger.info("x" * 10_000)
        self.flush()
        printed = self.out.getvalue()
        self.assertTrue(printed.startswith("x" * lc.CONSOLE_DEBUG_HEAD + " ... [5904 more characters"), printed[-200:])
        self.assertIn("the full text is in the session log", printed)
        self.assertLess(len(printed), lc.CONSOLE_DEBUG_HEAD + 200)
        self.assertEqual(_read(self.session("session_DBG") / "session.log"), "INFO " + "x" * 10_000 + "\n")

    def test_a_debug_route_gets_a_bounded_share_a_minute(self):
        self.in_run("session_FLOOD", policy("debug"))
        for i in range(100):
            self.logger.info(f"  | tool output line {i:03d} " + "y" * 2000)
        printed = self.out.getvalue()
        self.assertLessEqual(len(printed), lc.CONSOLE_DEBUG_BUDGET + 300)
        self.assertEqual(printed.count("the rest is in its session log only"), 1)
        self.now[0] += 61
        self.logger.info("a new minute")
        self.assertTrue(self.out.getvalue().endswith("a new minute\n"))
        self.flush()
        self.assertEqual(len(_read(self.session("session_FLOOD") / "session.log").splitlines()), 101)

    def test_other_levels_and_records_of_no_run_reach_the_console_whole(self):
        for level in ("normal", "verbose"):
            self.in_run(f"session_{level}", policy(level))
            self.logger.info(level + "z" * 10_000)
        current_log_route.set(None)
        current_log_policy.set(None)
        self.logger.info("none" + "z" * 10_000)
        printed = self.out.getvalue().splitlines()
        self.assertEqual([len(line) for line in printed], [10_006, 10_007, 10_004])


class TestARecordOfNoRun(_Routed):
    def test_uses_the_defaults_even_after_another_project_loaded(self):
        """get_setting outside a run answers with the last project loaded: it must
        never decide what the system file keeps."""
        projects = {"p-off": {"LOG_AGENT_ENABLED": False}, "p-verbose": {"LOG_AGENT_LEVEL": "verbose"}}

        def fetch(project_id, _url, **_kw):
            return {**ps.DEFAULT_AGENT_SETTINGS, **projects[project_id]}

        with mock.patch.dict(os.environ, {"WEBAPP_API_URL": "http://webapp.invalid"}), \
                mock.patch.object(ps, "fetch_agent_settings", fetch), \
                mock.patch.object(ps, "_settings", None), mock.patch.object(ps, "_current_project_id", None):
            for project_id in projects:
                contextvars.copy_context().run(ps.load_project_settings, project_id)
                # The trap is real: outside the run, get_setting sees that project.
                self.assertEqual({key: ps.get_setting(key) for key in projects[project_id]},
                                 projects[project_id])
                self.logger.debug(f"housekeeping detail after {project_id}")
                self.logger.info(f"housekeeping after {project_id}")
        self.flush()
        text = _read(self.root / "system" / "agent" / "agent.log")
        self.assertIn("housekeeping after p-off", text)
        self.assertIn("housekeeping after p-verbose", text)
        self.assertNotIn("housekeeping detail", text)


# -----------------------------------------------------------------------------
class TestDebugOverrides(unittest.TestCase):
    """`debug` derives two settings for that run only."""

    def setUp(self):
        for patcher in (mock.patch.dict(os.environ, {"WEBAPP_API_URL": "http://webapp.invalid"}),
                        mock.patch.object(ps, "_settings", None),
                        mock.patch.object(ps, "_current_project_id", None)):
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def fetching(by_project):
        def fetch(project_id, _url, **_kw):
            value = by_project[project_id]
            if isinstance(value, Exception):
                raise value
            return {**ps.DEFAULT_AGENT_SETTINGS, **value}
        return mock.patch.object(ps, "fetch_agent_settings", fetch)

    @staticmethod
    def load(project_id):
        """(settings, policy, what get_setting answers) inside that run's own context."""
        def turn():
            settings = ps.load_project_settings(project_id)
            return (settings, current_log_policy.get(),
                    (ps.get_setting("LOG_LLM_VERBOSE"), ps.get_setting("LOG_TOOL_OUTPUT_MAX_CHARS")))
        return contextvars.copy_context().run(turn)

    def test_debug_logs_the_full_prompt_and_tool_output_in_that_run(self):
        with self.fetching({"p1": {"LOG_AGENT_LEVEL": "debug"}}):
            settings, run_policy, seen = self.load("p1")
        self.assertEqual((settings["LOG_LLM_VERBOSE"], settings["LOG_TOOL_OUTPUT_MAX_CHARS"]), (True, 1_000_000))
        self.assertEqual(seen, (True, 1_000_000))
        self.assertEqual((run_policy.enabled, run_policy.level), (True, "debug"))
        self.assertEqual((ps.DEFAULT_AGENT_SETTINGS["LOG_LLM_VERBOSE"],
                          ps.DEFAULT_AGENT_SETTINGS["LOG_TOOL_OUTPUT_MAX_CHARS"]), (False, 4000))

    def test_normal_and_verbose_and_an_off_debug_override_nothing(self):
        cases = {"p-normal": {}, "p-verbose": {"LOG_AGENT_LEVEL": "verbose"},
                 "p-off": {"LOG_AGENT_LEVEL": "debug", "LOG_AGENT_ENABLED": False}}
        with self.fetching(cases):
            for project_id in cases:
                settings, _policy, seen = self.load(project_id)
                self.assertEqual((settings["LOG_LLM_VERBOSE"], settings["LOG_TOOL_OUTPUT_MAX_CHARS"]),
                                 (False, 4000), project_id)
                self.assertEqual(seen, (False, 4000), project_id)

    def test_a_failed_settings_fetch_logs_under_the_defaults(self):
        with self.fetching({"p1": ConnectionError("webapp down")}):
            settings, run_policy, seen = self.load("p1")
        self.assertEqual(settings[ps.SETTINGS_SOURCE_KEY], "default")
        self.assertEqual(run_policy, lc.DEFAULT_LOG_POLICY)
        self.assertEqual(seen, (False, 4000))

    def test_two_concurrent_runs_never_see_each_others_values(self):
        with self.fetching({"p-debug": {"LOG_AGENT_LEVEL": "debug"}, "p-normal": {}}):
            async def turn(project_id, loaded, both_loaded):
                ps.load_project_settings(project_id)
                loaded.append(project_id)
                if len(loaded) == 2:
                    both_loaded.set()
                await both_loaded.wait()
                return (ps.get_setting("LOG_LLM_VERBOSE"), ps.get_setting("LOG_TOOL_OUTPUT_MAX_CHARS"),
                        current_log_policy.get().level)

            async def main():
                loaded, both_loaded = [], asyncio.Event()
                return await asyncio.gather(turn("p-debug", loaded, both_loaded),
                                            turn("p-normal", loaded, both_loaded))

            debug_run, normal_run = asyncio.run(main())
        self.assertEqual(debug_run, (True, 1_000_000, "debug"))
        self.assertEqual(normal_run, (False, 4000, "normal"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
