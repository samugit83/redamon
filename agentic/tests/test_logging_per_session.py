"""
Unit + regression tests for per-session log routing.

The paths, metas and owners under the logs root are covered by test_logging_routes.py;
this file covers the routing handler itself and setup_logging's switches.

Covers:
  - PerSessionRoutingHandler fans records out to each session's session.log based on
    the current_log_route ContextVar, preserving interleaved order.
  - Records with no route fall back to the shared system/agent/agent.log.
  - I5 secret redaction still runs on the per-session files.
  - Folder names from hostile session ids stay inside their project.
  - Open file descriptors are bounded (LRU eviction), and the fallback is never
    evicted; files stay correct even after their handler was evicted.
  - setup_logging honours the LOG_PER_SESSION toggle (routing vs single file), and
    with no usable logs root installs no file handler under either: console only.
  - REGRESSION: current_log_session_id is a SEPARATE ContextVar from
    current_session_id, so the per-node set_tenant_context(user, project) call
    (which resets current_session_id to "") does NOT re-route a running
    session's logs. This is the whole reason the extra var exists.
  - REGRESSION: create_config / get_config_values bind the routing key and the
    session's route at the graph entrypoint (image-only deps -> skipped on host, run
    in the gate).

Run in the gate with: ./agentic/run_tests.sh tests/test_logging_per_session.py
"""
from __future__ import annotations

import io
import logging
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_AGENTIC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _AGENTIC_DIR)

import agent_context  # noqa: E402  (import-light, no heavy deps)
import logging_config  # noqa: E402  (imports only project_settings + stdlib)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _session(root: Path, session_id: str) -> Path:
    return root / "projects" / "p1" / "agent" / session_id


def _system_log(root: Path) -> Path:
    return root / "system" / "agent" / "agent.log"


class _RoutingBase(unittest.TestCase):
    """Attaches a PerSessionRoutingHandler to a private logger so tests never
    touch the root logger (which pytest and the app also use)."""

    max_open = 64

    def setUp(self):
        agent_context.current_log_session_id.set("")
        agent_context.current_log_route.set(None)
        self._tmp = tempfile.mkdtemp()
        self.dir = Path(self._tmp)
        fmt = logging.Formatter(
            logging_config.FILE_LOG_FORMAT, datefmt=logging_config.LOG_DATE_FORMAT
        )
        self.book = logging_config._RouteBook(self.dir)
        self.handler = logging_config.PerSessionRoutingHandler(
            self.book, "prose", fmt, max_open=self.max_open,
        )
        # A unique logger name per test id keeps handlers from leaking between tests.
        self.logger = logging.getLogger(f"test.persession.{self.id()}")
        self.logger.handlers.clear()
        self.logger.setLevel(logging.DEBUG)
        self.logger.propagate = False
        self.logger.addHandler(self.handler)

    def tearDown(self):
        self.handler.close()
        self.logger.handlers.clear()
        agent_context.current_log_session_id.set("")
        agent_context.current_log_route.set(None)

    def log_as(self, session_id: str, message: str):
        agent_context.current_log_route.set(("p1", "agent", session_id))
        self.logger.info(message)


class TestRouting(_RoutingBase):
    def test_records_route_to_per_session_files(self):
        self.log_as("session_AAA", "alpha one")
        self.log_as("session_BBB", "bravo one")
        self.log_as("session_AAA", "alpha two")
        self.handler.close()

        a = _read(_session(self.dir, "session_AAA") / "session.log")
        b = _read(_session(self.dir, "session_BBB") / "session.log")
        self.assertIn("alpha one", a)
        self.assertIn("alpha two", a)
        self.assertNotIn("bravo one", a)
        self.assertIn("bravo one", b)
        self.assertNotIn("alpha one", b)
        # order within a session is preserved
        self.assertLess(a.index("alpha one"), a.index("alpha two"))

    def test_unscoped_records_go_to_fallback(self):
        # no route bound (default None)
        self.logger.info("startup, no session")
        self.log_as("session_ZZZ", "scoped line")
        self.handler.close()

        fallback = _read(_system_log(self.dir))
        self.assertIn("startup, no session", fallback)
        self.assertNotIn("scoped line", fallback)
        self.assertIn("scoped line", _read(_session(self.dir, "session_ZZZ") / "session.log"))

    def test_triage_and_codefix_routes_get_files_of_their_own(self):
        agent_context.current_log_route.set(("p1", "triage", "abc123"))
        self.logger.info("a triage line")
        agent_context.current_log_route.set(("p1", "codefix", "session_CF"))
        self.logger.info("a codefix line")
        self.handler.close()
        [triage] = (self.dir / "projects" / "p1" / "triage").glob("*_abc123.log")
        [codefix] = (self.dir / "projects" / "p1" / "codefix").glob("*_session_CF.log")
        [triage_line] = _read(triage).splitlines()
        [codefix_line] = _read(codefix).splitlines()
        self.assertTrue(triage_line.endswith("| a triage line"), triage_line)
        self.assertTrue(codefix_line.endswith("| a codefix line"), codefix_line)
        self.assertFalse(_system_log(self.dir).exists(), "neither went to the system file")

    def test_redaction_applies_to_per_session_files(self):
        self.log_as("session_SEC", "authorization: Bearer abcdef1234567890 trailing")
        self.handler.close()
        content = _read(_session(self.dir, "session_SEC") / "session.log")
        self.assertIn("[REDACTED]", content)
        self.assertNotIn("abcdef1234567890", content)

    def test_folder_name_is_safe(self):
        # A hostile session id must not escape its project's folder or inject separators.
        self.log_as("../../etc/pwn abc", "sneaky")
        self.handler.close()
        agent_dir = self.dir / "projects" / "p1" / "agent"
        names = os.listdir(agent_dir)
        self.assertEqual(names, [logging_config.route_key("../../etc/pwn abc")])
        name = names[0]
        self.assertNotIn("/", name)
        self.assertNotIn(" ", name)
        self.assertNotIn("..", name)
        # the real guarantee: the resolved folder never escapes the project's agent folder
        resolved = (agent_dir / name).resolve()
        self.assertEqual(resolved.parent, agent_dir.resolve())
        self.assertIn("sneaky", _read(agent_dir / name / "session.log"))


class TestEviction(_RoutingBase):
    max_open = 3

    def test_lru_eviction_bounds_open_handlers_and_keeps_files(self):
        # First an unscoped record so the protected fallback handler is cached.
        self.logger.info("fallback line")
        for i in range(10):
            self.log_as(f"session_{i:02d}", f"line for {i}")
        # cache is bounded
        self.assertLessEqual(len(self.handler._handlers), self.max_open)
        # fallback is never evicted
        self.assertIn(("system", "agent", "agent.log"), self.handler._handlers)
        self.handler.close()
        # every session's file still exists with its content, even ones whose
        # in-memory handler was evicted mid-run
        for i in range(10):
            content = _read(_session(self.dir, f"session_{i:02d}") / "session.log")
            self.assertIn(f"line for {i}", content)

    def test_evicted_session_reopens_on_late_write(self):
        # Write to A, flood past the cap to evict A, then write to A again.
        self.log_as("session_A", "A first")
        for i in range(5):
            self.log_as(f"session_flood{i}", "x")
        self.log_as("session_A", "A second")
        self.handler.close()
        content = _read(_session(self.dir, "session_A") / "session.log")
        self.assertIn("A first", content)
        self.assertIn("A second", content)


class TestSetupToggle(unittest.TestCase):
    """Exercises setup_logging's LOG_PER_SESSION branch. Snapshots and restores
    the root logger + module globals so it does not disturb other tests."""

    def setUp(self):
        self._root = logging.getLogger()
        self._saved_handlers = list(self._root.handlers)
        self._saved_level = self._root.level
        self._events = logging.getLogger("session_events")
        self._saved_events = list(self._events.handlers)
        self._saved_log_root = logging_config.LOG_ROOT
        self._saved_book = logging_config._BOOK
        self._saved_get_setting = logging_config.get_setting
        self._tmp = tempfile.mkdtemp()
        agent_context.current_log_route.set(None)
        logging_config.LOG_ROOT = Path(self._tmp)

    def tearDown(self):
        for logger, saved in ((self._root, self._saved_handlers), (self._events, self._saved_events)):
            for h in list(logger.handlers):
                try:
                    h.close()
                except Exception:
                    pass
            logger.handlers[:] = saved
        self._root.setLevel(self._saved_level)
        logging_config.LOG_ROOT = self._saved_log_root
        logging_config._BOOK = self._saved_book
        logging_config.get_setting = self._saved_get_setting

    def _patch_setting(self, per_session: bool):
        real = self._saved_get_setting

        def fake(key, default=None):
            if key == "LOG_PER_SESSION":
                return per_session
            return real(key, default)

        logging_config.get_setting = fake

    def _file_handlers(self):
        return [
            h for h in self._root.handlers
            if isinstance(h, (logging_config.RotatingFileHandler,
                              logging_config.PerSessionRoutingHandler))
        ]

    def test_no_logs_root_installs_no_file_handler_under_either_toggle(self):
        logging_config.LOG_ROOT = Path(self._tmp) / "no-logs-root"
        for per_session in (True, False):
            with self.subTest(per_session=per_session):
                self._patch_setting(per_session)
                console = io.StringIO()
                with mock.patch.object(sys, "stderr", console):
                    logging_config.setup_logging(log_to_console=True, log_to_file=True)
                self.assertIsNone(logging_config._BOOK)
                self.assertEqual(self._file_handlers(), [])
                self.assertEqual([type(h) for h in self._events.handlers], [logging.NullHandler])
                agent_context.current_log_route.set(("p1", "agent", "session_NOROOT"))
                try:
                    logging.getLogger("test.persession.noroot").info(f"console only {per_session}")
                finally:
                    agent_context.current_log_route.set(None)
                text = console.getvalue()
                self.assertIn(f"console only {per_session}", text)
                self.assertEqual(len([l for l in text.splitlines() if "| ERROR" in l]), 1, text)
        self.assertEqual(os.listdir(self._tmp), [], "no file and no folder, the root included")

    def test_toggle_on_installs_routing_handler(self):
        self._patch_setting(True)
        logging_config.setup_logging(log_to_console=False, log_to_file=True)
        fhs = self._file_handlers()
        self.assertTrue(any(isinstance(h, logging_config.PerSessionRoutingHandler)
                            for h in fhs), fhs)

    def test_toggle_off_installs_single_file_handler(self):
        self._patch_setting(False)
        logging_config.setup_logging(log_to_console=False, log_to_file=True)
        fhs = self._file_handlers()
        self.assertTrue(fhs, "expected a file handler")
        self.assertFalse(any(isinstance(h, logging_config.PerSessionRoutingHandler)
                             for h in fhs), fhs)
        self.assertTrue(all(isinstance(h, logging_config.RotatingFileHandler)
                            for h in fhs), fhs)
        logging.getLogger("test.persession.single").info("one shared file")
        for h in fhs:
            h.flush()
        self.assertIn("one shared file", _read(_system_log(Path(self._tmp))))


class TestSeparateVarRegression(unittest.TestCase):
    """The routing key must survive a node's set_tenant_context(user, project),
    which resets current_session_id to "" mid-run."""

    def setUp(self):
        agent_context.current_log_session_id.set("")
        agent_context.current_session_id.set("")

    def test_set_tenant_context_does_not_clobber_log_session(self):
        agent_context.current_log_session_id.set("session_RUN")
        # A graph node re-asserts tenant context WITHOUT a session id.
        agent_context.set_tenant_context("user-1", "proj-1")
        # current_session_id is intentionally cleared...
        self.assertEqual(agent_context.current_session_id.get(), "")
        # ...but the log routing key must be untouched.
        self.assertEqual(agent_context.current_log_session_id.get(), "session_RUN")

    def test_log_session_var_is_distinct_object(self):
        self.assertIsNot(agent_context.current_log_session_id,
                         agent_context.current_session_id)


class TestConfigBindingRegression(unittest.TestCase):
    """create_config / get_config_values bind the routing key. These import
    orchestrator_helpers.config, which needs image-only deps (pydantic), so they
    skip cleanly on the host and run in the Docker gate."""

    def setUp(self):
        agent_context.current_log_session_id.set("")
        agent_context.current_log_route.set(None)

    def tearDown(self):
        agent_context.current_log_route.set(None)

    def _cfg(self):
        try:
            from orchestrator_helpers import config as cfg
        except Exception as e:  # pragma: no cover - host without image deps
            self.skipTest(f"orchestrator_helpers.config needs image deps: {e}")
        return cfg

    def test_create_config_binds_log_session(self):
        cfg = self._cfg()
        cfg.create_config("u", "p", "session_FROM_CONFIG")
        self.assertEqual(agent_context.current_log_session_id.get(),
                         "session_FROM_CONFIG")

    def test_get_config_values_binds_real_session(self):
        cfg = self._cfg()
        config = {"configurable": {"user_id": "u", "project_id": "p",
                                   "session_id": "session_FROM_VALUES"}}
        cfg.get_config_values(config)
        self.assertEqual(agent_context.current_log_session_id.get(),
                         "session_FROM_VALUES")

    def test_get_config_values_unknown_does_not_clobber(self):
        cfg = self._cfg()
        agent_context.current_log_session_id.set("session_KEEP")
        agent_context.current_log_route.set(("p", "agent", "session_KEEP"))
        # a config missing session_id yields "unknown" and must NOT overwrite
        cfg.get_config_values({"configurable": {"user_id": "u", "project_id": "p"}})
        self.assertEqual(agent_context.current_log_session_id.get(), "session_KEEP")
        self.assertEqual(agent_context.current_log_route.get(), ("p", "agent", "session_KEEP"))

    def test_create_config_binds_the_session_route_in_its_project(self):
        cfg = self._cfg()
        cfg.create_config("person", "proj-1", "session_ROUTE", tenant_user_id="owner")
        # The folder is the project's (the tenant's data); the person is not in the path.
        self.assertEqual(agent_context.current_log_route.get(),
                         ("proj-1", "agent", "session_ROUTE"))

    def test_create_config_without_a_session_binds_no_route(self):
        cfg = self._cfg()
        agent_context.current_log_route.set(("p", "agent", "session_PREVIOUS"))
        cfg.create_config("u", "p", "")
        self.assertIsNone(agent_context.current_log_route.get())

    def test_get_config_values_reasserts_the_route(self):
        cfg = self._cfg()
        cfg.get_config_values({"configurable": {"user_id": "u", "project_id": "proj-2",
                                                "session_id": "session_NODE"}})
        self.assertEqual(agent_context.current_log_route.get(),
                         ("proj-2", "agent", "session_NODE"))

    def test_an_unknown_project_never_becomes_a_route(self):
        cfg = self._cfg()
        cfg.get_config_values({"configurable": {"user_id": "u", "session_id": "session_NOPROJ"}})
        self.assertIsNone(agent_context.current_log_route.get())


class TestFlagDetection(unittest.TestCase):
    """session_log.detect_flags underpins the flag_captured event."""

    def setUp(self):
        import session_log  # host-importable (stdlib only)
        self.detect = session_log.detect_flags

    def test_detects_common_shapes(self):
        self.assertEqual(self.detect("here is flag{abc_123}"), ["flag{abc_123}"])
        self.assertEqual(self.detect("FLAG{UP_CASE}"), ["FLAG{UP_CASE}"])
        self.assertEqual(self.detect("nahamcon{win}"), ["nahamcon{win}"])

    def test_no_false_positive(self):
        self.assertEqual(self.detect("no flags here, just a { brace"), [])
        self.assertEqual(self.detect(""), [])
        self.assertEqual(self.detect(None), [])

    def test_skips_css_and_identifier_lookalikes(self):
        # CSS selectors / identifiers are the common false positive
        self.assertEqual(self.detect(".flag{color:red}"), [])
        self.assertEqual(self.detect("#flag{display:none}"), [])
        self.assertEqual(self.detect("my-flag{x}"), [])
        self.assertEqual(self.detect("keyflag{x}"), [])
        # 'key{...}' is not a recognised prefix (too collision-prone)
        self.assertEqual(self.detect("key{value}"), [])
        # but a real flag at a word boundary still matches
        self.assertEqual(self.detect("Response: flag{real_one}"), ["flag{real_one}"])
        self.assertEqual(self.detect("<p>FLAG{html_ok}</p>"), ["FLAG{html_ok}"])

    def test_dedup_preserves_order(self):
        out = self.detect("flag{a} noise flag{b} flag{a}")
        self.assertEqual(out, ["flag{a}", "flag{b}"])

    def test_multiline_body_is_bounded(self):
        # a runaway "{" with no close on the line must not match across newlines
        self.assertEqual(self.detect("flag{" + "\n" + "x}"), [])


class TestEventStream(_RoutingBase):
    """log_event() writes one JSON object per line to the per-session jsonl."""

    def setUp(self):
        super().setUp()
        import session_log
        self.session_log = session_log
        # Re-point the events logger at our tmp dir via a jsonl routing handler.
        self.events_logger = __import__("logging").getLogger("session_events")
        self._saved = list(self.events_logger.handlers)
        self._saved_level = self.events_logger.level
        self.events_logger.handlers.clear()
        self.events_logger.setLevel(__import__("logging").INFO)
        self.events_logger.propagate = False
        self.events_handler = logging_config.PerSessionRoutingHandler(
            self.book, "events", __import__("logging").Formatter("%(message)s"),
        )
        self.events_logger.addHandler(self.events_handler)

    def tearDown(self):
        self.events_handler.close()
        self.events_logger.handlers.clear()
        self.events_logger.setLevel(self._saved_level)
        for h in self._saved:
            self.events_logger.addHandler(h)
        super().tearDown()

    def test_event_written_as_json_to_session_file(self):
        import json
        agent_context.current_log_route.set(("p1", "agent", "session_EVT"))
        self.session_log.log_event("flag_captured", session="session_EVT",
                                   iteration=7, tool="execute_curl", flag="flag{x}")
        self.events_handler.close()
        path = _session(self.dir, "session_EVT") / "events.jsonl"
        lines = [l for l in _read(path).splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        obj = json.loads(lines[0])
        self.assertEqual(obj["kind"], "flag_captured")
        self.assertEqual(obj["flag"], "flag{x}")
        self.assertEqual(obj["iteration"], 7)

    def test_events_route_by_session_and_never_hit_prose_log(self):
        agent_context.current_log_route.set(("p1", "agent", "session_E1"))
        self.session_log.log_event("decision", action="plan_tools")
        agent_context.current_log_route.set(("p1", "agent", "session_E2"))
        self.session_log.log_event("decision", action="complete")
        self.events_handler.close()
        self.assertIn("plan_tools",
                      _read(_session(self.dir, "session_E1") / "events.jsonl"))
        self.assertIn("complete",
                      _read(_session(self.dir, "session_E2") / "events.jsonl"))
        # events must not leak into the prose per-session log
        self.assertFalse((_session(self.dir, "session_E1") / "session.log").exists())

    def test_secret_in_field_stays_valid_json_and_redacted(self):
        import json
        agent_context.current_log_route.set(("p1", "agent", "session_SECRET"))
        # an error field carrying a token shape that abuts the JSON closing quote
        self.session_log.log_event("tool_result", session="session_SECRET",
                                   error="Authorization=abcdef1234567890")
        self.events_handler.close()
        path = _session(self.dir, "session_SECRET") / "events.jsonl"
        lines = [l for l in _read(path).splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        obj = json.loads(lines[0])  # must be valid JSON despite the secret
        self.assertIn("[REDACTED]", obj["error"])
        self.assertNotIn("abcdef1234567890", obj["error"])

    def test_log_event_never_raises(self):
        # non-serialisable value falls back to str(), still one line, no raise
        agent_context.current_log_route.set(("p1", "agent", "session_SAFE"))
        self.session_log.log_event("weird", obj=object())
        self.events_handler.close()
        self.assertTrue((_session(self.dir, "session_SAFE") / "events.jsonl").exists())


class TestSetupInstallsEventStream(TestSetupToggle):
    def test_toggle_on_installs_event_stream_logger(self):
        self._patch_setting(True)  # LOG_PER_SESSION True; LOG_EVENT_STREAM default True
        logging_config.setup_logging(log_to_console=False, log_to_file=True)
        ev = logging.getLogger("session_events")
        self.assertFalse(ev.propagate)
        self.assertTrue(any(isinstance(h, logging_config.PerSessionRoutingHandler)
                            for h in ev.handlers), ev.handlers)

    def test_event_stream_off_still_isolates_logger(self):
        # LOG_EVENT_STREAM off: the logger must still NOT propagate (so unconditional
        # log_event calls can't leak JSON into the prose log/console) and must carry
        # only a NullHandler, not a routing handler.
        real = self._saved_get_setting

        def fake(key, default=None):
            if key == "LOG_PER_SESSION":
                return True
            if key == "LOG_EVENT_STREAM":
                return False
            return real(key, default)

        logging_config.get_setting = fake
        logging_config.setup_logging(log_to_console=False, log_to_file=True)
        ev = logging.getLogger("session_events")
        self.assertFalse(ev.propagate)
        self.assertFalse(any(isinstance(h, logging_config.PerSessionRoutingHandler)
                             for h in ev.handlers), ev.handlers)
        self.assertTrue(any(isinstance(h, logging.NullHandler) for h in ev.handlers))


if __name__ == "__main__":
    unittest.main(verbosity=2)
