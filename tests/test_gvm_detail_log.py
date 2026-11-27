"""GVM at Verbose / Debug: the scanner's loggers at DEBUG in <detail>/scanner.log,
and at Debug python-gvm's GMP exchange too, with stdout and stderr exactly as at
normal.

Drives the real gvm_scan.main.main() through tests/gvm_flow_fake.py. python-gvm is
not in the test image, so `gvm.connections` is a stand-in that logs exactly as
python-gvm 27.10's DebugConnection does.
"""

import io
import logging
import os
import signal
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scanners"))

from gvm_flow_fake import FakeScanner, GvmFlowTestCase, ok  # noqa: E402
from gvm_scan import gvm_scanner as gvm_mod  # noqa: E402
from gvm_scan import main as gvm_main  # noqa: E402
from gvm_scan import project_settings as gvm_settings  # noqa: E402

GVMD_PASSWORD = "gvmd-detail-test-pw"
AUTHENTICATE = (b"<authenticate><credentials><username>admin</username><password>"
                + GVMD_PASSWORD.encode() + b"</password></credentials></authenticate>")

_gmp_log = logging.getLogger("gvm.connections.debug")


class _Socket:
    def __init__(self, path=None):
        self.path = path


class _DebugConnection:
    """python-gvm's DebugConnection: wraps a connection, logs what crosses it."""

    def __init__(self, connection):
        self.connection = connection

    def send(self, data):
        _gmp_log.debug("Sending %s characters. Data %r", len(data), data)


class _FixedClock:
    @staticmethod
    def now():
        return datetime(2026, 1, 1, 12, 0, 0)


class GvmDetailTestCase(GvmFlowTestCase):
    def setUp(self):
        super().setUp()
        previous = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        root = logging.getLogger()
        handlers = list(root.handlers)
        self.addCleanup(root.handlers.__setitem__, slice(None), handlers)
        fake_connections = types.ModuleType("gvm.connections")
        fake_connections.DebugConnection = _DebugConnection
        for p in (mock.patch.dict(sys.modules, {"gvm.connections": fake_connections}),
                  mock.patch.object(gvm_mod, "UnixSocketConnection", _Socket, create=True)):
            p.start()
            self.addCleanup(p.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.connections = []

    def outcome(self, target):
        def scanned():
            logging.getLogger("gvm_scan.gvm_scanner").debug("polled the task of %s", target)
            conn = gvm_mod.UnixSocketConnection(path="/run/gvmd/gvmd.sock")
            self.connections.append(conn)
            if isinstance(conn, _DebugConnection):
                conn.send(AUTHENTICATE)
            else:
                _gmp_log.debug("Sending %s characters. Data %r", len(AUTHENTICATE), AUTHENTICATE)
            return ok(target)
        return scanned

    def run_main(self, level):
        """(exit code, stdout, stderr, detail folder) of one main() at `level`."""
        folder = self.tmp / level
        folder.mkdir()
        gvm_settings._settings = None
        gvm_settings._current_project_id = None
        outcomes = {t: self.outcome(t) for t in self.IPS + self.HOSTS}
        out, err = io.StringIO(), io.StringIO()
        env = {"REDAMON_LOG_LEVEL": level, "REDAMON_DETAIL_DIR": str(folder)}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(logging.getLogger(), "handlers", []), \
                mock.patch.object(gvm_main, "GVMScanner", FakeScanner(outcomes, self.log)), \
                mock.patch.object(gvm_main, "PROJECT_ID", "p1"), \
                mock.patch.object(gvm_main, "datetime", _FixedClock), \
                redirect_stdout(out), redirect_stderr(err):
            os.environ.pop("WEBAPP_API_URL", None)
            code = gvm_main.main()
        return code, out.getvalue(), err.getvalue(), folder


class TestOutputIsTheSameAtEveryLevel(GvmDetailTestCase):
    def test_stdout_and_stderr_are_byte_identical(self):
        normal = self.run_main("normal")
        self.assertEqual(normal[0], 0)
        self.assertIn("VULNERABILITY SCAN COMPLETE", normal[1])
        # project_settings warns through Python's lastResort: a handler on root
        # must not swallow that line.
        self.assertIn("WEBAPP_API_URL not set", normal[2])
        for level in ("verbose", "debug"):
            with self.subTest(level=level):
                self.assertEqual(self.run_main(level)[:3], normal[:3])

    def test_no_detail_line_ever_reaches_stdout_or_stderr(self):
        _code, out, err, _folder = self.run_main("debug")
        for text in (out, err):
            self.assertNotIn("polled the task", text)
            self.assertNotIn("Sending", text)


class TestWhatTheDetailHolds(GvmDetailTestCase):
    def test_verbose_holds_the_scanners_debug_lines_not_the_gmp_exchange(self):
        text = (self.run_main("verbose")[3] / "scanner.log").read_text()
        self.assertIn("DEBUG gvm_scan.gvm_scanner: polled the task of 10.0.0.1", text)
        self.assertIn("WEBAPP_API_URL not set", text)
        self.assertNotIn("Sending", text)

    def test_debug_adds_the_gmp_exchange_with_the_password_masked(self):
        text = (self.run_main("debug")[3] / "scanner.log").read_text()
        self.assertIn("DEBUG gvm.connections.debug: Sending", text)
        self.assertIn("<password>[REDACTED]</password>", text)
        self.assertIn("<username>admin</username>", text)
        self.assertNotIn(GVMD_PASSWORD, text)

    def test_normal_writes_no_detail(self):
        self.assertEqual(os.listdir(self.run_main("normal")[3]), [])


class TestTheDebugConnection(GvmDetailTestCase):
    def test_debug_wraps_the_scanners_socket_and_puts_it_back(self):
        self.run_main("debug")
        self.assertTrue(self.connections)
        for conn in self.connections:
            self.assertIsInstance(conn, _DebugConnection)
            self.assertIsInstance(conn.connection, _Socket)
            self.assertEqual(conn.connection.path, "/run/gvmd/gvmd.sock")
        self.assertIs(gvm_mod.UnixSocketConnection, _Socket)
        self.assertEqual(_gmp_log.filters, [])
        self.assertEqual(logging.getLogger("gvm").level, logging.NOTSET)

    def test_verbose_keeps_the_plain_socket(self):
        self.run_main("verbose")
        self.assertTrue(self.connections)
        self.assertTrue(all(type(c) is _Socket for c in self.connections))

    def test_without_python_gvm_debug_still_runs(self):
        with mock.patch.dict(sys.modules, {"gvm.connections": None}):
            code = self.run_main("debug")[0]
        self.assertEqual(code, 0)
        self.assertTrue(all(type(c) is _Socket for c in self.connections))


if __name__ == "__main__":
    unittest.main()
