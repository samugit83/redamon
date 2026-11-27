"""Agent-section fixtures on top of the shared rootdir conftest (../conftest.py).

The agent's logs go to a temporary folder for the whole session, never under the
checkout. With no logs root mounted (the gate's containers have none),
logging_config falls back to the flat layout in agentic/logs, the folder the
running stack mounts as /app/logs: tests then left agent.<session>.log and
triage.<id>.log files there. A fixture alone comes too late: api.py runs
setup_logging() when it is imported, which happens at collection. So
pytest_configure, which runs before any test module of this folder is imported,
sets REDAMON_LOGS_DIR (logging_config reads it at import) to an existing temporary
root, and the autouse fixture then holds both roots there for each test.
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Optional

import pytest

_SESSION_DIR: Optional[Path] = None
TEST_LOGS_ROOT: Optional[Path] = None
TEST_FLAT_LOGS: Optional[Path] = None
_SAVED_ENV: Optional[str] = None


def _point_logging_config_at(root: Path, flat: Path) -> None:
    module = sys.modules.get("logging_config")
    if module is not None:
        module.LOG_ROOT = root
        module.LOG_DIR = flat


def pytest_configure(config):
    global _SESSION_DIR, TEST_LOGS_ROOT, TEST_FLAT_LOGS, _SAVED_ENV
    _SESSION_DIR = Path(tempfile.mkdtemp(prefix="agent-test-logs-"))
    TEST_LOGS_ROOT = _SESSION_DIR / "redamon-logs"
    TEST_FLAT_LOGS = _SESSION_DIR / "app-logs"
    TEST_LOGS_ROOT.mkdir()
    _SAVED_ENV = os.environ.get("REDAMON_LOGS_DIR")
    os.environ["REDAMON_LOGS_DIR"] = str(TEST_LOGS_ROOT)
    _point_logging_config_at(TEST_LOGS_ROOT, TEST_FLAT_LOGS)


def pytest_unconfigure(config):
    if _SESSION_DIR is None:
        return
    if _SAVED_ENV is None:
        os.environ.pop("REDAMON_LOGS_DIR", None)
    else:
        os.environ["REDAMON_LOGS_DIR"] = _SAVED_ENV
    shutil.rmtree(_SESSION_DIR, ignore_errors=True)


@pytest.fixture(autouse=True)
def _agent_logs_in_a_temp_dir(monkeypatch):
    """Each test starts with logging_config's roots in the session's folder. LOG_DIR
    comes from the module's own path, so the environment variable cannot move it; a
    test that moves either root restores its own, and monkeypatch restores ours.

    Each test also gets its own registry of run policies, one that takes the defaults
    for a project no run loaded: most logging tests bind a route with no policy and
    mean "a project whose policy is known and is the default", the state after a run's
    first settings load. The tests of the holding before that first load install a
    plain logging_config._RunPolicies() themselves."""
    module = sys.modules.get("logging_config")
    if module is not None and TEST_LOGS_ROOT is not None:
        monkeypatch.setattr(module, "LOG_ROOT", TEST_LOGS_ROOT)
        monkeypatch.setattr(module, "LOG_DIR", TEST_FLAT_LOGS)
    if module is not None and hasattr(module, "_RunPolicies"):
        monkeypatch.setattr(module, "_RUN_POLICIES", module._RunPolicies(assume=module.DEFAULT_LOG_POLICY))
    yield
