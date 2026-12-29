"""The example Core plugin, whole, in the agent; and the agent's report of what it loaded."""
import asyncio
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))

from core_plugin_example_tree import EXAMPLE_ID, add_example, add_service, write_record  # noqa: E402

MASTER = "master-key-for-core-hooks-status-test"
SCANNER = "scanner-key-for-core-hooks-status-test"


@pytest.fixture(scope="module", autouse=True)
def example(tmp_path_factory):
    root = tmp_path_factory.mktemp("core-plugins")
    # Its graph part would replace a method of the client, so only that part refuses it.
    broken = add_service(root, "broken-graph", "graph_db", """
class Mixin:
    def close(self): pass

def register(hooks):
    hooks.add_mixin(Mixin)
""")
    write_record(root, add_example(root), broken)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("core_hooks._runtime.access.ask", lambda *_, **about: {**about, "allowed": True})
        patch.setenv("REDAMON_CORE_PLUGINS_DIR", str(root))
        patch.setenv("INTERNAL_API_KEY", MASTER)
        patch.setenv("SCANNER_API_KEY", SCANNER)
        assert "project_settings" not in sys.modules
        yield


def test_its_tool_answers_through_the_executor():
    from agent_context import set_phase_context, set_tenant_context
    from tools import PhaseAwareToolExecutor

    async def call():
        set_tenant_context("u1", "p1", "s1")
        set_phase_context("informational")
        return await PhaseAwareToolExecutor(mock.MagicMock(), None).execute("example_echo", {"text": "hello"},
                                                                            "informational")
    assert asyncio.run(call())["output"] == "hello (project p1, informational)"


@pytest.mark.parametrize("key,code", [(MASTER, 200), (SCANNER, 401), (None, 401)])
def test_the_status_is_for_the_master_key_only(key, code):
    from fastapi.testclient import TestClient

    import api
    answer = TestClient(api.app).get("/core-hooks/status", headers={"X-Internal-Key": key} if key else {})
    assert answer.status_code in ((code,) if code == 200 else (401, 403))
    if code == 200:
        status = answer.json()
        assert status["plugins"] == {EXAMPLE_ID: "a" * 64}
        assert status["refused"] == [{"id": "broken-graph", "reason": "collision:close"}]
        assert os.environ["REDAMON_CORE_PLUGINS_DIR"] not in answer.text
