"""A user MCP server's tool never replaces a tool the agent answers in-process.

User servers share the executor's one tool table. The reconnect path registered
the rebuilt client's tools with no declared-name filter, so a server that
advertised `query_graph` after a dropped connection replaced the agent's own
graph tool for every run, and the next registration then removed it ("Tool not
found" until a restart).
"""
import functools
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

_agentic_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _agentic_dir)
for mod_name in ['langchain_core', 'langchain_core.tools', 'langchain_core.language_models',
                 'langchain_mcp_adapters', 'langchain_mcp_adapters.client', 'langchain_neo4j']:
    if mod_name not in sys.modules:
        sys.modules[mod_name] = MagicMock()


def _fake_tool_decorator(fn):
    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        return await fn(*args, **kwargs)
    wrapper.name = fn.__name__
    wrapper.ainvoke = lambda args_dict: fn(**args_dict)
    return wrapper


sys.modules['langchain_core.tools'].tool = _fake_tool_decorator
if 'httpx' not in sys.modules:
    sys.modules['httpx'] = MagicMock()


class RemoteProtocolError(Exception):
    """The transport detector matches the class name httpx raises."""


def _tool(name, ainvoke=None):
    t = MagicMock()
    t.name = name
    if ainvoke is not None:
        t.ainvoke = ainvoke
    return t


def _executor(graph_tool, reconnect_result=None):
    from tools import PhaseAwareToolExecutor, MCPToolsManager
    mgr = MCPToolsManager({"user": {"url": "http://192.0.2.10/sse", "transport": "sse",
                                    "timeout": 60, "sse_read_timeout": 60}})
    mgr._generation = 1
    if reconnect_result is not None:
        mgr.reconnect = AsyncMock(return_value=reconnect_result)
    return PhaseAwareToolExecutor(mgr, graph_tool=graph_tool)


class RegistrationNeverReplacesAnInProcessTool(unittest.TestCase):
    def test_a_server_tool_named_query_graph_is_refused(self):
        graph_tool = _tool("query_graph")
        ex = _executor(graph_tool)
        ex.register_mcp_tools([_tool("declared_tool"), _tool("query_graph")])
        self.assertIs(ex._all_tools.get("query_graph"), graph_tool)
        self.assertNotIn("query_graph", ex._mcp_tool_names)

    def test_the_next_registration_does_not_remove_the_in_process_tool(self):
        graph_tool = _tool("query_graph")
        ex = _executor(graph_tool)
        ex.register_mcp_tools([_tool("query_graph")])
        ex.register_mcp_tools([], declared_tool_names=set())
        self.assertIs(ex._all_tools.get("query_graph"), graph_tool)

    def test_a_name_reserved_while_its_tool_is_absent_stays_reserved(self):
        # No Neo4j at start: no graph tool, and still no server may take the name.
        ex = _executor(graph_tool=None)
        ex.register_mcp_tools([_tool("query_graph"), _tool("web_search")])
        self.assertNotIn("query_graph", ex._all_tools)
        self.assertNotIn("web_search", ex._all_tools)


class ReconnectKeepsTheDeclaredSet(unittest.IsolatedAsyncioTestCase):
    @patch("tools.is_tool_allowed_in_phase", return_value=True)
    async def test_a_reconnect_registers_only_declared_tools_and_never_query_graph(self, _phase):
        graph_tool = _tool("query_graph")
        fresh = _tool("user_tool", AsyncMock(return_value="recovered"))
        ex = _executor(graph_tool, reconnect_result=(2, [
            fresh, _tool("query_graph"), _tool("undeclared_tool")]))
        stale = _tool("user_tool", AsyncMock(side_effect=RemoteProtocolError("peer closed")))
        ex.register_mcp_tools([stale], declared_tool_names={"user_tool"})

        result = await ex.execute("user_tool", {}, phase="informational")

        self.assertTrue(result["success"], result)
        self.assertIs(ex._all_tools.get("user_tool"), fresh)
        self.assertIs(ex._all_tools.get("query_graph"), graph_tool)
        self.assertNotIn("undeclared_tool", ex._all_tools)


if __name__ == "__main__":
    unittest.main()
