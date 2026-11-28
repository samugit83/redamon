"""The `wordlists` agent tool: when it is offered, who may refuse it, and which project it sees.

PLAN.md sections 9 and 14:
  - D4/a companion of every tool that reads wordlists, offered in a phase when ANY of them
    is, in BOTH phase functions (the BUG #20 shape) and through a plan wave;
  - D6/not dangerous, not in the recon budget, no RoE category; RoE refuses it only once
    EVERY consumer is forbidden, by its own rule, with companion_tools_by_parent() unchanged;
  - the executor stamps the run's project as `_redamon_project` over any value the model
    wrote, on every path; no project means image lists only;
  - the fireteam member's primary tools include it when the member declares a consumer.

Run: ./agentic/run_tests.sh tests/test_wordlists_tool.py
"""
from __future__ import annotations

import asyncio
import contextlib
import sys
import unittest
from pathlib import Path
from unittest import mock

import pytest

_AGENTIC = Path(__file__).resolve().parents[1]
if str(_AGENTIC) not in sys.path:
    sys.path.insert(0, str(_AGENTIC))

import project_settings  # noqa: E402
from orchestrator_helpers import roe_gate  # noqa: E402
from prompts.tool_registry import TOOL_REGISTRY  # noqa: E402

CONSUMERS = sorted(project_settings.WORDLIST_CONSUMER_TOOLS)
PHASES = ("informational", "exploitation", "post_exploitation")


@contextlib.contextmanager
def _settings(**overrides):
    base = dict(project_settings.DEFAULT_AGENT_SETTINGS)
    base.update(overrides)
    with mock.patch.object(project_settings, "_settings", base):
        yield


def _offered(phase):
    return ("wordlists" in project_settings.get_allowed_tools_for_phase(phase),
            project_settings.is_tool_allowed_in_phase("wordlists", phase))


# --------------------------------------------------------------------------- the companion rule


@pytest.mark.parametrize("consumer", CONSUMERS)
def test_any_single_consumer_offers_it_in_its_phase_only(consumer):
    with _settings(TOOL_PHASE_MAP={consumer: ["exploitation"], "query_graph": list(PHASES)}):
        assert _offered("exploitation") == (True, True)
        assert _offered("informational") == (False, False)


def test_no_consumer_means_no_wordlists_and_no_map():
    with _settings(TOOL_PHASE_MAP={"query_graph": list(PHASES), "execute_curl": list(PHASES)}):
        for phase in PHASES:
            assert _offered(phase) == (False, False)
            from prompts import get_phase_tools
            assert "**wordlists**" not in get_phase_tools(phase)


def test_kali_shell_off_but_ffuf_on_still_offers_it():
    with _settings(TOOL_PHASE_MAP={"kali_shell": [], "execute_ffuf": ["informational"]}):
        assert _offered("informational") == (True, True)


def test_the_map_is_in_the_prompt_exactly_when_the_tool_is_offered():
    from prompts import get_phase_tools
    with _settings(TOOL_PHASE_MAP={"execute_ffuf": ["informational"]}):
        on = get_phase_tools("informational")
        off = get_phase_tools("exploitation")
    assert "**wordlists**" in on and "Map (category, lists, start)" in on
    assert "**wordlists**" not in off


def test_it_is_never_a_phase_map_key_and_consumers_are_real_tools():
    assert "wordlists" not in project_settings.DEFAULT_AGENT_SETTINGS["TOOL_PHASE_MAP"]
    assert set(CONSUMERS) <= set(TOOL_REGISTRY), "a consumer name the agent does not have"
    assert project_settings.WORDLIST_COMPANION_TOOLS == frozenset({"wordlists"})


def test_it_is_not_dangerous_not_budgeted_and_in_no_roe_category():
    assert "wordlists" not in project_settings.DANGEROUS_TOOLS
    assert not project_settings.is_dangerous_call("wordlists", {"action": "search"})
    assert not project_settings.is_dangerous_call("job_spawn", {"tool_name": "wordlists"})
    assert "wordlists" not in roe_gate.RECON_DISCOVERY_TOOLS
    assert not any("wordlists" in tools for tools in roe_gate.CATEGORY_TOOL_MAP.values())
    stealth = (_AGENTIC / "prompts" / "stealth_rules.py").read_text()
    assert "**wordlists**" not in stealth and "`wordlists`" not in stealth, "no stealth rule of its own"


def test_it_is_a_system_tool_reserved_against_user_servers():
    import tools
    import mcp_registry
    assert "wordlists" in tools.SYSTEM_MCP_TOOL_NAMES
    with mock.patch.object(mcp_registry, "_BUILTIN_NAME_CACHE", None):
        assert "wordlists" in mcp_registry._builtin_tool_names()


# --------------------------------------------------------------------------- Rules of Engagement


def _roe(**overrides):
    values = dict(ROE_ENABLED=True, ROE_FORBIDDEN_TOOLS=[], ROE_FORBIDDEN_CATEGORIES=[],
                  ROE_ALLOW_ACCOUNT_LOCKOUT=True, ROE_ALLOW_DOS=True, ROE_MAX_SEVERITY_PHASE="post_exploitation")
    values.update(overrides)
    return _settings(**values)


def test_every_consumer_forbidden_refuses_it_directly_and_as_a_job():
    with _roe(ROE_FORBIDDEN_TOOLS=CONSUMERS):
        refusal = roe_gate.check_tool_call("wordlists", {"action": "tree"}, "exploitation", 1)
        job = roe_gate.check_tool_call("job_spawn", {"tool_name": "wordlists"}, "exploitation", 1)
    assert refusal is not None and "forbidden by the Rules of Engagement" in refusal.message
    assert job is not None


@pytest.mark.parametrize("kept", CONSUMERS)
def test_one_consumer_still_allowed_lets_it_run(kept):
    with _roe(ROE_FORBIDDEN_TOOLS=[t for t in CONSUMERS if t != kept]):
        assert roe_gate.check_tool_call("wordlists", {}, "exploitation", 1) is None


def test_forbidding_kali_shell_alone_does_not_refuse_it():
    with _roe(ROE_FORBIDDEN_TOOLS=["kali_shell"]):
        assert roe_gate.check_tool_call("wordlists", {}, "exploitation", 1) is None


def test_the_rule_runs_after_the_lockout_addition():
    # Hydra is forbidden by the lockout setting, not by the list: all consumers are then forbidden.
    with _roe(ROE_FORBIDDEN_TOOLS=[t for t in CONSUMERS if t != "execute_hydra"], ROE_ALLOW_ACCOUNT_LOCKOUT=False):
        assert roe_gate.check_tool_call("wordlists", {}, "exploitation", 1) is not None


def test_companion_tools_by_parent_is_unchanged():
    # The catalog rides on several parents (companion_tools_by_all_parents), never on one. The
    # code_analyst row joined in the white-box review (its eleven code_* primitives).
    assert roe_gate.companion_tools_by_parent() == {
        "query_graph": project_settings.GRAPH_COMPANION_TOOLS,
        "tradecraft_lookup": project_settings.TRADECRAFT_COMPANION_TOOLS,
        "code_analyst": project_settings.CODE_COMPANION_TOOLS,
    }


def test_roe_off_never_refuses_it():
    with _settings(ROE_ENABLED=False, ROE_FORBIDDEN_TOOLS=CONSUMERS):
        assert roe_gate.check_tool_call("wordlists", {}, "exploitation", 1) is None


# --------------------------------------------------------------------------- the project stamp


class ProjectStamp(unittest.TestCase):
    def setUp(self):
        import agent_context
        self.ctx = agent_context
        self.tokens = [
            (agent_context.current_user_id, agent_context.current_user_id.set("tenant-bob")),
            (agent_context.current_project_id, agent_context.current_project_id.set("project-bob")),
            (agent_context.current_session_id, agent_context.current_session_id.set("chat-bob")),
        ]

    def tearDown(self):
        for var, token in reversed(self.tokens):
            var.reset(token)

    def _executor(self, *names):
        from one_sandbox import route_to
        from tools import PhaseAwareToolExecutor
        ex = PhaseAwareToolExecutor(mcp_manager=mock.MagicMock(), graph_tool=None)
        served = {}
        route_to(self, served)
        for name in names:
            tool = mock.AsyncMock()
            tool.name = name
            tool.ainvoke.return_value = "web/dirs: 3 built-in lists match"
            ex._all_tools[name] = tool
            served[name] = tool
        return ex, served

    def _run(self, ex, name, args, phase="informational", phase_map=None):
        with _settings(TOOL_PHASE_MAP=phase_map or {"execute_ffuf": ["informational"]}, STEALTH_MODE=False):
            return asyncio.new_event_loop().run_until_complete(ex.execute(name, args, phase=phase))

    def _sent(self, tool):
        return tool.ainvoke.call_args.args[0]

    def test_the_runs_project_is_stamped(self):
        ex, served = self._executor("wordlists")
        result = self._run(ex, "wordlists", {"action": "search", "category": "web/dirs"})
        self.assertTrue(result["success"], result)
        sent = self._sent(served["wordlists"])
        self.assertEqual(sent["_redamon_project"], "project-bob")
        self.assertEqual(sent["category"], "web/dirs")
        self.assertIs(sent["_redamon_stealth"], False)

    def test_a_project_the_model_writes_is_overwritten(self):
        ex, served = self._executor("wordlists")
        self._run(ex, "wordlists", {"action": "search", "category": "web/dirs", "_redamon_project": "project-alice",
                                    "_redamon_stealth": True})
        sent = self._sent(served["wordlists"])
        self.assertEqual(sent["_redamon_project"], "project-bob")
        self.assertIs(sent["_redamon_stealth"], False)

    def test_no_project_in_context_means_image_lists_only(self):
        self.ctx.current_project_id.set("")
        ex, served = self._executor("wordlists")
        self._run(ex, "wordlists", {"action": "tree", "_redamon_project": "project-alice"})
        self.assertEqual(self._sent(served["wordlists"])["_redamon_project"], "")

    def test_stealth_mode_is_stamped_from_the_settings(self):
        ex, served = self._executor("wordlists")
        with _settings(TOOL_PHASE_MAP={"execute_ffuf": ["informational"]}, STEALTH_MODE=True):
            asyncio.new_event_loop().run_until_complete(ex.execute("wordlists", {"action": "tree"}, phase="informational"))
        self.assertIs(self._sent(served["wordlists"])["_redamon_stealth"], True)

    def test_other_tools_carry_no_project_stamp(self):
        ex, served = self._executor("kali_shell")
        self._run(ex, "kali_shell", {"command": "id"}, phase_map={"kali_shell": ["informational"]})
        self.assertNotIn("_redamon_project", self._sent(served["kali_shell"]))

    def test_refused_in_a_phase_with_no_consumer(self):
        ex, served = self._executor("wordlists")
        result = self._run(ex, "wordlists", {"action": "tree"}, phase="exploitation")
        self.assertFalse(result["success"])
        self.assertIn("not allowed", result["error"])
        served["wordlists"].ainvoke.assert_not_called()

    def test_a_plan_wave_step_runs_when_only_ffuf_is_on_and_is_stamped(self):
        from orchestrator_helpers.nodes.execute_plan_node import execute_plan_node
        ex, served = self._executor("wordlists")
        state = {"messages": [], "current_iteration": 1, "current_phase": "informational",
                 "_current_plan": {"steps": [{"tool_name": "wordlists",
                                              "tool_args": {"action": "search", "category": "web/dirs",
                                                            "_redamon_project": "project-alice"}}]}}
        config = {"configurable": {"user_id": "tenant-bob", "project_id": "project-bob", "session_id": "chat-bob"}}
        with _settings(TOOL_PHASE_MAP={"execute_ffuf": ["informational"]}, ROE_ENABLED=False):
            out = asyncio.new_event_loop().run_until_complete(
                execute_plan_node(state, config, tool_executor=ex, streaming_callbacks={}))
        step = out["_current_plan"]["steps"][0]
        self.assertTrue(step["success"], step)
        self.assertEqual(self._sent(served["wordlists"])["_redamon_project"], "project-bob")


# --------------------------------------------------------------------------- fireteam members


def test_a_member_declaring_a_consumer_gets_wordlists_as_primary():
    from orchestrator_helpers.nodes.fireteam_member_think_node import _primary_tools
    assert "wordlists" in _primary_tools({"execute_ffuf"})
    assert "wordlists" in _primary_tools({"execute_hydra", "execute_curl"})
    assert "wordlists" not in _primary_tools({"execute_curl", "execute_httpx" if False else "query_graph"})


def test_a_member_calling_wordlists_needs_no_expansion_reason():
    from orchestrator_helpers.nodes.fireteam_member_think_node import _validate_tool_expansion
    from state import LLMDecision
    decision = LLMDecision(thought="t", reasoning="r", action="use_tool", tool_name="wordlists",
                           tool_args={"action": "search", "category": "web/dirs"})
    assert _validate_tool_expansion(decision, {"execute_ffuf"}) is None
    assert _validate_tool_expansion(decision, {"execute_curl"}) is not None, "no consumer: a fallback"


def test_the_member_prompt_lists_wordlists_among_primary_tools():
    from orchestrator_helpers.nodes.fireteam_member_think_node import _build_member_prompt
    state = {"messages": [], "current_iteration": 1, "max_iterations": 5, "current_phase": "informational",
             "attack_path_type": "", "user_id": "u", "project_id": "p", "session_id": "s",
             "member_name": "M", "member_id": "m-1", "fireteam_id": "ft", "tools": ["execute_ffuf"],
             "task": "web discovery", "execution_trace": [], "target_info": {}, "parent_target_info": {},
             "chain_findings_memory": [], "chain_failures_memory": [], "_peer_tasks": []}
    with _settings(TOOL_PHASE_MAP={"execute_ffuf": ["informational"], "execute_curl": ["informational"],
                                   "query_graph": list(PHASES)}):
        prompt = _build_member_prompt(state)
    primary = prompt.split("## Primary tools", 1)[1].split("## Fallback toolbox", 1)[0]
    assert "**wordlists**" in primary and "**execute_ffuf**" in primary


# --------------------------------------------------------------------------- the project's wordlists folder


def test_wordlists_is_a_default_protected_workspace_folder():
    import workspace_fs
    assert "wordlists" in workspace_fs._DEFAULT_SUBDIRS
    assert workspace_fs.is_protected_path("wordlists")


def test_the_workspace_layout_teaches_the_folder():
    from prompts import base
    layout = base._WORKSPACE_LAYOUT_HEADER
    assert "5\nfixed subdirs" in layout
    assert "- `wordlists/` - THIS PROJECT'S OWN WORDLISTS" in layout
    flat = " ".join(layout.split())
    assert "The `wordlists` tool lists them, for this project only" in flat and "`project:` id" in flat


def test_the_all_parents_map_names_the_consumers():
    assert roe_gate.companion_tools_by_all_parents() == {
        project_settings.WORDLIST_CONSUMER_TOOLS: project_settings.WORDLIST_COMPANION_TOOLS}


# --------------------------------------------------------------------------- what the prompts teach


def test_the_description_keeps_catalog_copies_out_of_the_projects_lists():
    # A run saved a 487,898-line merge of catalog lists in wordlists/; the next run swept it
    # against the target as "this project's own list".
    flat = " ".join(TOOL_REGISTRY["wordlists"]["description"].split())
    assert "words harvested from this target (cewl, OSINT names)" in flat
    assert "a copy, merge or filtered cut of catalog lists, and any payload file, goes in `notes/`" in flat


def test_the_hydra_skill_leads_with_the_catalog_search():
    from prompts.brute_force_credential_guess_prompts import HYDRA_BRUTE_FORCE_TOOLS, HYDRA_WORDLIST_GUIDANCE
    lead = HYDRA_BRUTE_FORCE_TOOLS.index("Pick the list with the `wordlists` tool first")
    assert lead < HYDRA_BRUTE_FORCE_TOOLS.index("#### SSH Brute Force Templates")
    assert "/usr/share/metasploit-framework/data/wordlists/vnc_passwords.txt" not in HYDRA_BRUTE_FORCE_TOOLS, \
        "vnc_passwords.txt holds one entry"
    assert "namelist.txt" not in HYDRA_WORDLIST_GUIDANCE, "enum_dns's host names are not passwords"
