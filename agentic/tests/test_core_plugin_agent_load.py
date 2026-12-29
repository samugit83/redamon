"""What a Core plugin's tools, attack skills and prompt text meet in the agent.

The plugins are installed before the first import of `project_settings`, as in the image:
every module that copies a registry by value must have them.
"""
import asyncio
import contextlib
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tests"))

from core_plugin_example_tree import add_plugin, add_service, write_record  # noqa: E402

TOOLS = '''
from core_hooks.agent import AgentTool, AttackSkill

async def strike(args, context):
    return f"{context.user_id}/{context.project_id}/{context.session_id}/{context.phase}/{args}"

async def broken(args, context):
    raise RuntimeError("the target closed the connection")

LONG = "A tool of a plugin in a test. " * 5

def register(hooks):
    common = dict(purpose="p", when_to_use="w", args_format="a", description=LONG)
    hooks.add_tool(AgentTool(name="demo_strike", phases=("exploitation",), run=strike, dangerous=True,
                             stealth_rule="Never use demo_strike twice.", roe_categories=("brute_force",), **common))
    hooks.add_tool(AgentTool(name="demo_look", phases=("informational", "exploitation"), run=strike,
                             discovery=True, **common))
    hooks.add_tool(AgentTool(name="demo_broken", phases=("informational",), run=broken, **common))
    hooks.add_attack_skill(AttackSkill(id="demo_attack", name="Demo attack", section="About the demo.",
                                       criteria="The demo is asked for.", workflow="Call demo_strike.",
                                       required_tools=("demo_strike",)))
    hooks.add_prompt("Only while exploiting.", phases=("exploitation",))
'''


def tool_named(name: str) -> str:
    return f'''
from core_hooks.agent import AgentTool, PHASES
async def run(args, context): return ""
def register(hooks):
    hooks.add_tool(AgentTool(name="fine_{name}", purpose="p", when_to_use="w", args_format="a",
                             description="d" * 100, phases=PHASES, run=run))
    hooks.add_tool(AgentTool(name="{name}", purpose="p", when_to_use="w", args_format="a",
                             description="d" * 100, phases=PHASES, run=run))
'''


@pytest.fixture(scope="module", autouse=True)
def plugins(tmp_path_factory):
    root = tmp_path_factory.mktemp("core-plugins")
    write_record(root, add_plugin(root, "demo", {"python/agent/__init__.py": TOOLS}, alwaysAvailable=["clean_up"],
                                  services={"agent": "python/agent"}),
                 add_service(root, "takes-core", "agent", tool_named("query_graph")),
                 add_service(root, "takes-demo", "agent", tool_named("demo_look")))
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("REDAMON_CORE_PLUGINS_DIR", str(root))
        assert "project_settings" not in sys.modules
        import project_settings  # noqa: F401
        yield


@contextlib.contextmanager
def settings(**overrides):
    import project_settings
    with mock.patch.object(project_settings, "_settings",
                           {**project_settings.DEFAULT_AGENT_SETTINGS, "coreAccess": ["demo"], **overrides}):
        yield


def skill_on(**overrides):
    import project_settings
    config = project_settings.DEFAULT_AGENT_SETTINGS["ATTACK_SKILL_CONFIG"]
    return settings(ATTACK_SKILL_CONFIG={**config, "builtIn": {**config["builtIn"], "demo_attack": True}}, **overrides)


def test_a_plugin_that_takes_a_used_name_is_left_out_whole():
    import core_plugins
    from prompts.tool_registry import TOOL_REGISTRY
    reasons = {r["id"]: r["reason"] for r in core_plugins.result().status()["refused"]}
    assert reasons == {"takes-core": "collision:query_graph", "takes-demo": "collision:demo_look"}
    assert not [name for name in TOOL_REGISTRY if name.startswith("fine_")]


def test_the_core_names_cover_every_tool_and_skill_the_agent_has():
    import project_settings
    from prompts.tool_registry import TOOL_REGISTRY
    from state import KNOWN_ATTACK_PATHS
    from tools import SYSTEM_MCP_TOOL_NAMES
    assert SYSTEM_MCP_TOOL_NAMES <= project_settings.core_tool_names()
    named = {n for n in TOOL_REGISTRY if not n.startswith(("fs_", "job_", "demo_"))}
    assert named <= project_settings.core_tool_names()
    assert project_settings._CORE_SKILLS == KNOWN_ATTACK_PATHS


def test_the_agent_is_told_about_the_tool():
    from prompts.tool_registry import TOOL_REGISTRY
    assert set(TOOL_REGISTRY["demo_strike"]) == {"purpose", "when_to_use", "args_format", "description"}


def test_a_dangerous_tool_asks_for_confirmation():
    from project_settings import DANGEROUS_TOOLS, is_dangerous_call
    assert {"demo_strike"} == {t for t in DANGEROUS_TOOLS if t.startswith("demo_")}
    assert is_dangerous_call("demo_strike", {}) and not is_dangerous_call("demo_look", {})


@pytest.mark.parametrize("phase_map,allowed", [
    (None, ["exploitation"]),
    ({"demo_strike": ["informational"]}, ["informational"]),
    ({"demo_strike": []}, []),
])
def test_the_projects_own_phases_win_over_the_plugins(phase_map, allowed):
    from project_settings import DEFAULT_AGENT_SETTINGS, get_allowed_tools_for_phase, is_tool_allowed_in_phase
    stored = {**DEFAULT_AGENT_SETTINGS["TOOL_PHASE_MAP"], **(phase_map or {})}
    with settings(TOOL_PHASE_MAP=stored):
        phases = ("informational", "exploitation", "post_exploitation")
        assert [p for p in phases if is_tool_allowed_in_phase("demo_strike", p)] == allowed
        assert [p for p in phases if "demo_strike" in get_allowed_tools_for_phase(p)] == allowed


def test_the_engagement_rules_refuse_it():
    from orchestrator_helpers import roe_gate
    rules = dict(ROE_ENABLED=True, ROE_FORBIDDEN_TOOLS=[], ROE_FORBIDDEN_CATEGORIES=["brute_force"],
                 ROE_ALLOW_ACCOUNT_LOCKOUT=True, ROE_ALLOW_DOS=True, ROE_MAX_SEVERITY_PHASE="post_exploitation")
    with settings(**rules):
        assert roe_gate.check_tool_call("demo_strike", {}, "exploitation", 1) is not None
        assert roe_gate.check_tool_call("demo_look", {}, "exploitation", 1) is None
    with settings(**{**rules, "ROE_FORBIDDEN_CATEGORIES": []}):
        assert roe_gate.check_tool_call("demo_strike", {}, "exploitation", 1) is None


def test_a_discovery_tool_counts_toward_the_recon_budget():
    from orchestrator_helpers import roe_gate
    with settings():
        late = 10_000
        assert roe_gate.recon_budget_block_reason("demo_look", "informational", late)
        assert not roe_gate.recon_budget_block_reason("demo_broken", "informational", late)


def _execute(name, args, phase, tenant=("owner", "project", "session"), refusal=lambda *_: None):
    from agent_context import set_phase_context, set_tenant_context
    from tools import PhaseAwareToolExecutor

    async def call():
        set_tenant_context(*tenant)
        set_phase_context(phase)
        return await PhaseAwareToolExecutor(mock.MagicMock(), None).execute(name, args, phase)

    with settings(), mock.patch("core_plugins.new_work_refusal", refusal):
        return asyncio.run(call())


def test_a_call_gets_the_runs_own_project_not_one_from_its_arguments():
    answer = _execute("demo_strike", {"project_id": "another"}, "exploitation")
    assert answer["success"] is True
    assert answer["output"] == "owner/project/session/exploitation/{'project_id': 'another'}"


def test_a_call_outside_its_phases_never_reaches_the_plugin():
    answer = _execute("demo_strike", {}, "informational")
    assert answer["success"] is False and "requires: exploitation" in answer["error"]


@pytest.mark.parametrize("name,phase,tenant", [
    ("demo_broken", "informational", ("owner", "project", "session")),
    ("demo_look", "informational", ("", "", "")),
])
def test_a_failure_is_the_tools_answer_not_the_runs_end(name, phase, tenant):
    answer = _execute(name, {}, phase, tenant)
    assert answer["success"] is False and answer["error"]


def test_a_locked_plugins_tool_says_why_it_does_not_run():
    asked = []
    answer = _execute("demo_strike", {}, "exploitation", refusal=lambda *a: asked.append(a) or "Access to Demo has ended.")
    assert answer["success"] is False and "Access to Demo has ended." in answer["error"] and not answer["output"]
    assert asked == [("demo", "change", ["clean_up"])]


def test_every_path_that_runs_a_tool_goes_through_that_check():
    """One executor tool per plugin tool, and none that calls the plugin's function itself."""
    import core_plugins
    tools = core_plugins.executor_tools()
    assert set(tools) == {"demo_strike", "demo_look", "demo_broken"}
    with mock.patch("core_plugins.new_work_refusal", lambda *_: "locked"):
        from agent_context import set_tenant_context

        async def call(tool):
            set_tenant_context("owner", "project", "session")
            return await tool.ainvoke({})
        for tool in tools.values():
            with pytest.raises(RuntimeError, match="^locked$"):
                asyncio.run(call(tool))


@pytest.mark.parametrize("access", [["other"], [], None])
def test_a_locked_plugins_skill_is_off(access):
    from project_settings import get_enabled_builtin_skills
    with skill_on():
        assert "demo_attack" in get_enabled_builtin_skills()
    with skill_on(coreAccess=access):
        assert "demo_attack" not in get_enabled_builtin_skills()


def test_a_skill_is_off_until_a_person_turns_it_on():
    from project_settings import get_enabled_builtin_skills
    from prompts.classification import build_classification_prompt, build_skill_menu
    with settings():
        assert "demo_attack" not in get_enabled_builtin_skills()
        assert "demo_attack" not in build_classification_prompt("test it")
    with skill_on():
        prompt = build_classification_prompt("test it")
        assert '"demo_attack"' in prompt and "About the demo." in prompt and "The demo is asked for." in prompt
        assert "About the demo." in build_skill_menu(get_enabled_builtin_skills(), [])


def test_its_playbook_needs_the_skill_on_and_its_tools_allowed():
    from prompts import build_builtin_skill_workflow
    with skill_on():
        assert "Call demo_strike." in build_builtin_skill_workflow("demo_attack", ["demo_strike"])
        assert "Call demo_strike." not in (build_builtin_skill_workflow("demo_attack", ["demo_look"]) or "")
    with settings():
        assert "Call demo_strike." not in (build_builtin_skill_workflow("demo_attack", ["demo_strike"]) or "")


def test_the_router_may_answer_with_the_skill():
    from state import is_valid_attack_path_value
    assert is_valid_attack_path_value("demo_attack") and not is_valid_attack_path_value("demo_other")


def test_prompt_text_is_for_its_phases_and_the_stealth_rule_for_stealth_mode():
    from prompts import get_phase_tools
    from prompts.stealth_rules import stealth_mode_rules
    with settings():
        assert "Only while exploiting." in get_phase_tools("exploitation", True, "statefull")
        assert "Only while exploiting." not in get_phase_tools("informational", True, "statefull")
        assert "Never use demo_strike twice." in stealth_mode_rules()


@pytest.mark.parametrize("sent", [{}, {"coreAccess": ["demo"]}])
def test_a_run_takes_what_may_start_from_the_webapp(sent):
    from project_settings import fetch_agent_settings
    with mock.patch("requests.get", return_value=mock.Mock(json=mock.Mock(return_value=sent))):
        fetched = fetch_agent_settings("p1", "http://webapp.test")
    assert {k: v for k, v in fetched.items() if k.startswith("core")} == sent
