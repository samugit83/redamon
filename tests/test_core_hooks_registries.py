"""What each Python hooks object of the Core plugin contract takes, and what it refuses.

A bad entry raises inside the plugin's own `register`, so the loader leaves that plugin out with the
reason, instead of a broken tool, stage or route in the running service.
"""
from dataclasses import replace

import pytest

from core_hooks.agent import PHASES, AgentHooks, AgentTool, AttackSkill
from core_hooks.graph import GraphHooks
from core_hooks.orchestrator import JobKind, OrchestratorHooks
from core_hooks.recon import PartialTool, ReconHooks, ReconStage


async def _async(*args):
    return ""


def _sync(*args):
    return {}


TOOL = AgentTool(name="demo_look", purpose="p", when_to_use="w", args_format="a", description="d" * 100,
                 phases=("informational",), run=_async)
STRIKE = replace(TOOL, name="demo_strike", dangerous=True, stealth_rule="Slowly.", roe_categories=("dos",))
SKILL = AttackSkill(id="demo_attack", name="Demo", section="s", criteria="c", workflow="w", required_tools=("demo_look",))
STAGE = ReconStage(name="demo_plugin_scan", place="osint", run=_sync)
PARTIAL = PartialTool(tool_id="DemoCheck", run=_sync)
JOB = JobKind(kind="demo_job", image="worker", memory_bytes=64 * 1024 ** 2, log_group="demo_logs")


def _orchestrator():
    hooks = OrchestratorHooks("demo-plugin")
    hooks.add_log_group("demo_logs")
    return hooks


def test_good_entries_are_kept_in_order():
    agent = AgentHooks("demo-plugin")
    agent.add_tool(TOOL)
    agent.add_tool(STRIKE)
    agent.add_attack_skill(SKILL)
    agent.add_prompt("Text.")
    assert (agent.tools, agent.skills) == ((TOOL, STRIKE), (SKILL,))
    assert [(p.text, p.phases) for p in agent.prompts] == [("Text.", PHASES)]
    recon = ReconHooks("demo-plugin")
    recon.add_stage(STAGE)
    recon.add_partial_tool(PARTIAL)
    assert (recon.stages, recon.partial_tools) == ((STAGE,), (PARTIAL,))
    orchestrator = _orchestrator()
    orchestrator.add_job_kind(JOB)
    orchestrator.add_route("GET", "/hosts/{host_id}/ports", _async)
    assert (orchestrator.job_kinds, orchestrator.log_groups) == ((JOB,), ("demo_logs",))
    assert [(r.method, r.path) for r in orchestrator.routes] == [("GET", "/hosts/{host_id}/ports")]


@pytest.mark.parametrize("change, said", [
    ({"name": "Demo"}, "not a tool name"), ({"name": "x"}, "not a tool name"), ({"name": "a" * 65}, "not a tool name"),
    ({"name": "demo look"}, "not a tool name"), ({"name": "demo_look\n"}, "not a tool name"),
    # The core allows these prefixes in every phase, whatever the project says.
    ({"name": "fs_wipe"}, "not a tool name"), ({"name": "job_start"}, "not a tool name"),
    ({"purpose": " "}, "purpose is empty"), ({"when_to_use": ""}, "when_to_use is empty"),
    ({"args_format": ""}, "args_format is empty"), ({"description": "short"}, "at least 100"),
    ({"phases": ()}, "phases"), ({"phases": ("recon",)}, "phases"), ({"phases": ("informational",) * 2}, "phases"),
    ({"run": _sync}, "async"),
    ({"roe_categories": ("arson",), "dangerous": True, "stealth_rule": "s"}, "roe_categories"),
    ({"roe_categories": ("dos",)}, "is dangerous"), ({"dangerous": True}, "stealth_rule is empty"),
])
def test_a_bad_tool_is_refused(change, said):
    hooks = AgentHooks("demo-plugin")
    with pytest.raises(ValueError, match=said):
        hooks.add_tool(replace(TOOL, **change))
    assert hooks.tools == ()


@pytest.mark.parametrize("change, said", [
    ({"id": "Demo-Attack"}, "not a skill id"), ({"workflow": " "}, "workflow is empty"), ({"section": ""}, "section is empty"),
    ({"criteria": ""}, "criteria is empty"), ({"name": ""}, "name is empty"), ({"required_tools": ()}, "required_tools"),
])
def test_a_bad_attack_skill_is_refused(change, said):
    with pytest.raises(ValueError, match=said):
        AgentHooks("demo-plugin").add_attack_skill(replace(SKILL, **change))


@pytest.mark.parametrize("args, said", [(("",), "text is empty"), (("t", ()), "phases"), (("t", ("later",)), "phases")])
def test_a_bad_prompt_is_refused(args, said):
    with pytest.raises(ValueError, match=said):
        AgentHooks("demo-plugin").add_prompt(*args)


@pytest.mark.parametrize("change, said", [
    ({"name": "scan"}, "starts with demo_plugin_"), ({"name": "other_plugin_scan"}, "starts with demo_plugin_"),
    ({"name": "demo_plugin_Scan"}, "starts with demo_plugin_"), ({"name": "demo_pluginscan"}, "starts with demo_plugin_"),
    ({"place": "anywhere"}, "place"), ({"finding_sources": ("demo",)}, "graph method"),
    ({"finding_sources": ("Demo Source",), "writes_graph": True}, "finding source"),
])
def test_a_bad_stage_is_refused(change, said):
    with pytest.raises(ValueError, match=said):
        ReconHooks("demo-plugin").add_stage(replace(STAGE, **change))


@pytest.mark.parametrize("tool_id", ["demoCheck", "Demo_Check", "De", "Demo Check", "D" * 41])
def test_a_bad_partial_tool_is_refused(tool_id):
    with pytest.raises(ValueError, match="not a tool id"):
        ReconHooks("demo-plugin").add_partial_tool(replace(PARTIAL, tool_id=tool_id))


@pytest.mark.parametrize("change, said", [
    ({"kind": "Demo-Job"}, "not a job kind"), ({"image": "../worker"}, "image"), ({"image": "repo/worker:latest"}, "image"),
    ({"memory_bytes": 1024}, "memory_bytes"), ({"memory_bytes": "700m"}, "memory_bytes"), ({"memory_bytes": True}, "memory_bytes"),
    ({"log_group": "other_logs"}, "log group first"),
])
def test_a_bad_job_kind_is_refused(change, said):
    with pytest.raises(ValueError, match=said):
        _orchestrator().add_job_kind(replace(JOB, **change))


@pytest.mark.parametrize("method, path, handler, said", [
    ("get", "/hosts", _async, "method"), ("HEAD", "/hosts", _async, "method"),
    ("GET", "hosts", _async, "not a route path"), ("GET", "/", _async, "not a route path"),
    ("GET", "/hosts/", _async, "not a route path"), ("GET", "/../recon", _async, "not a route path"),
    ("GET", "/hosts/{a:path}", _async, "not a route path"),
    # The core's own routes for a plugin's jobs.
    ("POST", "/jobs", _async, "not a route path"), ("POST", "/jobs/demo/start", _async, "not a route path"),
    ("GET", "/hosts", _sync, "async"),
])
def test_a_bad_route_is_refused(method, path, handler, said):
    with pytest.raises(ValueError, match=said):
        _orchestrator().add_route(method, path, handler)


def test_a_bad_log_group_or_mixin_is_refused():
    with pytest.raises(ValueError, match="not a log group"):
        OrchestratorHooks("demo-plugin").add_log_group("../agent")
    with pytest.raises(ValueError, match="takes a class"):
        GraphHooks("demo-plugin").add_mixin(object())


def test_nothing_is_added_twice():
    class Mixin:
        pass
    agent, recon, orchestrator, graph = (AgentHooks("demo-plugin"), ReconHooks("demo-plugin"), _orchestrator(),
                                         GraphHooks("demo-plugin"))
    for add, entry in [(agent.add_tool, (TOOL,)), (agent.add_attack_skill, (SKILL,)), (recon.add_stage, (STAGE,)),
                       (recon.add_partial_tool, (PARTIAL,)), (orchestrator.add_job_kind, (JOB,)),
                       (orchestrator.add_route, ("GET", "/hosts", _async)), (graph.add_mixin, (Mixin,))]:
        add(*entry)
        with pytest.raises(ValueError, match="added twice"):
            add(*entry)
    with pytest.raises(ValueError, match="added twice"):
        orchestrator.add_log_group("demo_logs")
