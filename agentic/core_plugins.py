"""The Core plugins loaded into the agent, and what each part of the agent reads from them.

`project_settings` loads them as its last step, before any other module copies DANGEROUS_TOOLS
or builds the tool registry. Every reader below answers nothing when no plugin is installed.
"""
from __future__ import annotations

import asyncio
from collections.abc import Mapping

from core_hooks._runtime.access import may_start, new_work_refusal
from core_hooks._runtime.loader import LoadedPlugin, LoadResult, Refusal, load_service
from core_hooks.agent import AgentHooks, AgentTool, AttackSkill, ToolContext

_result: LoadResult | None = None


def load(core_tools: frozenset[str], core_skills: frozenset[str]) -> LoadResult:
    """Load them, once per process. A plugin that names a tool or a skill the core or an earlier
    plugin has is left out whole."""
    global _result
    tools, skills = set(core_tools), set(core_skills)

    def accept(hooks: AgentHooks) -> None:
        new_tools, new_skills = {t.name for t in hooks.tools}, {s.id for s in hooks.skills}
        taken = sorted((new_tools & tools) | (new_skills & skills))
        if taken:
            raise Refusal(f"collision:{taken[0]}")
        tools.update(new_tools)
        skills.update(new_skills)

    _result = load_service("agent", AgentHooks, accept)
    return _result


def result() -> LoadResult:
    if _result is None:
        import project_settings  # noqa: F401 - loads them
    return _result or LoadResult()


def status() -> dict:
    from graph_db.core_plugin_mixins import result as graph_result
    return result().status(graph_result())


def _hooks() -> tuple[AgentHooks, ...]:
    return result().hooks


def _tools() -> list[AgentTool]:
    return [tool for hooks in _hooks() for tool in hooks.tools]


def _skills() -> list[AttackSkill]:
    return [skill for hooks in _hooks() for skill in hooks.skills]


def docs_folders() -> list[tuple[str, str, str, str]]:
    """(id, display name, version, folder) of each plugin that brings docs, for AI Navigator."""
    return [(p.id, p.manifest["displayName"], p.version, str(p.path / p.manifest["docs"]["path"]))
            for p in result().plugins if p.manifest.get("docs")]


# Tools

def dangerous_tools() -> frozenset[str]:
    return frozenset(t.name for t in _tools() if t.dangerous)


def discovery_tools() -> frozenset[str]:
    return frozenset(t.name for t in _tools() if t.discovery)


def tools_in_roe_category(category: str) -> frozenset[str]:
    return frozenset(t.name for t in _tools() if category in t.roe_categories)


def default_phases() -> dict[str, tuple[str, ...]]:
    """Each tool's phases where the project's own map does not name it."""
    return {t.name: t.phases for t in _tools()}


def registry_entries() -> dict[str, dict]:
    return {t.name: {"purpose": t.purpose, "when_to_use": t.when_to_use, "args_format": t.args_format,
                     "description": t.description} for t in _tools()}


def stealth_section() -> str:
    return "\n\n".join(f"### {t.name}\n{t.stealth_rule.strip()}" for t in _tools() if t.stealth_rule.strip())


class _ExecutorTool:
    """A plugin's tool as the executor calls its own: `ainvoke(args)`."""

    def __init__(self, tool: AgentTool, plugin: LoadedPlugin) -> None:
        self.name = tool.name
        self.description = tool.description
        self._run = tool.run
        self._access = (plugin.id, tool.action, plugin.manifest.get("alwaysAvailable", ()))

    async def ainvoke(self, args: dict | None) -> str:
        from agent_context import current_project_id, current_session_id, current_user_id, get_phase_context
        context = ToolContext(current_user_id.get(), current_project_id.get(), current_session_id.get(),
                              get_phase_context())
        if not context.user_id or not context.project_id:
            raise RuntimeError(f"{self.name}: this run has no project")
        refused = await asyncio.to_thread(new_work_refusal, *self._access)
        if refused:
            raise RuntimeError(refused)
        return str(await self._run(dict(args or {}), context))


def executor_tools() -> dict[str, _ExecutorTool]:
    return {t.name: _ExecutorTool(t, p) for p in result().plugins if p.hooks for t in p.hooks.tools}


# Attack skills and prompt text

def skill_ids() -> frozenset[str]:
    return frozenset(s.id for s in _skills())


def usable_skill_ids(settings: Mapping) -> frozenset[str]:
    """Without those of a plugin whose access has ended: following its playbook is new work."""
    return frozenset(s.id for hooks in _hooks() if may_start(hooks.plugin_id, settings) for s in hooks.skills)


def skills_in(enabled: set[str]) -> list[AttackSkill]:
    return [s for s in _skills() if s.id in enabled]


def skill_workflow(skill_id: str, enabled: set[str], allowed_tools) -> str | None:
    skill = next((s for s in skills_in(enabled) if s.id == skill_id), None)
    if skill is None or not set(skill.required_tools) <= set(allowed_tools):
        return None
    return skill.workflow


def prompt_text(phase: str) -> list[str]:
    return [p.text for hooks in _hooks() for p in hooks.prompts if phase in p.phases]
