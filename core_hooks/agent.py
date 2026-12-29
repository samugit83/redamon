"""What a Core plugin adds to the AI agent: tools, prompt text and attack skills.

    def register(hooks):
        hooks.add_tool(AgentTool(...))

Everything here only adds. The core still decides whether a call runs: the project's phase map,
the Rules of Engagement and the person's confirmation apply to a plugin's tool as to its own.
"""
from __future__ import annotations

import inspect
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from ._runtime.access import CHANGE as _CHANGE, check_action

__all__ = ["PHASES", "ROE_CATEGORIES", "ToolContext", "AgentTool", "AttackSkill", "PromptText", "AgentHooks"]

PHASES = ("informational", "exploitation", "post_exploitation")
ROE_CATEGORIES = ("brute_force", "dos", "social_engineering", "exploitation")

_NAME = re.compile(r"[a-z][a-z0-9_]{2,63}")
# Always allowed, in every phase, for the core's own file and job tools.
_PHASELESS = ("fs_", "job_")
# The agent chooses a tool by this text; a stub makes it unusable without saying why.
_MIN_DESCRIPTION = 100


@dataclass(frozen=True)
class ToolContext:
    """The run a call belongs to. The core sets it: never read an id from the call's arguments.

    `user_id` is the project's owner, whose data the run reads and writes.
    """
    user_id: str
    project_id: str
    session_id: str
    phase: str


@dataclass(frozen=True)
class AgentTool:
    """A tool the agent can call.

    `phases` are its defaults; a project that sets the tool's phases itself wins. A tool that
    reaches a target is `dangerous`: a person confirms each call, and `stealth_rule` tells the
    agent how to use it in stealth mode. `roe_categories` are the engagement rules that forbid
    it. `discovery` puts it under the limit on informational scanning. `action` is what a call does:
    when the plugin's access has ended, only `read` and the core's other safety actions still run,
    and those of the manifest's `alwaysAvailable`.
    """
    name: str
    purpose: str
    when_to_use: str
    args_format: str
    description: str
    phases: tuple[str, ...]
    run: Callable[[dict, ToolContext], Awaitable[str]]
    dangerous: bool = False
    stealth_rule: str = ""
    roe_categories: tuple[str, ...] = ()
    discovery: bool = False
    action: str = _CHANGE


@dataclass(frozen=True)
class AttackSkill:
    """An attack class the Intent Router can choose.

    `section` describes it beside the core's own classes, `criteria` says when it is the right
    one, and `workflow` is the playbook the agent follows, given only in a phase where every tool
    of `required_tools` is allowed. Like a built-in skill it is off in a project until a person
    turns it on, in the row the webapp's `addAttackSkill` puts in the project's settings.
    """
    id: str
    name: str
    section: str
    criteria: str
    workflow: str
    required_tools: tuple[str, ...]


@dataclass(frozen=True)
class PromptText:
    text: str
    phases: tuple[str, ...]


def _filled(owner: str, **values: str) -> None:
    for field, value in values.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{owner}: {field} is empty")


def _phases(owner: str, phases: tuple[str, ...]) -> None:
    if not phases or not set(phases) <= set(PHASES) or len(set(phases)) != len(phases):
        raise ValueError(f"{owner}: phases must be some of {', '.join(PHASES)}")


class AgentHooks:
    """Passed to the agent package's `register(hooks)`."""

    def __init__(self, plugin_id: str) -> None:
        self.plugin_id = plugin_id
        self._tools: list[AgentTool] = []
        self._skills: list[AttackSkill] = []
        self._prompts: list[PromptText] = []

    @property
    def tools(self) -> tuple[AgentTool, ...]:
        return tuple(self._tools)

    @property
    def skills(self) -> tuple[AttackSkill, ...]:
        return tuple(self._skills)

    @property
    def prompts(self) -> tuple[PromptText, ...]:
        return tuple(self._prompts)

    def add_tool(self, tool: AgentTool) -> None:
        if not _NAME.fullmatch(tool.name) or tool.name.startswith(_PHASELESS):
            raise ValueError(f"{tool.name!r} is not a tool name")
        if any(t.name == tool.name for t in self._tools):
            raise ValueError(f"{tool.name} is added twice")
        _filled(tool.name, purpose=tool.purpose, when_to_use=tool.when_to_use, args_format=tool.args_format)
        if len(tool.description.strip()) < _MIN_DESCRIPTION:
            raise ValueError(f"{tool.name}: description needs at least {_MIN_DESCRIPTION} characters")
        _phases(tool.name, tool.phases)
        if not inspect.iscoroutinefunction(tool.run):
            raise ValueError(f"{tool.name}: run must be an async function")
        if not set(tool.roe_categories) <= set(ROE_CATEGORIES):
            raise ValueError(f"{tool.name}: roe_categories must be some of {', '.join(ROE_CATEGORIES)}")
        if tool.roe_categories and not tool.dangerous:
            raise ValueError(f"{tool.name}: a tool the engagement rules can forbid is dangerous")
        if tool.dangerous:
            _filled(tool.name, stealth_rule=tool.stealth_rule)
        check_action(tool.name, tool.action)
        self._tools.append(tool)

    def add_attack_skill(self, skill: AttackSkill) -> None:
        if not _NAME.fullmatch(skill.id):
            raise ValueError(f"{skill.id!r} is not a skill id")
        if any(s.id == skill.id for s in self._skills):
            raise ValueError(f"{skill.id} is added twice")
        _filled(skill.id, name=skill.name, section=skill.section, criteria=skill.criteria, workflow=skill.workflow)
        if not skill.required_tools:
            raise ValueError(f"{skill.id}: required_tools names the tools its workflow uses")
        self._skills.append(skill)

    def add_prompt(self, text: str, phases: tuple[str, ...] = PHASES) -> None:
        """Text for the agent's system prompt in `phases`, after the tools' descriptions."""
        _filled("add_prompt", text=text)
        _phases("add_prompt", phases)
        self._prompts.append(PromptText(text, phases))
