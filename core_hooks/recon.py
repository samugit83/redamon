"""What a Core plugin adds to a scan: stages of the full pipeline, and tools run on their own.

A stage gets its own copy of the results so far and returns only what it found, so it can run
beside the core's tools. Every line it prints starts with `[symbol][ToolName]`, which is what
the scan drawer reads.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

__all__ = ["PLACES", "RAN_STATUSES", "ReconStage", "PartialTool", "ReconHooks"]

# `osint` runs after the port scan and sends nothing to the target. `active_scan` runs with the
# vulnerability scanners, once the live URLs are known.
PLACES = ("osint", "active_scan")

# What counts as scanned in the report of a partial run.
RAN_STATUSES = ("ok", "no_results", "degraded")

_NAME = re.compile(r"[a-z][a-z0-9_]{2,79}")
_TOOL_ID = re.compile(r"[A-Z][A-Za-z0-9]{2,39}")


def _always(settings: Mapping) -> bool:
    return True


@dataclass(frozen=True)
class ReconStage:
    """One stage of the full scan.

    `name` starts with the plugin's id (`-` as `_`): it is the key of the stage's results. With
    `writes_graph`, the plugin's graph mixin has `update_graph_from_<name>(recon_data, user_id,
    project_id)`. `finding_sources` are the `source` values of the findings that method writes:
    the core removes the ones a later scan no longer sees, and keeps them when the stage raised or
    could not run.
    An `active_scan` stage does not run in stealth mode unless `stealth_safe`.
    """
    name: str
    place: str
    run: Callable[[dict, Mapping], dict]
    enabled: Callable[[Mapping], bool] = _always
    writes_graph: bool = False
    finding_sources: tuple[str, ...] = ()
    stealth_safe: bool = False


@dataclass(frozen=True)
class PartialTool:
    """A tool a person runs on its own from a project that was already scanned.

    `run(config)` gets the scope the core checked: `config["domains"]`, the typed targets it
    admitted, and `config["_settings"]`. It returns None when it ran over every root, or a status
    per root: one of `RAN_STATUSES`, or the reason that root was not scanned.
    """
    tool_id: str
    run: Callable[[dict], dict | None]
    ip_mode: bool = False
    stealth_safe: bool = False


class ReconHooks:
    """Passed to the recon package's `register(hooks)`."""

    def __init__(self, plugin_id: str) -> None:
        self.plugin_id = plugin_id
        self._stages: list[ReconStage] = []
        self._partial_tools: list[PartialTool] = []

    @property
    def stages(self) -> tuple[ReconStage, ...]:
        return tuple(self._stages)

    @property
    def partial_tools(self) -> tuple[PartialTool, ...]:
        return tuple(self._partial_tools)

    def add_stage(self, stage: ReconStage) -> None:
        prefix = self.plugin_id.replace("-", "_") + "_"
        if not _NAME.fullmatch(stage.name) or not stage.name.startswith(prefix):
            raise ValueError(f"{stage.name!r}: a stage's name starts with {prefix}")
        if any(s.name == stage.name for s in self._stages):
            raise ValueError(f"{stage.name} is added twice")
        if stage.place not in PLACES:
            raise ValueError(f"{stage.name}: place must be one of {', '.join(PLACES)}")
        if stage.finding_sources and not stage.writes_graph:
            raise ValueError(f"{stage.name}: findings are written by its graph method")
        if any(not _NAME.fullmatch(s) for s in stage.finding_sources):
            raise ValueError(f"{stage.name}: a finding source is not valid")
        self._stages.append(stage)

    def add_partial_tool(self, tool: PartialTool) -> None:
        if not _TOOL_ID.fullmatch(tool.tool_id):
            raise ValueError(f"{tool.tool_id!r} is not a tool id")
        if any(t.tool_id == tool.tool_id for t in self._partial_tools):
            raise ValueError(f"{tool.tool_id} is added twice")
        self._partial_tools.append(tool)
