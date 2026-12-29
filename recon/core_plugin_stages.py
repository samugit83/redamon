"""The scan stages and partial-recon tools of the installed Core plugins.

Every reader here answers nothing when no plugin is installed, so the pipeline is the core's own.
"""
from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping
from types import MappingProxyType

from core_hooks._runtime.access import may_start
from core_hooks.features import core_feature_available
from core_hooks._runtime.loader import LoadResult, Refusal, load_service
from core_hooks.recon import PartialTool, ReconHooks, ReconStage
from recon.helpers.finding_sources import RECON_FINDING_SOURCES
from recon.helpers.partial_tools import PARTIAL_TOOL_SWITCHES


def _names(hooks: ReconHooks) -> set[str]:
    """What a plugin takes: two plugins' stage names can meet (`a-b` + `c`, `a` + `b_c`)."""
    return ({s.name for s in hooks.stages} | {t.tool_id for t in hooks.partial_tools}
            | {source for s in hooks.stages for source in s.finding_sources})


def result() -> LoadResult:
    taken = set(RECON_FINDING_SOURCES) | set(PARTIAL_TOOL_SWITCHES)

    def accept(hooks: ReconHooks) -> None:
        # Here, not above: a scan whose graph client can't be imported goes on without it.
        from graph_db.schema import NON_RECON_SOURCES
        taken.update(NON_RECON_SOURCES)
        clash = sorted(_names(hooks) & taken)
        if clash:
            raise Refusal(f"collision:{clash[0]}")
        taken.update(_names(hooks))

    return load_service("recon", ReconHooks, accept)


def _stages() -> list[ReconStage]:
    return [stage for hooks in result().hooks for stage in hooks.stages]


def finding_sources() -> tuple[str, ...]:
    return tuple(source for stage in _stages() for source in stage.finding_sources)


def finding_sources_by_stage() -> dict[str, tuple[str, ...]]:
    return {stage.name: stage.finding_sources for stage in _stages() if stage.finding_sources}


def writes_graph(name: str) -> bool:
    """Whether a finished stage has a graph method. True for the core's own tools, which all do."""
    return next((stage.writes_graph for stage in _stages() if stage.name == name), True)


def _isolated(stage: ReconStage) -> Callable[[dict, Mapping], dict]:
    def run(snapshot: dict, settings: Mapping) -> dict:
        # The other tools of the fan-out share this snapshot.
        try:
            found = stage.run(copy.deepcopy(snapshot), MappingProxyType(dict(settings)))
        except SystemExit:
            raise RuntimeError("the stage tried to end the scan") from None
        if not isinstance(found, dict):
            raise TypeError(f"the stage returned {type(found).__name__}, not a dict")
        # One value JSON can't hold would make every later save of the scan fail.
        return json.loads(json.dumps(found))
    return run


def _failed(error: BaseException) -> Callable[[dict, Mapping], dict]:
    def run(snapshot: dict, settings: Mapping) -> dict:
        raise RuntimeError(f"the stage could not decide whether to run: {type(error).__name__}: {error}")
    return run


def tools_for(place: str, settings: Mapping) -> dict[str, Callable[[dict, Mapping], dict]]:
    """The stages of one place that run under these settings, as a fan-out takes them."""
    tools = {}
    for plugin, stage in [(p, s) for p in result().plugins if p.hooks for s in p.hooks.stages]:
        if stage.place != place:
            continue
        # Before any of the plugin's code, its `enabled` too.
        if not may_start(plugin.id, settings):
            print(f"[-][Pipeline] {stage.name}: not run, access to its plugin has ended")
            _keep_findings(stage, "not run: access to the plugin has ended")
            continue
        if place == "active_scan" and settings.get("STEALTH_MODE") and not stage.stealth_safe:
            print(f"[-][Pipeline] {stage.name}: not run in stealth mode")
            continue
        try:
            if stage.enabled(MappingProxyType(dict(settings))):
                tools[stage.name] = _isolated(stage)
            elif not all(core_feature_available(f, payload=settings) for f in plugin.manifest.get("features", ())):
                # A service that did not answer in time looks like a stage that was switched off.
                _keep_findings(stage, "not run: a feature of the plugin was not available")
        except (Exception, SystemExit) as e:  # noqa: BLE001
            # Its failure in the fan-out is recorded, and keeps the findings of its last run.
            tools[stage.name] = _failed(e)
    return tools


def note_place_skipped(place: str, settings: Mapping, reason: str) -> None:
    """For a scan that leaves out a whole place. The findings of a stage that would have run are kept
    whole and not by host, as when it raised: nothing says that a plugin's findings name one."""
    due = tools_for(place, settings)
    for stage in _stages():
        if stage.name in due:
            _keep_findings(stage, reason)


def _keep_findings(stage: ReconStage, reason: str) -> None:
    """What was not looked for again is not gone: the prune leaves this stage's last findings alone."""
    if stage.finding_sources:
        from recon.helpers import circuit_breaker
        circuit_breaker.note_degraded(stage.name, sources=stage.finding_sources, reason=reason)


def partial_tool(tool_id: str) -> PartialTool | None:
    return next((t for hooks in result().hooks for t in hooks.partial_tools if t.tool_id == tool_id), None)


def access_refusal(tool_id: str, settings: Mapping) -> str | None:
    plugin = next((h.plugin_id for h in result().hooks for t in h.partial_tools if t.tool_id == tool_id), None)
    return None if plugin is None or may_start(plugin, settings) else "refused: access to this tool's plugin has ended"


def ip_mode_refusal(tool_id: str, settings: Mapping) -> str | None:
    tool = partial_tool(tool_id)
    if tool is None or tool.ip_mode or not settings.get("IP_MODE"):
        return None
    return "refused: IP mode (this plugin's tool works on domains only)"
