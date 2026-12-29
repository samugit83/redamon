"""The Core plugins loaded into the orchestrator: their log groups, job kinds and HTTP routes.

A plugin describes a job and this module runs it, one container per project and kind, with the
admission, limits, labels, saved log and removal of the core's own scans. Every reader here
answers nothing when no plugin is installed.
"""
from __future__ import annotations

import logging
import os
import re
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Optional

from docker.errors import APIError, NotFound

from log_archive import archiver as log_archiver, layout as log_layout
from models import CorePluginJobState, CorePluginJobStatus

try:
    from core_hooks._runtime.access import new_work_refusal
    from core_hooks._runtime.loader import LoadResult, Refusal, load_service
    from core_hooks.orchestrator import JobKind, JobRequest, OrchestratorHooks, Route
except ModuleNotFoundError as e:
    # Mounted by compose: a container created before that mount has none, and still starts.
    if (e.name or "").split(".")[0] != "core_hooks":
        raise
    load_service = None

logger = logging.getLogger(__name__)

RECORD_LABEL = "org.redamon.core-record"

_LIVE = (CorePluginJobStatus.STARTING, CorePluginJobStatus.RUNNING, CorePluginJobStatus.STOPPING)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _accept_into(taken: set):
    def accept(hooks: "OrchestratorHooks") -> None:
        clash = sorted(set(hooks.log_groups) & taken)
        if clash:
            raise Refusal(f"collision:{clash[0]}")
        taken.update(hooks.log_groups)
        for group in hooks.log_groups:
            log_layout.register_scan_group(group)
        for job in hooks.job_kinds:
            log_archiver.register_kind(run_kind(hooks.plugin_id, job.kind), job.log_group,
                                       _name_prefix(hooks.plugin_id, job.kind))
    return accept


def result() -> Optional["LoadResult"]:
    """The loaded plugins, loaded at the first call. It comes before the log archive starts:
    the archive adopts a running container only of a kind it knows."""
    if load_service is None:
        return None
    return load_service("orchestrator", OrchestratorHooks, _accept_into(set(log_layout.GROUPS)))


def status() -> dict:
    loaded = result()
    if loaded is None:
        return {"recordSha256": None, "plugins": {}, "refused": [], "recordError": "core_hooks_missing"}
    return loaded.status()


def _hooks(plugin_id: str) -> Optional["OrchestratorHooks"]:
    loaded = result()
    return next((h for h in loaded.hooks if h.plugin_id == plugin_id), None) if loaded else None


def job_kind(plugin_id: str, kind: str) -> Optional["JobKind"]:
    hooks = _hooks(plugin_id)
    return next((j for j in hooks.job_kinds if j.kind == kind), None) if hooks else None


def match_route(plugin_id: str, method: str, path: str) -> Optional[tuple["Route", dict]]:
    """The plugin's route for this path and its path parameters. A fixed segment wins over a
    parameter, so the order the plugin added them in does not matter."""
    hooks = _hooks(plugin_id)
    asked = path.strip("/").split("/")
    found = []
    for route in hooks.routes if hooks else ():
        parts = route.path.strip("/").split("/")
        if route.method != method or len(parts) != len(asked):
            continue
        params, fixed = {}, []
        for part, value in zip(parts, asked):
            fixed.append(not part.startswith("{"))
            if not fixed[-1] and value:
                params[part[1:-1]] = value
            elif part != value:
                break
        else:
            found.append((fixed, route, params))
    if not found:
        return None
    _, route, params = max(found, key=lambda f: f[0])
    return route, params


def refusal(plugin_id: str, action: str) -> Optional[str]:
    """Why the plugin may not do this now, or None. It asks the webapp: call it in a thread."""
    plugin = next(p for p in result().plugins if p.id == plugin_id)
    return new_work_refusal(plugin_id, action, plugin.manifest.get("alwaysAvailable", ()))


def run_kind(plugin_id: str, kind: str) -> str:
    """The job's name in a reservation key and in its container's label. The core's own kinds
    have no `core-plugin:` prefix, so a plugin's never reads as one of them."""
    return f"core-plugin:{plugin_id}:{kind}"


def image_tag(plugin_id: str, image: str) -> str:
    return f"redamon-core-{plugin_id}-{image}:latest"


def _name_prefix(plugin_id: str, kind: str) -> str:
    # Neither an id nor a kind holds a dot, so no job's prefix starts another's.
    return f"redamon-core-{plugin_id}.{kind}."


def container_name(plugin_id: str, kind: str, project_id: str) -> str:
    return _name_prefix(plugin_id, kind) + re.sub(r"[^a-zA-Z0-9_.-]", "_", project_id)


def _plugin_environment(job: "JobKind", request: "JobRequest") -> dict[str, str]:
    if job.environment is None:
        return {}
    env = job.environment(request)
    if not isinstance(env, Mapping) or not all(
            isinstance(k, str) and _ENV_NAME.fullmatch(k) and isinstance(v, str) for k, v in env.items()):
        raise ValueError(f"{job.kind}: environment must return variable names and text values")
    return dict(env)


class PluginJobs:
    """Runs the plugins' jobs for one ContainerManager."""

    def __init__(self, manager) -> None:
        self._cm = manager
        self._states: dict[tuple[str, str, str], CorePluginJobState] = {}
        loaded = result()
        self._jobs = {(h.plugin_id, j.kind): j for h in (loaded.hooks if loaded else ()) for j in h.job_kinds}
        for (plugin_id, kind), job in self._jobs.items():
            manager.ledger.set_envelope(run_kind(plugin_id, kind), job.memory_bytes)

    # What the manager's sweeps read

    def live_states(self) -> list[CorePluginJobState]:
        return [s for s in self._states.values() if s.status in _LIVE]

    def active_keys(self) -> set[str]:
        return {self._key(s) for s in self.live_states()}

    def active_projects(self) -> set[str]:
        return {s.project_id for s in self.live_states()}

    def _key(self, state: CorePluginJobState) -> str:
        return self._cm._scan_key(run_kind(state.plugin_id, state.kind), state.project_id)

    async def refresh_all(self) -> None:
        for plugin_id, kind, project_id in list(self._states):
            try:
                await self.status(plugin_id, kind, project_id)
            except Exception:  # noqa: BLE001 - one job must not stop the sweep
                logger.warning("[core-plugins] could not refresh %s of %s", kind, plugin_id)

    async def stop_project(self, project_id: str) -> int:
        """Stop every job of a project that is being deleted. Returns how many still run."""
        await self.stop_all(timeout=10, project_id=project_id)
        return sum(1 for s in self.live_states() if s.project_id == project_id)

    async def stop_all(self, timeout: int, project_id: Optional[str] = None) -> None:
        for state in self.live_states():
            if project_id is not None and state.project_id != project_id:
                continue
            try:
                await self.stop(state.plugin_id, state.kind, state.project_id, timeout=timeout)
            except Exception as e:  # noqa: BLE001
                logger.error("Error cleaning up %s of %s: %s", state.kind, state.plugin_id, e)

    async def adopt(self) -> None:
        """Take back the jobs still running after a restart, with their reserved memory."""
        for plugin_id, kind in self._jobs:
            try:
                await self._cm._run_blocking(self._adopt_sync, plugin_id, kind)
            except Exception as e:  # noqa: BLE001 - Docker unreachable: a status read adopts later
                logger.warning("[core-plugins] could not look for running %s jobs: %s", kind, type(e).__name__)

    # One job

    async def status(self, plugin_id: str, kind: str, project_id: str) -> CorePluginJobState:
        return await self._cm._run_blocking(self._status_sync, plugin_id, kind, project_id)

    async def start(self, plugin_id: str, kind: str, request: "JobRequest", *, webapp_api_url: str,
                    job_credential: Optional[str], actor_user_id: str,
                    actor_max_concurrent: Optional[int]) -> CorePluginJobState:
        job = self._jobs[(plugin_id, kind)]
        project_id = request.project_id
        current = await self.status(plugin_id, kind, project_id)
        slot = (plugin_id, kind, project_id)
        # Asked again after the wait: a second start may have taken the slot meanwhile.
        if current.status in _LIVE or getattr(self._states.get(slot), "status", None) in _LIVE:
            raise ValueError(f"{kind} is already running for this project")
        state = CorePluginJobState(
            plugin_id=plugin_id, kind=kind, project_id=project_id, status=CorePluginJobStatus.STARTING,
            run_id=request.run_id, started_at=datetime.now(timezone.utc), actor_user_id=actor_user_id)
        previous = self._states.get(slot)
        self._states[slot] = state
        try:
            await self._cm._run_blocking(self._require_image, plugin_id, job)
            await self._cm._admit_scan(run_kind(plugin_id, kind), project_id, user_id=actor_user_id,
                                       max_per_user=actor_max_concurrent)
        except BaseException:
            if previous is None:
                self._states.pop(slot, None)
            else:
                self._states[slot] = previous
            raise
        try:
            container = await self._cm._run_blocking(
                self._spawn_sync, plugin_id, job, request, webapp_api_url, job_credential, actor_user_id)
            state.container_id = container.id
            state.status = CorePluginJobStatus.RUNNING
            logger.info("Started %s of Core plugin %s for project %s", kind, plugin_id, project_id)
        except Exception as e:  # noqa: BLE001
            state.status = CorePluginJobStatus.ERROR
            state.error = str(e)
            state.completed_at = datetime.now(timezone.utc)
            logger.error("Failed to start %s of Core plugin %s for %s: %s", kind, plugin_id, project_id, e)
        return state

    async def stop(self, plugin_id: str, kind: str, project_id: str, *, timeout: int = 10) -> CorePluginJobState:
        state = await self.status(plugin_id, kind, project_id)
        if state.status is not CorePluginJobStatus.RUNNING:
            return state
        state.status = CorePluginJobStatus.STOPPING
        return await self._cm._run_blocking(self._stop_sync, state, timeout)

    # Blocking: on the manager's Docker threads

    def _require_image(self, plugin_id: str, job: "JobKind") -> None:
        try:
            self._cm.client.images.get(image_tag(plugin_id, job.image))
        except NotFound:
            raise ValueError(f"{job.kind} cannot start: its image is not built. "
                             f"Install or update the plugin {plugin_id} again.") from None

    def _spawn_sync(self, plugin_id: str, job: "JobKind", request: "JobRequest", webapp_api_url: str,
                    job_credential: Optional[str], actor_user_id: str):
        # container_manager imports this module, so it is read at call time.
        import container_manager as cm
        manager, kind = self._cm, run_kind(plugin_id, job.kind)
        name = container_name(plugin_id, job.kind, request.project_id)
        environment = _plugin_environment(job, request)
        try:
            cm._discard(manager.client.containers.get(name), force=True)
        except NotFound:
            pass
        plan = manager._log_plan(kind, request.project_id, request.run_id)
        graph = {
            "NEO4J_URI": os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
            "NEO4J_USER": os.environ.get("NEO4J_USER", "neo4j"),
            "NEO4J_PASSWORD": os.environ.get("NEO4J_PASSWORD", ""),
        } if job.graph_access else {}
        container = manager.client.containers.run(
            image_tag(plugin_id, job.image),
            command=list(job.command) or None,
            name=name,
            detach=True,
            network_mode="host",
            mem_limit=manager._container_mem_limit(kind),
            pids_limit=manager._container_pids_limit(),
            nano_cpus=manager._container_cpu_limit(),
            **manager._scanner_hardening(drop_caps=False),
            environment={
                **environment,
                "PROJECT_ID": request.project_id,
                "USER_ID": request.user_id,
                "RUN_ID": request.run_id,
                "WEBAPP_API_URL": webapp_api_url,
                "PYTHONUNBUFFERED": "1",
                **graph,
                **manager._scanner_env(),
                **manager._job_env(job_credential),
                **plan.environment,
            },
            volumes=dict(plan.volumes),
            labels=cm.run_labels(request.project_id, request.run_id, kind),
            log_config=cm._scan_log_config(),
        )
        manager._archive(container, kind, request.project_id, request.run_id, actor_user_id, plan=plan)
        return container

    def _status_sync(self, plugin_id: str, kind: str, project_id: str) -> CorePluginJobState:
        state = self._states.get((plugin_id, kind, project_id))
        if state is None or state.status not in _LIVE:
            return self._find_running(plugin_id, kind, project_id) or state or CorePluginJobState(
                plugin_id=plugin_id, kind=kind, project_id=project_id, status=CorePluginJobStatus.IDLE)
        # Starting has no container yet, and a stop finishes its own.
        if state.status is CorePluginJobStatus.RUNNING:
            self._refresh(state)
        return state

    def _refresh(self, state: CorePluginJobState) -> None:
        import container_manager as cm
        try:
            container = self._cm.client.containers.get(state.container_id)
        except NotFound:
            self._end(state, CorePluginJobStatus.ERROR, "Container not found")
            return
        except APIError as e:
            # The job may well be running: ending it here would free memory it still uses.
            logger.warning("Docker did not answer for %s of %s: %s", state.kind, state.project_id, e)
            return
        if container.status not in ("exited", "dead"):
            return
        if container.attrs.get("State", {}).get("ExitCode", -1) == 0:
            self._end(state, CorePluginJobStatus.COMPLETED)
        else:
            self._end(state, CorePluginJobStatus.ERROR, cm._exit_reason_of(container))
        try:
            cm._discard(container)
        except Exception as e:  # noqa: BLE001
            logger.warning("Could not remove the finished %s container of %s: %s", state.kind, state.project_id, e)

    @staticmethod
    def _end(state: CorePluginJobState, status: CorePluginJobStatus, error: Optional[str] = None) -> None:
        state.status, state.error, state.completed_at = status, error, datetime.now(timezone.utc)

    def _find_running(self, plugin_id: str, kind: str, project_id: str) -> Optional[CorePluginJobState]:
        try:
            container = self._cm.client.containers.get(container_name(plugin_id, kind, project_id))
        except NotFound:
            return None
        return self._take_back(plugin_id, kind, project_id, container)

    def _adopt_sync(self, plugin_id: str, kind: str) -> None:
        import container_manager as cm
        label = f"{cm.RUN_KIND_LABEL}={run_kind(plugin_id, kind)}"
        for container in self._cm.client.containers.list(filters={"label": label}):
            project_id = (container.labels or {}).get(cm.RUN_PROJECT_LABEL)
            # A label can be forged through the broker; the broker never gives this name.
            if isinstance(project_id, str) and container.name == container_name(plugin_id, kind, project_id):
                self._take_back(plugin_id, kind, project_id, container)

    def _take_back(self, plugin_id: str, kind: str, project_id: str, container) -> Optional[CorePluginJobState]:
        import container_manager as cm
        labels = container.labels or {}
        if container.status not in ("running", "paused", "restarting") or cm.BROKER_OWNED_LABEL in labels:
            return None
        state = CorePluginJobState(
            plugin_id=plugin_id, kind=kind, project_id=project_id, status=CorePluginJobStatus.RUNNING,
            run_id=labels.get(cm.RUN_ID_LABEL), container_id=container.id)
        slot = (plugin_id, kind, project_id)
        current = self._states.get(slot)
        if current is not None and current.status in _LIVE:
            return current
        self._states[slot] = state
        self._cm.ledger.account(self._key(state), self._cm.ledger.envelope_for(run_kind(plugin_id, kind)))
        return state

    def _stop_sync(self, state: CorePluginJobState, timeout: int) -> CorePluginJobState:
        import container_manager as cm
        try:
            container = self._cm.client.containers.get(state.container_id)
            cm._mark_stopping(container)
            container.stop(timeout=timeout)
            cm._discard(container)
            self._end(state, CorePluginJobStatus.IDLE)
        except NotFound:
            self._end(state, CorePluginJobStatus.IDLE)
        except Exception as e:  # noqa: BLE001
            # Still running as far as anyone knows, so it keeps its memory and can be stopped again.
            state.status, state.error = CorePluginJobStatus.RUNNING, f"Failed to stop: {e}"
            return state
        self._states.pop((state.plugin_id, state.kind, state.project_id), None)
        return state


def new_run_id() -> str:
    return uuid.uuid4().hex
