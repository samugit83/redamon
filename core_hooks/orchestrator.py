"""What a Core plugin adds to the orchestrator: job kinds, HTTP routes and log groups.

A plugin describes a job; the core starts its container. Memory admission, the limits, the
labels, the saved log and the removal are the core's, the same as for its own scans.
"""
from __future__ import annotations

import inspect
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Optional

from ._runtime.access import CHANGE as _CHANGE, check_action

__all__ = ["METHODS", "JobRequest", "JobKind", "RouteRequest", "RouteAnswer", "Route", "OrchestratorHooks"]

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
# As for the routes of the plugin's webapp part (place-core-plugins.mjs).
_ACTION_OF = {"GET": "read", "DELETE": "delete"}

_NAME = re.compile(r"[a-z][a-z0-9_]{1,39}")
_IMAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_ROUTE = re.compile(r"(/([a-z0-9][a-z0-9-]*|\{[a-z][a-z0-9_]*\}))+")
_MIN_MEMORY = 64 * 1024 ** 2


@dataclass(frozen=True)
class JobRequest:
    """One start of a job. `user_id` is the project's owner; `params` is the caller's own input,
    which the plugin checks."""
    project_id: str
    user_id: str
    run_id: str
    params: Mapping = field(default_factory=dict)


@dataclass(frozen=True)
class JobKind:
    """A kind of job, one container per project at a time.

    `image` is a folder under the plugin's `images/`. `memory_bytes` is what a normal run needs
    at its peak: a start is refused while less than that is free. `graph_access` gives it the graph
    database's address and password. `environment(request)` adds its own variables; it cannot
    replace one the core sets. `action` is what a start does, as for an agent's tool; a stop and a
    look at a running job always work.
    """
    kind: str
    image: str
    memory_bytes: int
    log_group: str
    command: tuple[str, ...] = ()
    environment: Callable[[JobRequest], Mapping[str, str]] | None = None
    graph_access: bool = False
    action: str = _CHANGE


@dataclass(frozen=True)
class RouteRequest:
    method: str
    path_params: Mapping[str, str]
    query: Mapping[str, str]
    body: object = None


@dataclass(frozen=True)
class RouteAnswer:
    body: object = None
    status: int = 200


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    handler: Callable[[RouteRequest], Awaitable[RouteAnswer]]
    action: str = _CHANGE


class OrchestratorHooks:
    """Passed to the orchestrator package's `register(hooks)`."""

    def __init__(self, plugin_id: str) -> None:
        self.plugin_id = plugin_id
        self._job_kinds: list[JobKind] = []
        self._routes: list[Route] = []
        self._log_groups: list[str] = []

    @property
    def job_kinds(self) -> tuple[JobKind, ...]:
        return tuple(self._job_kinds)

    @property
    def routes(self) -> tuple[Route, ...]:
        return tuple(self._routes)

    @property
    def log_groups(self) -> tuple[str, ...]:
        return tuple(self._log_groups)

    def add_log_group(self, group: str) -> None:
        """A folder of the project's logs. The webapp's `addLogGroup` gives it its label."""
        if not _NAME.fullmatch(group):
            raise ValueError(f"{group!r} is not a log group")
        if group in self._log_groups:
            raise ValueError(f"{group} is added twice")
        self._log_groups.append(group)

    def add_job_kind(self, job: JobKind) -> None:
        if not _NAME.fullmatch(job.kind):
            raise ValueError(f"{job.kind!r} is not a job kind")
        if any(j.kind == job.kind for j in self._job_kinds):
            raise ValueError(f"{job.kind} is added twice")
        if not _IMAGE.fullmatch(job.image):
            raise ValueError(f"{job.kind}: image must be a folder name under images/")
        if type(job.memory_bytes) is not int or job.memory_bytes < _MIN_MEMORY:
            raise ValueError(f"{job.kind}: memory_bytes must be at least {_MIN_MEMORY}")
        if job.log_group not in self._log_groups:
            raise ValueError(f"{job.kind}: add its log group first")
        check_action(job.kind, job.action)
        self._job_kinds.append(job)

    def add_route(self, method: str, path: str, handler: Callable[[RouteRequest], Awaitable[RouteAnswer]],
                  action: Optional[str] = None) -> None:
        """A route under `/core-plugins/<id>`, for the plugin's own webapp part only: the core
        refuses a caller without the orchestrator's key before the handler runs. A GET reads and a
        DELETE deletes, which always work; `action` is what another method does, else new work."""
        if method not in METHODS:
            raise ValueError(f"{path}: method must be one of {', '.join(METHODS)}")
        if not _ROUTE.fullmatch(path) or path == "/jobs" or path.startswith("/jobs/"):
            raise ValueError(f"{path!r} is not a route path")
        if not inspect.iscoroutinefunction(handler):
            raise ValueError(f"{path}: the handler must be an async function")
        if any((r.method, r.path) == (method, path) for r in self._routes):
            raise ValueError(f"{method} {path} is added twice")
        fixed = _ACTION_OF.get(method)
        if fixed is not None and action is not None:
            raise ValueError(f"{path}: a {method} route's action is {fixed}")
        check_action(path, action or fixed or _CHANGE)
        self._routes.append(Route(method, path, handler, action or fixed or _CHANGE))
