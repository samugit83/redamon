"""
Per-request agent context.

These ContextVars are set by the agent runtime (orchestrator / websocket
endpoint / fireteam) at the start of each turn so that tools can read user
and project identity from any depth of call stack without threading args.

Lives in its own module (instead of in tools.py) so that lightweight callers
- workspace_fs, job_runner, output_offload, and unit tests for those modules -
can import the contextvars without pulling in langchain / MCP / neo4j as a
side effect of importing tools.
"""
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Optional, Tuple

current_user_id: ContextVar[str] = ContextVar("current_user_id", default="")
current_project_id: ContextVar[str] = ContextVar("current_project_id", default="")
current_session_id: ContextVar[str] = ContextVar("current_session_id", default="")
# The chat session id for the whole turn. Kept separate from current_session_id
# because node-level set_tenant_context(user, project) calls reset
# current_session_id to "" mid-run; this one is set once per turn at the graph
# entrypoint (create_config), beside current_log_route below, and survives the
# whole execution (the sandbox runs and the loop read it as the run's session).
current_log_session_id: ContextVar[str] = ContextVar("current_log_session_id", default="")


# The file a record lands in: (project_id, stream, key), stream "agent" (key: the chat
# session id), "triage" (key: the run's log id) or "codefix" (key: the CodeFix session
# id). Read only by logging_config; None sends a record to the system log.
current_log_route: ContextVar[Optional[Tuple[str, str, str]]] = ContextVar(
    "current_log_route", default=None,
)

LOG_STREAMS = ("agent", "triage", "codefix")

# The values of the Project's log{Agent,Triage,Codefix}Level columns, in order.
LOG_LEVELS = ("normal", "verbose", "debug")

# The fallbacks of LOG_MAX_MB / LOG_BACKUP_COUNT when a settings dict lacks them;
# they equal project_settings.DEFAULT_AGENT_SETTINGS (test_logging_routes pins it).
DEFAULT_LOG_MAX_MB = 10
DEFAULT_LOG_BACKUPS = 5


@dataclass(frozen=True)
class LogPolicy:
    """How a run's log files are written. Set per task with the run's settings, so a
    handler never asks get_setting, whose fallback outside a run is the last project
    loaded by any task."""

    enabled: bool
    level: str
    max_bytes: int
    backups: int


def _bounded_int(value, default: int, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def log_policy_from_settings(settings: Optional[dict], *, enabled_key: str = "LOG_AGENT_ENABLED",
                             level_key: str = "LOG_AGENT_LEVEL") -> LogPolicy:
    """The run's policy from its settings dict: the chat's SCREAMING_SNAKE_CASE keys by
    default; Triage and CodeFix name their own switch and level keys.

    Anything but a boolean switch is on and anything but a known level is normal, the
    Prisma defaults, so a malformed value never silences a log or turns on Debug. The
    bounds keep a stored 0 MB from meaning "never rotate"."""
    settings = settings or {}
    enabled = settings.get(enabled_key)
    level = settings.get(level_key)
    max_mb = _bounded_int(settings.get("LOG_MAX_MB"), DEFAULT_LOG_MAX_MB, 1, 1024)
    backups = _bounded_int(settings.get("LOG_BACKUP_COUNT"), DEFAULT_LOG_BACKUPS, 0, 100)
    return LogPolicy(enabled=enabled if isinstance(enabled, bool) else True,
                     level=level if level in LOG_LEVELS else "normal",
                     max_bytes=max_mb * 1024 * 1024, backups=backups)


current_log_policy: ContextVar[Optional[LogPolicy]] = ContextVar("current_log_policy", default=None)

current_phase: ContextVar[str] = ContextVar("current_phase", default="informational")
current_graph_view_cypher: ContextVar[Optional[str]] = ContextVar(
    "current_graph_view_cypher", default=None,
)
# Per-session LLM. Set during apply_project_settings (synchronous, so the
# capture is atomic per asyncio task). Concurrent sessions for different projects
# each read their OWN model's client instead of a shared, race-prone self.llm.
# Typed as object to keep this module import-light (no langchain dependency).
current_llm: ContextVar[Optional[object]] = ContextVar("current_llm", default=None)
# What the next model call is for (agent_in_the_loop.purpose.llm_purpose).
# Read only by the Agent in the Loop adapter; the default dict is never mutated.
current_llm_purpose: ContextVar[dict] = ContextVar(
    "current_llm_purpose", default={"purpose": "other"},
)
# The chat run's StreamingCallback.on_rate_limit_wait, set around the graph by
# the orchestrator: a model call that waits for a provider's rate limit says so
# in the drawer (orchestrator_helpers.llm_retry). None outside a chat run.
current_llm_wait_listener: ContextVar[Optional[object]] = ContextVar(
    "current_llm_wait_listener", default=None,
)


def set_tenant_context(user_id: str, project_id: str, session_id: str = "") -> None:
    """Set the current user, project (and session) context for tools."""
    current_user_id.set(user_id)
    current_project_id.set(project_id)
    # Always set (even to "") so a later call can't inherit a previous call's
    # session_id and mis-attribute a captured request.
    current_session_id.set(session_id or "")


def set_phase_context(phase: str) -> None:
    """Set the current phase context for tool restrictions."""
    current_phase.set(phase)


def set_graph_view_context(cypher: Optional[str]) -> None:
    """Set the active graph view Cypher for scoped queries."""
    current_graph_view_cypher.set(cypher)


def get_graph_view_context() -> Optional[str]:
    """Get the active graph view Cypher template."""
    return current_graph_view_cypher.get()


def get_phase_context() -> str:
    """Get the current phase context."""
    return current_phase.get()


def set_llm_context(llm: Optional[object]) -> None:
    """Bind the current session's LLM for this asyncio task (and its children)."""
    current_llm.set(llm)


def get_llm_context() -> Optional[object]:
    """Get the current session's LLM, or None if not set in this task."""
    return current_llm.get()
