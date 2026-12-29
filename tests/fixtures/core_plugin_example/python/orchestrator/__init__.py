"""A job in a container of the plugin's own image, and routes for the plugin's webapp part."""
from core_hooks.orchestrator import JobKind, JobRequest, OrchestratorHooks, RouteAnswer, RouteRequest

_MIB = 1024 ** 2
_notes: dict[str, str] = {}


def _environment(request: JobRequest) -> dict[str, str]:
    seconds = request.params.get("seconds")
    return {
        "EXAMPLE_TEXT": str(request.params.get("text", "hello"))[:200],
        "EXAMPLE_SECONDS": str(min(seconds, 600)) if type(seconds) is int and seconds > 0 else "1",
    }


async def _read(request: RouteRequest) -> RouteAnswer:
    return RouteAnswer({"text": _notes.get(request.path_params["project"])})


async def _write(request: RouteRequest) -> RouteAnswer:
    text = request.body.get("text") if isinstance(request.body, dict) else None
    if not isinstance(text, str):
        return RouteAnswer({"error": "text is missing"}, status=400)
    _notes[request.path_params["project"]] = text[:200]
    return await _read(request)


async def _clear(request: RouteRequest) -> RouteAnswer:
    _notes.pop(request.path_params["project"], None)
    return RouteAnswer(status=204)


def register(hooks: OrchestratorHooks) -> None:
    hooks.add_log_group("example_core_plugin")
    hooks.add_job_kind(JobKind(
        kind="example_job",
        image="example-job",
        memory_bytes=64 * _MIB,
        log_group="example_core_plugin",
        command=("sh", "-c", 'echo "[+][ExampleJob] $EXAMPLE_TEXT"; sleep "$EXAMPLE_SECONDS"'),
        environment=_environment,
        # The job itself opens no connection: this shows what such a job is given.
        graph_access=True,
        action="change",
    ))
    hooks.add_route("GET", "/notes/{project}", _read)
    hooks.add_route("POST", "/notes/{project}", _write)
    hooks.add_route("PUT", "/notes/{project}", _write)
    hooks.add_route("PATCH", "/notes/{project}", _write)
    hooks.add_route("DELETE", "/notes/{project}", _clear)
    # It takes away and starts nothing, so it works when the plugin's access has ended.
    hooks.add_route("POST", "/notes/{project}/clear", _clear, action="delete")
