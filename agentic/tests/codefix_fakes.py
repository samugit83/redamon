"""Fakes for driving a whole CodeFix session through the real orchestrator.

The webapp (its claim route), the git side and the model are fakes; the ReAct
loop, `_finalize` and the claim, heartbeat and release calls are the real ones.
Nothing reaches a network or a repository.
"""
import asyncio
import contextlib
import os
import sys
from urllib.parse import urlsplit
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cypherfix_codefix import orchestrator as module  # noqa: E402
from cypherfix_codefix.state import CodeFixState, DiffBlock  # noqa: E402
from decision_check import DecisionCheck  # noqa: E402

TITLE = "SQL injection in handler"
CLAIM_PATH = "/api/remediations/rem-1/codefix-claim"


class Response:
    def __init__(self, status_code, code=None):
        self.status_code = status_code
        self.is_success = 200 <= status_code < 300
        self._code = code

    def json(self):
        if self._code is None:
            raise ValueError("no body")
        return {"code": self._code}


class FakeWebapp:
    """The claim route: records every call and answers 200, or what a test sets per method.

    An answer is a status code, a status code with the body's `code`, an exception to
    raise, or an async callable whose result is the status (to hold a call open, or to
    react to it).
    """

    def __init__(self):
        self.calls = []
        self.answers = {}

    def bodies(self, method):
        return [body for m, path, body, _h in self.calls if m == method and path == CLAIM_PATH]

    def client_class(self):
        webapp = self

        class Client:
            def __init__(self, *_a, **_k):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_exc):
                return False

            async def post(self, url, json=None, headers=None):
                return await webapp.answer("POST", url, json, headers)

            async def patch(self, url, json=None, headers=None):
                return await webapp.answer("PATCH", url, json, headers)

            async def request(self, method, url, json=None, headers=None):
                return await webapp.answer(method, url, json, headers)

        return Client

    async def answer(self, method, url, body, headers):
        self.calls.append((method, urlsplit(url).path, body, headers))
        answer = self.answers.get(method, 200)
        if callable(answer):
            answer = await answer()
        if isinstance(answer, BaseException):
            raise answer
        return Response(*answer) if isinstance(answer, tuple) else Response(answer)


class FakeRepo:
    """The git side of a session: what it committed, pushed and opened."""

    def __init__(self, token="", repo="", default_branch="main", job_id="", branch_prefix="cypherfix/"):
        self.repo, self.job_id = repo, job_id
        self.branch = None
        self.commits, self.pushes, self.prs = [], [], []

    def clone(self):
        return "/nonexistent/worktree"

    def create_branch(self, name):
        self.branch = name

    def commit(self, title, files):
        self.commits.append(title)

    def push(self, branch):
        self.pushes.append(branch)

    def create_pr(self, title, body, branch, base=None):
        self.prs.append(title)
        return {"pr_url": "https://example.test/acme/app/pull/1", "pr_number": 1,
                "branch": branch, "title": title}

    def cleanup(self):
        pass


class Callback:
    """The socket: every event the run sends, in order."""

    def __init__(self):
        self.events = []

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)

        async def record(*args, **kwargs):
            self.events.append((name, args, kwargs))
        return record

    def error_codes(self):
        return [kwargs.get("code") for name, _a, kwargs in self.events if name == "on_error"]

    def completed(self):
        return [args[1] for name, args, _k in self.events if name == "on_complete"]


async def fake_edit(state):
    """A tool call that leaves one committable change, as an accepted github_edit does."""
    n = len(state.diff_blocks) + 1
    state.diff_blocks.append(DiffBlock(
        block_id=f"b{n}", file_path="app.py", language="python", old_code="a", new_code="b",
        context_before="", context_after="", start_line=1, end_line=1,
        description="parameterise the query", status="accepted"))
    state.committable["app.py"] = "b"
    state.files_modified.add("app.py")
    return "edited app.py"


async def fake_read(state):
    return "def handler(q): ..."


class Session:
    """One CodeFix session on remediation rem-1, its model answering from `script`.

    Each step is `edit` or `read` (a tool call), `done` (no tool call: the model
    finished) or `fail` (the call raises); the last step repeats.
    """

    def __init__(self, script, *, max_iterations=100, session_id="codefix-1", tools=None, sandbox=False,
                 repo_class=None, runtimes=None, settings=None):
        self.script = script
        self.max_iterations = max_iterations
        self.sandbox = sandbox
        self.repo_class = repo_class or FakeRepo
        #: What the sandbox's runtimes file lists; None: an image without one.
        self.runtimes = runtimes
        #: More project settings, over the defaults below.
        self.extra_settings = settings or {}
        self.spawned = []
        self.runtimes_read = []
        #: The keyword arguments of each system-prompt build.
        self.prompt_calls = []
        self.webapp = FakeWebapp()
        self.callback = Callback()
        self.repos = []
        #: The orchestrators the socket handler built (orchestrator_class).
        self.built = []
        self.model_calls = []
        self.tools = {"fake_edit": fake_edit, "fake_read": fake_read, **(tools or {})}
        state = CodeFixState()
        state.user_id = state.actor_user_id = "u-owner"
        state.project_id, state.session_id, state.remediation_id = "p1", session_id, "rem-1"
        state.streaming_callback = self.callback
        self.state = state
        self.orch = module.CodeFixOrchestrator(state, self.callback)

    @property
    def repo(self):
        return self.repos[-1] if self.repos else None

    def _adopt(self, orch):
        """Point an orchestrator at this session's remediation and scripted model."""
        async def remediation(_rid):
            return {"projectId": "p1", "title": TITLE}

        async def llm():
            return object()

        orch._load_remediation = remediation
        orch._init_llm = llm
        orch._call_llm = self._call_llm

    def orchestrator_class(self):
        """What the socket handler builds a run's orchestrator with, made this session's:
        the handler's own state and callback, this session's model and remediation."""
        def build(state, callback):
            self.orch = module.CodeFixOrchestrator(state, callback)
            self.state = state
            self._adopt(self.orch)
            self.built.append(self.orch)
            return self.orch
        return build

    async def _call_llm(self, system, messages):
        step = self.script[min(len(self.model_calls), len(self.script) - 1)]
        self.model_calls.append(step)
        if step == "fail":
            raise RuntimeError("provider unavailable")
        if step == "done":
            return {"content": [{"type": "text", "text": "fixed"}], "stop_reason": "end_turn", "tool_uses": []}
        return {"content": [{"type": "text", "text": "working"}], "stop_reason": "tool_use",
                "tool_uses": [{"id": f"t{len(self.model_calls)}", "name": f"fake_{step}", "input": {}}]}

    @contextlib.contextmanager
    def patched(self):
        repos = self.repos

        class Repo(self.repo_class):
            def __init__(self, **kwargs):
                super().__init__(**kwargs)
                repos.append(self)

        async def settings(_project_id):
            return {"github_repo": "acme/app", "model": "fake/model", "max_iterations": self.max_iterations,
                    "require_approval": False, "settings_unavailable": False, **self.extra_settings}

        async def nothing(*_a, **_k):
            return None

        async def spawn(job_id):
            if not self.sandbox:
                raise RuntimeError("no build sandbox in this test")
            self.spawned.append(job_id)

        async def listing(_state):
            return ""

        async def read_runtimes(job_id):
            self.runtimes_read.append(job_id)
            return self.runtimes

        def prompt(*_args, **kwargs):
            self.prompt_calls.append(kwargs)
            return "prompt"

        self._adopt(self.orch)
        with contextlib.ExitStack() as stack:
            for patch in (
                mock.patch.object(module.httpx, "AsyncClient", self.webapp.client_class()),
                mock.patch.object(module, "load_cypherfix_settings", settings),
                mock.patch.object(module, "GitHubRepoManager", Repo),
                mock.patch.object(module, "authorize_decision",
                                  mock.AsyncMock(return_value=DecisionCheck(allowed=True))),
                # The commit stages exactly what is committable; there is no worktree to write.
                mock.patch.object(module, "prepare_commit", lambda state: (sorted(state.committable), [])),
                mock.patch.object(module.sandbox_client, "spawn", spawn),
                mock.patch.object(module.sandbox_client, "teardown", nothing),
                mock.patch.object(module.sandbox_client, "read_runtimes", read_runtimes),
                mock.patch.object(module, "github_list_dir", listing),
                mock.patch.object(module, "build_codefix_system_prompt", prompt),
                mock.patch.dict(module.TOOL_HANDLERS, self.tools),
                # The model-retry backoff; the claim heartbeat does not wait on it.
                mock.patch.object(module.asyncio, "sleep", mock.AsyncMock()),
            ):
                stack.enter_context(patch)
            yield

    def run(self):
        with self.patched():
            asyncio.run(self.orch.run("rem-1"))
        return self

    def releases(self):
        return self.webapp.bodies("DELETE")
