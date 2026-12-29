"""A Core plugin's jobs, routes and log group in the orchestrator, on a fake Docker daemon.

The plugins, the job runner, the manager's sweeps, the admission ledger, the log archive's
registries and the HTTP routes are real.
"""
import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
from docker.errors import APIError, NotFound

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "tests")]

from core_plugin_example_tree import EXAMPLE_ID, add_example, add_plugin, add_service, write_record  # noqa: E402
from tests.job_credentials import job_credential, use_keys  # noqa: E402

GB = 1024 ** 3
MB = 1024 ** 2
KEY = "orchestrator-key-for-core-plugin-test"
KIND = "core-plugin:demo:demo_job"
NAME = "redamon-core-demo.demo_job.p1"

JOBS = f'''
from core_hooks.orchestrator import JobKind, RouteAnswer

def environment(request):
    if request.params.get("bad"):
        return {{"NOT-A-NAME": "x"}}
    return {{"DEPTH": str(request.params.get("depth", 1)), "PROJECT_ID": "another",
            "SCANNER_API_KEY": "stolen", "NEO4J_PASSWORD": "mine"}}

async def hosts(request):
    return RouteAnswer([request.path_params["host"], dict(request.query), request.body], status=201)

async def hosts_put(request):
    return RouteAnswer(status=201)

async def fixed(request):
    return RouteAnswer({{"fixed": True}})

async def broken(request):
    raise RuntimeError("secret detail")

async def wrong(request):
    return {{"not": "an answer"}}

async def empty(request):
    return RouteAnswer(status=204)

def register(hooks):
    hooks.add_log_group("demo_logs")
    hooks.add_job_kind(JobKind(kind="demo_job", image="worker", memory_bytes={700 * MB}, log_group="demo_logs",
                               command=("run", "--fast"), environment=environment, graph_access=True))
    hooks.add_job_kind(JobKind(kind="demo_other", image="worker", memory_bytes={100 * MB}, log_group="demo_logs"))
    hooks.add_job_kind(JobKind(kind="demo_cleanup", image="worker", memory_bytes={100 * MB}, log_group="demo_logs",
                               action="clean_up"))
    hooks.add_route("POST", "/hosts/{{host}}", hosts)
    hooks.add_route("PUT", "/hosts/web2", hosts_put, action="clean_up")
    hooks.add_route("GET", "/hosts/{{host}}", hosts)
    hooks.add_route("GET", "/hosts/all", fixed)
    hooks.add_route("GET", "/broken", broken)
    hooks.add_route("GET", "/wrong", wrong)
    hooks.add_route("DELETE", "/empty", empty)
'''
TAKES_A_CORE_GROUP = 'def register(hooks):\n    hooks.add_log_group("recon")\n'
TAKES_ITS_GROUP = 'def register(hooks):\n    hooks.add_log_group("demo_logs")\n'


@pytest.fixture(scope="module", autouse=True)
def plugins(tmp_path_factory):
    root = tmp_path_factory.mktemp("core-plugins")
    write_record(root, add_example(root), add_plugin(root, "demo", {"python/orchestrator/__init__.py": JOBS}, alwaysAvailable=["clean_up"],
                                                  services={"orchestrator": "python/orchestrator"}),
                 add_service(root, "group-thief", "orchestrator", TAKES_A_CORE_GROUP),
                 add_service(root, "second", "orchestrator", TAKES_ITS_GROUP))
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("REDAMON_CORE_PLUGINS_DIR", str(root))
        yield


class Container:
    def __init__(self, name, labels=None, status="running"):
        self.id, self.name, self.labels, self.status = f"id-{name}", name, dict(labels or {}), status
        self.exit_code, self.verbs = 0, []

    @property
    def attrs(self):
        return {"State": {"ExitCode": self.exit_code, "Status": self.status}}

    def stop(self, timeout=10):
        self.verbs.append(("stop", timeout))
        self.status = "exited"

    def remove(self, force=False, v=False):
        self.verbs.append(("remove", force, v))
        self.status = "removed"


class Docker:
    """The daemon: `run` starts a container, `get` finds it by id or name while it is there."""

    def __init__(self):
        self.there, self.runs, self.images_built, self.error = [], [], {"redamon-core-demo-worker:latest"}, None
        self.containers = SimpleNamespace(get=self._get, run=self._run, list=self._list)
        self.images = SimpleNamespace(get=self._image)
        self.image_labels = {}

    def _get(self, ref):
        if self.error:
            raise self.error
        for c in self.there:
            if ref in (c.id, c.name) and c.status != "removed":
                return c
        raise NotFound("no such container")

    def _run(self, image, **kw):
        self.runs.append({"image": image, **kw})
        container = Container(kw["name"], kw["labels"])
        self.there.append(container)
        return container

    def _list(self, filters=None, **_):
        key, value = filters["label"].split("=", 1)
        return [c for c in self.there if c.labels.get(key) == value and c.status != "removed"]

    def _image(self, tag):
        if tag not in self.images_built:
            raise NotFound("no such image")
        return SimpleNamespace(labels=self.image_labels)


@pytest.fixture
def docker():
    return Docker()


@pytest.fixture
def manager(docker, monkeypatch):
    import container_manager as cm
    import core_plugin_jobs
    from admission_ledger import ReservationLedger
    use_keys(monkeypatch)
    monkeypatch.setenv("NEO4J_PASSWORD", "the-cores")
    with mock.patch.object(cm.docker, "from_env", return_value=docker):
        built = cm.ContainerManager()
    built.ledger = ReservationLedger(mem_reader=lambda: (64 * GB, 60 * GB), pressure_fn=lambda: "none")
    built.plugin_jobs = core_plugin_jobs.PluginJobs(built)
    return built


def _request(project_id="p1", run_id="run-1", **params):
    from core_hooks.orchestrator import JobRequest
    return JobRequest(project_id=project_id, user_id="owner", run_id=run_id, params=params)


def _start(manager, request=None, **kw):
    options = {"webapp_api_url": "http://localhost:3000", "job_credential": "cred", "actor_user_id": "actor",
               "actor_max_concurrent": None, **kw}
    return asyncio.run(manager.plugin_jobs.start("demo", "demo_job", request or _request(), **options))


def _status(manager):
    return asyncio.run(manager.plugin_jobs.status("demo", "demo_job", "p1"))


# Starting

def test_a_job_starts_the_way_a_core_scan_does(manager, docker):
    state = _start(manager, _request(depth=3))
    assert (state.status, state.container_id, state.actor_user_id) == ("running", f"id-{NAME}", "actor")
    run = docker.runs[0]
    assert run["image"] == "redamon-core-demo-worker:latest" and run["command"] == ["run", "--fast"]
    assert run["labels"] == {"redamon.project_id": "p1", "redamon.run_id": "run-1", "redamon.run_kind": KIND}
    assert run["mem_limit"] >= 700 * MB and run["pids_limit"] and run["nano_cpus"]
    assert run["log_config"].type == "json-file" and run["detach"] is True


def test_the_plugin_cannot_replace_what_the_core_sets(manager, docker):
    _start(manager, _request(depth=3))
    env = docker.runs[0]["environment"]
    assert env["DEPTH"] == "3"
    assert (env["PROJECT_ID"], env["USER_ID"], env["RUN_ID"]) == ("p1", "owner", "run-1")
    assert env["SCANNER_API_KEY"] == "orchestrator-test-scanner-key" and env["REDAMON_JOB_CREDENTIAL"] == "cred"
    assert env["NEO4J_PASSWORD"] == "the-cores"
    assert "INTERNAL_API_KEY" not in env


def test_only_a_job_that_asks_gets_the_graphs_password(manager, docker):
    asyncio.run(manager.plugin_jobs.start("demo", "demo_other", _request(), webapp_api_url="u", job_credential=None,
                                          actor_user_id="actor", actor_max_concurrent=None))
    assert not [k for k in docker.runs[0]["environment"] if k.startswith("NEO4J")]


def test_a_second_start_is_refused_while_the_first_runs(manager, docker):
    _start(manager)
    with pytest.raises(ValueError, match="already running"):
        _start(manager, _request(run_id="run-2"))
    assert len(docker.runs) == 1


def test_two_starts_at_once_give_one_container(manager, docker):
    async def both():
        options = dict(webapp_api_url="u", job_credential=None, actor_user_id="a", actor_max_concurrent=None)
        return await asyncio.gather(*(manager.plugin_jobs.start("demo", "demo_job", _request(run_id=f"run-{n}"), **options)
                                      for n in range(2)), return_exceptions=True)
    answers = asyncio.run(both())
    assert len(docker.runs) == 1 and [type(a).__name__ for a in answers].count("ValueError") == 1


def test_an_unbuilt_image_is_said_before_anything_is_reserved(manager, docker):
    docker.images_built.clear()
    with pytest.raises(ValueError, match="image is not built"):
        _start(manager)
    assert manager.ledger.committed_bytes() == 0 and _status(manager).status == "idle"


def test_a_job_that_does_not_fit_is_refused_and_can_be_asked_again(manager, docker):
    from admission_ledger import AdmissionError
    manager.ledger._mem_reader = lambda: (GB, 50 * MB)
    with pytest.raises(AdmissionError):
        _start(manager)
    assert docker.runs == [] and _status(manager).status == "idle"
    manager.ledger._mem_reader = lambda: (64 * GB, 60 * GB)
    assert _start(manager).status == "running"


def test_a_bad_environment_starts_nothing_and_frees_its_memory(manager, docker):
    state = _start(manager, _request(bad=True))
    assert state.status == "error" and "environment" in state.error and docker.runs == []
    manager.reconcile_reservations()
    assert manager.ledger.committed_bytes() == 0


# Counting, ending, stopping

def test_its_memory_is_held_while_it_runs_and_freed_after(manager, docker):
    _start(manager)
    manager.reconcile_reservations()
    assert manager.ledger.committed_bytes() == 700 * MB
    assert manager.active_scan_projects() == {"p1"}
    docker.there[0].status = "exited"
    asyncio.run(manager.refresh_all_scan_states())
    manager.reconcile_reservations()
    assert manager.ledger.committed_bytes() == 0 and manager.active_scan_projects() == set()
    assert docker.there[0].verbs == [("remove", False, True)]
    assert _status(manager).status == "completed"


def test_a_failed_job_says_why(manager, docker):
    _start(manager)
    docker.there[0].status, docker.there[0].exit_code = "exited", 3
    state = _status(manager)
    assert state.status == "error" and "3" in state.error
    assert _start(manager).status == "running", "a finished job can be started again"


def test_a_docker_that_does_not_answer_is_not_the_jobs_end(manager, docker):
    _start(manager)
    docker.error = APIError("timeout")
    assert _status(manager).status == "running"
    manager.reconcile_reservations()
    assert manager.ledger.committed_bytes() == 700 * MB


def test_a_stop_marks_saves_and_removes(manager, docker, monkeypatch):
    import container_manager as cm
    _start(manager)
    order = []
    monkeypatch.setattr(cm, "_mark_stopping", lambda c: order.append(("mark", c.status)))
    monkeypatch.setattr(cm, "_discard", lambda c, force=False: order.append(("discard", c.status)))
    state = asyncio.run(manager.plugin_jobs.stop("demo", "demo_job", "p1"))
    assert state.status == "idle" and order == [("mark", "running"), ("discard", "exited")]


def test_a_failed_stop_keeps_the_job_counted_and_stoppable(manager, docker, monkeypatch):
    _start(manager)
    monkeypatch.setattr(docker.there[0], "stop", mock.Mock(side_effect=APIError("busy")))
    state = asyncio.run(manager.plugin_jobs.stop("demo", "demo_job", "p1"))
    assert state.status == "running" and "Failed to stop" in state.error
    assert manager.active_scan_projects() == {"p1"}
    monkeypatch.undo()
    assert asyncio.run(manager.plugin_jobs.stop("demo", "demo_job", "p1")).status == "idle"


def test_a_shutdown_stops_the_jobs(manager, docker):
    _start(manager)
    asyncio.run(manager.cleanup())
    assert docker.there[0].verbs[0] == ("stop", 5) and docker.there[0].status == "removed"


def test_a_running_job_is_listed_with_the_scans(client):
    assert client.get("/system/active-scans").json() == {"scans": []}
    started = client.post(START, json=_body()).json()
    [scan] = client.get("/system/active-scans").json()["scans"]
    assert (scan["kind"], scan["project_id"], scan["run_id"], scan["status"], scan["actor_user_id"]) == (
        KIND, "p1", started["run_id"], "running", "helper")


def test_a_project_delete_stops_its_jobs_and_no_other_projects(client, manager, docker, monkeypatch):
    client.post(START, json=_body())
    client.post(START.replace("p1", "p2"), json=_body(job_credential=job_credential("p2", "u1")))
    assert client.post("/core-plugin-jobs/p1/stop-all", key="wrong").status_code == 401
    assert client.post("/core-plugin-jobs/p1/stop-all").json() == {"still_running": 0}
    assert [s["project_id"] for s in client.get("/system/active-scans").json()["scans"]] == ["p2"]
    monkeypatch.setattr(Container, "stop", lambda self, timeout: (_ for _ in ()).throw(RuntimeError("no answer")))
    assert client.post("/core-plugin-jobs/p2/stop-all").json() == {"still_running": 1}


# After a restart

def _left_running(**labels):
    return Container(NAME, {"redamon.project_id": "p1", "redamon.run_id": "old", "redamon.run_kind": KIND, **labels})


def test_a_job_that_outlived_a_restart_is_taken_back(manager, docker):
    docker.there.append(_left_running())
    asyncio.run(manager.plugin_jobs.adopt())
    manager.reconcile_reservations()
    assert manager.ledger.committed_bytes() == 700 * MB and _status(manager).run_id == "old"
    with pytest.raises(ValueError, match="already running"):
        _start(manager)


@pytest.mark.parametrize("container", [
    Container("someone-elses", {"redamon.project_id": "p1", "redamon.run_kind": KIND}),
    _left_running(**{"redamon.broker-owned": "1"}),
], ids=["another name", "made through the broker"])
def test_a_forged_label_is_not_a_job(manager, docker, container):
    docker.there.append(container)
    asyncio.run(manager.plugin_jobs.adopt())
    assert manager.ledger.committed_bytes() == 0 and manager.active_scan_projects() == set()


# The log group

def test_its_group_and_kinds_join_the_log_archive(manager):
    from log_archive import archiver, layout, policy
    assert layout.valid_group("demo_logs") and "demo_logs" in layout.SCAN_GROUPS
    assert archiver.KIND_GROUPS[KIND] == "demo_logs"
    assert NAME.startswith(archiver.KIND_PREFIXES[KIND])
    # It has no logging columns, so the project's answer names no policy for it.
    assert policy.parse_project({"logReconEnabled": False})["demo_logs"] == policy.DEFAULT_GROUP_POLICY
    assert policy.parse_project({"exists": False})["demo_logs"] == policy.DEFAULT_GROUP_POLICY


def test_a_plugin_that_takes_a_group_in_use_is_left_out():
    import core_plugin_jobs
    status = core_plugin_jobs.status()
    assert {r["id"]: r["reason"] for r in status["refused"]} == {
        "group-thief": "collision:recon", "second": "collision:demo_logs"}
    assert set(status["plugins"]) == {EXAMPLE_ID, "demo"}


# HTTP

class Client:
    """Requests to the app itself: this image has no HTTP test client."""

    def __init__(self, app, key):
        self.app, self.key = app, key

    def request(self, method, url, json_body=None, content=None, key=None):
        path, _, query = url.partition("?")
        body = json.dumps(json_body).encode() if json_body is not None else content or b""
        sent = []

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)

        headers = [(b"x-orchestrator-key", (key or self.key).encode()), (b"content-type", b"application/json")]
        asyncio.run(self.app({
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
            "path": path, "raw_path": path.encode(), "query_string": query.encode(), "root_path": "",
            "headers": headers, "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 8010)}, receive, send))
        text = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body").decode()
        return SimpleNamespace(status_code=sent[0]["status"], text=text, json=lambda: json.loads(text))

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, json=None, **kw):
        return self.request("POST", url, json_body=json, **kw)


@pytest.fixture
def client(manager, monkeypatch):
    import api
    import core_plugin_jobs
    monkeypatch.setattr(api, "container_manager", manager)
    monkeypatch.setattr(api, "ORCHESTRATOR_API_KEY", KEY)
    monkeypatch.setattr(api, "_fetch_project_for_preflight", lambda pid, **k: dict(PROJECT))
    asked.clear()
    monkeypatch.setattr(core_plugin_jobs, "new_work_refusal", lambda *a: asked.append(a))
    return Client(api.app, KEY)


asked = []
LOCKED = "Access to Demo has ended. Your administrator can restore it."


@pytest.fixture
def locked(client, monkeypatch):
    """What the webapp answers for a plugin whose access has ended, through the real question."""
    import core_plugin_jobs
    from core_hooks._runtime import access
    monkeypatch.setattr(access, "ask", lambda *_, plugin, action: asked.append(action) or {"allowed": False, "error": LOCKED})
    monkeypatch.setattr(core_plugin_jobs, "new_work_refusal", access.new_work_refusal)


PROJECT = {"targetDomain": "example.com"}
START = "/core-plugins/demo/jobs/demo_job/p1/start"


def _body(**kw):
    return {"user_id": "u1", "actor_user_id": "helper", "job_credential": job_credential("p1", "u1"), **kw}


def test_every_route_needs_the_orchestrators_key(client, docker):
    for method, path in (("GET", "/core-hooks/status"), ("POST", START), ("GET", "/core-plugins/demo/hosts/a"),
                         ("GET", START.replace("start", "status")), ("POST", START.replace("start", "stop"))):
        assert client.request(method, path, key="wrong").status_code == 401, path
    assert docker.runs == []


def test_the_status_names_what_loaded_and_the_recon_images_record(client, docker, manager):
    answer = client.get("/core-hooks/status").json()
    assert answer["plugins"] == {EXAMPLE_ID: "a" * 64, "demo": "a" * 64} and answer["reconImageRecord"] is None
    docker.images_built.add(manager.recon_image)
    assert client.get("/core-hooks/status").json()["reconImageRecord"] is None
    docker.image_labels = {"org.redamon.core-record": "b" * 64}
    assert client.get("/core-hooks/status").json()["reconImageRecord"] == "b" * 64


def test_a_start_a_status_and_a_stop(client, docker):
    started = client.post(START, json=_body(params={"depth": 9})).json()
    assert started["status"] == "running" and started["actor_user_id"] == "helper"
    env = docker.runs[0]["environment"]
    assert (env["DEPTH"], env["USER_ID"], env["RUN_ID"]) == ("9", "u1", started["run_id"])
    assert client.get(START.replace("start", "status")).json()["status"] == "running"
    assert client.post(START, json=_body()).status_code == 409
    assert client.post(START.replace("start", "stop")).json()["status"] == "idle"


@pytest.mark.parametrize("project,body,code", [
    ({"targetDomain": "whitehouse.gov"}, {}, 403),
    ({**PROJECT, "roeTimeWindowEnabled": True, "roeEnabled": True, "roeClientName": "c", "roeTimeWindowDays": []}, {}, 403),
    (PROJECT, {"job_credential": None}, 403),
    (PROJECT, {"job_credential": job_credential("p2", "u1")}, 403),
    (PROJECT, {"user_id": "u2"}, 403),
], ids=["hard guardrail", "outside the RoE window", "no credential", "another project's", "another owner"])
def test_a_start_passes_the_cores_own_checks(client, docker, monkeypatch, project, body, code):
    import api
    monkeypatch.setattr(api, "_fetch_project_for_preflight", lambda pid, **k: dict(project))
    assert client.post(START, json=_body(**body)).status_code == code
    assert docker.runs == []


def test_a_locked_plugin_starts_nothing_and_stops_and_reads_as_before(client, docker, locked):
    for path in (START, "/core-plugins/demo/hosts/web1"):
        refused = client.post(path, json=_body())
        assert (refused.status_code, refused.json()["detail"]) == (403, LOCKED), path
    assert (docker.runs, asked) == ([], ["change", "change"])
    # Its job kind and its route that the manifest's `alwaysAvailable` names, or that only read or delete.
    assert client.post(START.replace("demo_job", "demo_cleanup"), json=_body()).json()["status"] == "running"
    assert client.request("PUT", "/core-plugins/demo/hosts/web2").status_code == 201
    assert client.get("/core-plugins/demo/hosts/web1").status_code == 201
    assert client.request("DELETE", "/core-plugins/demo/empty").status_code == 204
    assert client.get(START.replace("demo_job", "demo_cleanup").replace("start", "status")).json()["status"] == "running"
    assert client.post(START.replace("demo_job", "demo_cleanup").replace("start", "stop")).json()["status"] == "idle"
    assert asked == ["change", "change"]


def test_the_question_names_the_plugin_what_it_does_and_its_manifests_list(client):
    client.post(START, json=_body())
    client.get("/core-plugins/demo/hosts/all")
    assert asked == [("demo", "change", ["clean_up"]), ("demo", "read", ["clean_up"])]


@pytest.mark.parametrize("path", ["/core-plugins/demo/jobs/no_such/p1/start", "/core-plugins/absent/jobs/demo_job/p1/start"])
def test_an_unknown_job_is_not_found(client, path):
    assert client.post(path, json=_body()).status_code == 404


def test_a_plugins_route(client):
    answer = client.post("/core-plugins/demo/hosts/web1?deep=1", json={"a": 1})
    assert (answer.status_code, answer.json()) == (201, ["web1", {"deep": "1"}, {"a": 1}])
    assert client.get("/core-plugins/demo/hosts/all").json() == {"fixed": True}, "a fixed path wins over a parameter"
    assert client.request("DELETE", "/core-plugins/demo/empty").status_code == 204


@pytest.mark.parametrize("method,path,code", [
    ("GET", "/core-plugins/demo/nothing", 404),
    ("PUT", "/core-plugins/demo/hosts/web1", 404),
    ("GET", "/core-plugins/demo/hosts/web1/more", 404),
    ("GET", "/core-plugins/demo/hosts/", 404),
    ("GET", f"/core-plugins/{EXAMPLE_ID}/hosts/web1", 404),
    ("GET", "/core-plugins/absent/hosts/web1", 404),
    ("GET", "/core-plugins/demo/broken", 500),
    ("GET", "/core-plugins/demo/wrong", 500),
])
def test_a_route_that_is_not_there_or_fails(client, method, path, code):
    answer = client.request(method, path)
    assert answer.status_code == code and "secret detail" not in answer.text


def test_a_body_that_is_not_json_is_refused(client):
    assert client.post("/core-plugins/demo/hosts/web1", content=b"{").status_code == 400
