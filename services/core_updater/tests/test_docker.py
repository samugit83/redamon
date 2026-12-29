"""The commands the updater gives Docker, read from a stand-in for the docker program."""
import json
import stat

import pytest

from core_updater import docker
from core_updater.docker import Docker
from core_updater.errors import Refused

STAND_IN = """#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
with open(here + "/calls", "a") as f:
    f.write(json.dumps({"args": args, "record": os.environ.get("REDAMON_CORE_RECORD"),
                        "files": os.environ.get("COMPOSE_FILE"), "tool": os.path.basename(sys.argv[0])}) + chr(10))
for wanted, answer in json.load(open(here + "/answers")):
    if all(w in args for w in wanted):
        print(answer.get("out", ""), end="")
        print(answer.get("err", ""), end="", file=sys.stderr)
        sys.exit(answer.get("rc", 0))
"""


@pytest.fixture
def tool(tmp_path):
    (tmp_path / "bin").mkdir()
    for name in ("docker", "bash"):
        path = tmp_path / "bin" / name
        path.write_text(STAND_IN)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "docker-compose.yml").write_text("")

    class Tool:
        docker = Docker(repo, {"PATH": f"{tmp_path / 'bin'}:/usr/local/bin:/usr/bin:/bin", "COMPOSE_PROJECT_NAME": "redamon"})
        root = repo

        def answers(self, *pairs):
            (tmp_path / "bin/answers").write_text(json.dumps(pairs))

        def calls(self):
            return [json.loads(line) for line in (tmp_path / "bin/calls").read_text().splitlines()]
    made = Tool()
    made.answers()
    return made


def test_the_compose_files_are_the_running_webapps(tool):
    for name in ("gpu.yml", "core-plugins/.compose/example.json"):
        (tool.root / name).parent.mkdir(parents=True, exist_ok=True)
        (tool.root / name).write_text("")
    files = ",".join(str(tool.root / n) for n in ("docker-compose.yml", "gpu.yml", "core-plugins/.compose/example.json"))
    tool.answers((["ps"], {"out": "abc\n"}), (["inspect"], {"out": files + "\n"}))
    # Its own overlays are left out: which of them to load is what an operation decides.
    assert tool.docker.compose_files() == [str(tool.root / "docker-compose.yml"), str(tool.root / "gpu.yml")]


def test_a_compose_file_that_cannot_be_read_here_is_not_dropped(tool):
    tool.answers((["ps"], {"out": "abc\n"}), (["inspect"], {"out": "/srv/overlay.yml\n"}))
    with pytest.raises(Refused, match=r"/srv/overlay.yml.*the way this server is started"):
        tool.docker.compose_files()


def test_the_compose_files_when_nothing_runs(tool):
    assert tool.docker.compose_files() == [str(tool.root / "docker-compose.yml")]
    tool.docker.env["REDAMON_COMPOSE_FILES"] = str(tool.root / "docker-compose.yml") + ":"
    assert tool.docker.compose_files() == [str(tool.root / "docker-compose.yml")]


def test_starting_never_builds_and_never_reaches_further(tool):
    tool.docker.up(["a.yml", "b.json"], ["agent", "webapp"], recreate=True)
    assert tool.calls()[-1]["args"] == [
        "compose", "-f", "a.yml", "-f", "b.json", "--project-directory", str(tool.root), "up", "-d", "--no-deps",
        "--no-build", "--force-recreate", "agent", "webapp"]
    tool.docker.up(["a.yml"], ["example-scanner"], recreate=False)
    assert "--force-recreate" not in tool.calls()[-1]["args"]


def test_the_services_are_built_by_redamons_own_script(tool):
    assert tool.docker.build_services(["a.yml", "b.json"], ("agent", "recon"), "f" * 64) is True
    call = tool.calls()[-1]
    assert (call["tool"], call["args"]) == ("bash", [str(docker.BUILD_SCRIPT), "agent", "recon"])
    assert (call["files"], call["record"]) == ("a.yml:b.json", "f" * 64)
    tool.answers((["agent"], {"rc": 1}))
    assert tool.docker.build_services(["a.yml"], ("agent",), "f" * 64) is False


def test_the_plugins_containers_except_the_ones_it_still_has(tool):
    tool.answers((["ps"], {"out": "111 example-old\n222 example-new\n333 \n"}))
    tool.docker.remove_containers("org.redamon.core-plugin=example", {"example-new"})
    listing, removal = tool.calls()[-2:]
    assert "label=org.redamon.core-plugin=example" in listing["args"]
    assert removal["args"] == ["rm", "-f", "-v", "111", "333"]
    tool.answers((["ps"], {"out": "222 example-new\n"}))
    tool.docker.remove_containers("org.redamon.core-plugin=example", {"example-new"})
    assert tool.calls()[-1]["args"][0] == "ps"


@pytest.mark.parametrize("shown,said", [
    ("running 0 healthy", "running"), ("running 0 ", "running"), ("running 0", "running"),
    ("running 0 starting", "starting"), ("running 0 unhealthy", "unhealthy"), ("exited 1 ", "exited"),
    ("exited 137 unhealthy", "exited"), ("exited 0 ", "running"), ("restarting 1 ", "restarting"),
])
def test_a_containers_health(tool, shown, said):
    tool.answers((["inspect"], {"out": shown + "\n"}))
    assert tool.docker.health("abc") == said


def test_the_health_of_no_container(tool):
    assert tool.docker.health("") == "missing"
    tool.answers((["inspect"], {"rc": 1, "err": "No such object"}))
    assert tool.docker.health("abc") == "missing"


def test_the_container_of_a_service(tool):
    tool.answers((["ps", "agent"], {"out": "abc\ndef\n"}), (["ps", "gone"], {"rc": 1, "err": "no such service"}))
    assert [tool.docker.container_of(["a.yml"], s) for s in ("agent", "never-made", "gone")] == ["abc", "", ""]


@pytest.mark.parametrize("tags, removed", [("0", True), ("1", False), ("2", False)])
def test_an_image_that_still_has_a_name_stays(tool, tags, removed):
    tool.answers((["inspect"], {"out": tags + "\n"}))
    tool.docker.remove_untagged("sha256:abc")
    assert (["image", "rm", "sha256:abc"] in [c["args"] for c in tool.calls()]) is removed


def test_a_plugins_image_that_lost_its_name_is_known_by_its_id(tool):
    tool.answers([["image", "ls"], {"out": "aaa redamon-core-x-scanner:latest\nbbb <none>:<none>\nccc registry.example/tool:<none>\n"}])
    assert tool.docker.plugin_images("org.redamon.core-plugin=x") == ["redamon-core-x-scanner:latest", "bbb", "ccc"]


def test_the_daemon_asks_the_registry_for_its_token(tool):
    """This container has no network, and the build client would ask by itself."""
    assert tool.docker.env["BUILDKIT_NO_CLIENT_TOKEN"] == "1"


def test_the_names_that_are_taken(tool):
    tool.answers((["config"], {"out": json.dumps({
        "services": {"agent": {}}, "volumes": {"osv-db": None}, "networks": {"redamon": {}, "default": None}})}))
    assert tool.docker.names(["a.yml"]) == {"agent", "osv-db", "redamon", "default"}


def test_files_that_do_not_load_together(tool):
    tool.docker.check_files(["a.yml", "b.json"])
    assert tool.calls()[-1]["args"][-2:] == ["config", "--quiet"] and "b.json" in tool.calls()[-1]["args"]
    tool.answers((["config"], {"rc": 1, "err": "required variable A is missing a value"}))
    with pytest.raises(Refused, match="variable A is missing"):
        tool.docker.check_files(["a.yml", "b.json"])


def test_a_removed_plugins_networks_and_volumes_are_found_by_their_label(tool):
    listed = ["volume", "ls", "-q", "--filter", "label=org.redamon.core-plugin=x"]
    tool.answers([["network", "ls"], {"out": "n1\n"}], [["volume", "ls"], {"out": "x-data\nx-cache\n"}],
                 [["volume", "rm", "x-data"], {"rc": 1, "err": "volume is in use"}])
    tool.docker.remove_networks("org.redamon.core-plugin=x")
    # What is left is asked for again, not worked out from what went wrong.
    assert tool.docker.remove_volumes("org.redamon.core-plugin=x") == ["x-data", "x-cache"]
    assert [c["args"] for c in tool.calls()] == [
        ["network", "ls", "-q", "--filter", "label=org.redamon.core-plugin=x"], ["network", "rm", "n1"],
        listed, ["volume", "rm", "x-data"], ["volume", "rm", "x-cache"], listed]


def test_what_work_is_running(tool):
    tool.answers((["ps"], {"out": "recon\npartial_recon\nrecon\n\n"}))
    assert tool.docker.running_work() == ["partial_recon", "recon"]


def test_an_image_that_does_not_exist(tool):
    tool.answers((["inspect"], {"rc": 1, "err": "No such image"}))
    assert tool.docker.image_id("x") is None


def test_a_command_that_fails_says_which_and_why(tool):
    tool.answers((["tag"], {"rc": 1, "err": "first line\nno space left on device\n"}))
    with pytest.raises(Refused, match="docker tag a failed: no space left on device"):
        tool.docker.tag("a", "b")


def test_the_image_of_a_service_that_names_none(tool):
    tool.answers((["config"], {"out": json.dumps({
        "name": "redamon", "services": {
            "agent": {"build": {}, "image": "redamon-agent:latest"}, "webapp": {"build": {}}}})}))
    assert tool.docker.service_images(["a.yml"], ("agent", "webapp")) == {
        "agent": "redamon-agent:latest", "webapp": "redamon-webapp"}


def test_a_webapp_in_dev_mode_is_not_built_over_nodes_own_image(tool):
    tool.answers((["config"], {"out": json.dumps({"name": "redamon", "services": {"webapp": {"image": "node:22"}}})}))
    with pytest.raises(Refused, match="up dev"):
        tool.docker.service_images(["a.yml"], ("webapp",))
