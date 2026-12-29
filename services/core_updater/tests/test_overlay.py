"""What a plugin's compose file may say. Every refusal here is a way to the host if it is missing."""
import json
import os
import shutil

import pytest
import yaml

from core_updater import overlay
from core_updater.docker import Docker
from core_updater.errors import Refused

ID = "example"
PINNED = "docker.io/library/redis@sha256:" + "a" * 64
OWN = "redamon-core-example-scanner:latest"
MANIFEST = {
    "id": ID, "images": ["images/scanner"], "owns": {"volumes": ["example-data"]},
    "capabilities": [{"service": "example-scanner", "capability": "NET_RAW", "reason": "raw sockets"}],
}

needs_compose = pytest.mark.skipif(shutil.which("docker") is None, reason="needs the docker command line")


@pytest.fixture
def folder(tmp_path):
    path = tmp_path / ID
    (path / "config").mkdir(parents=True)
    return path


def compose(service=None, **top):
    return {"services": {"example-scanner": {"image": OWN, **(service or {})}}, "volumes": {"example-data": {}}, **top}


def build(data, folder, manifest=MANIFEST, taken=frozenset()):
    """With the real `docker compose config`: what it makes of a file is what has to be checked."""
    docker = Docker(folder.parent, {**os.environ, "EXAMPLE_TOKEN": "the value"})
    raw = data if isinstance(data, bytes) else yaml.safe_dump(data).encode()
    return overlay.build(raw, manifest, folder, docker.normalize, taken)


@needs_compose
def test_what_a_plugin_may_have(folder):
    got = build(compose({
        "environment": {"TOKEN": "${EXAMPLE_TOKEN}"}, "command": ["sh", "-c", "echo $$HOME"], "cap_add": ["CAP_NET_RAW"],
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "read_only": True, "restart": "unless-stopped",
        "volumes": ["example-data:/data", "./config:/config", {"type": "tmpfs", "target": "/scratch"}],
        "healthcheck": {"test": ["CMD", "true"]}, "expose": ["8080"], "tmpfs": ["/tmp"], "labels": {"a": "b"},
        "logging": {"driver": "local", "options": {"max-size": "10m", "max-file": "3"}},
    }), folder)
    service = got["services"]["example-scanner"]
    assert service["labels"] == {overlay.LABEL: ID}
    assert got["volumes"] == {"example-data": {"labels": {overlay.LABEL: ID}}}
    # On a network of its own: the project's default one holds services of RedAmon too.
    assert service["networks"] == ["core-example"]
    assert got["networks"] == {"core-example": {"labels": {overlay.LABEL: ID}}}
    # A variable is compose's to resolve when the service starts. Its value is never written down.
    assert "the value" not in json.dumps(got) and service["environment"]["TOKEN"] == "${EXAMPLE_TOKEN}"
    assert service["command"] == ["sh", "-c", "echo $$HOME"]
    by_type = {m["type"]: m for m in service["volumes"]}
    assert by_type["bind"] == {"type": "bind", "target": "/config", "source": "./core-plugins/example/config",
                               "read_only": True, "bind": {"create_host_path": False}}
    assert by_type["volume"]["source"] == "example-data" and by_type["tmpfs"]["target"] == "/scratch"


@needs_compose
def test_a_variable_that_is_not_set_stops_no_command(folder, tmp_path):
    out = tmp_path / "example.json"
    values = ["$$", "$NOT_SET", "${NOT_SET}", "${NOT_SET:-a b}", "${NOT_SET-}", "${NOT_SET:+x}", "$$(date) $${A:?x}"]
    out.write_text(json.dumps(build(compose({"command": values}), folder)))
    Docker(tmp_path, dict(os.environ)).check_files([str(out)])


@needs_compose
def test_the_file_written_is_one_compose_reads(folder, tmp_path):
    out = tmp_path / "example.json"
    out.write_text(json.dumps(build(compose({"volumes": ["./config:/config"]}), folder)))
    docker = Docker(tmp_path, dict(os.environ))
    shown = docker._run("docker", "compose", "-f", str(out), "--project-directory", str(tmp_path), "-p", "redamon",
                        "config", "--format", "json")
    mount = json.loads(shown.stdout)["services"]["example-scanner"]["volumes"][0]
    assert mount["source"] == str(tmp_path / "core-plugins/example/config") and mount["read_only"] is True


@needs_compose
@pytest.mark.parametrize("service", [
    {"privileged": True}, {"network_mode": "host"}, {"pid": "host"}, {"ipc": "host"}, {"userns_mode": "host"},
    {"uts": "host"}, {"cgroup": "host"}, {"cgroup_parent": "/"}, {"devices": ["/dev/kvm"]}, {"ports": ["80:80"]},
    {"device_cgroup_rules": ["c *:* rwm"]}, {"env_file": ["../../.env"]}, {"extends": {"file": "/etc/x.yml", "service": "a"}},
    {"volumes_from": ["container:redamon-webapp"]}, {"container_name": "redamon-webapp"}, {"build": "."},
    {"configs": ["x"]}, {"secrets": ["x"]}, {"credential_spec": {"file": "x"}}, {"links": ["agent"]}, {"runtime": "runc"},
    {"group_add": ["999"]}, {"sysctls": {"a": "1"}}, {"extra_hosts": ["a:1.2.3.4"]}, {"profiles": ["x"]}, {"gpus": "all"},
    {"deploy": {}}, {"develop": {}}, {"provider": {"type": "x"}}, {"post_start": [{"command": "x"}]}, {"x-any": 1},
    {"use_api_socket": True}, {"external_links": ["a"]}, {"mac_address": "00:00:00:00:00:00"}, {"hostname": "agent"},
    {"image": "redis:7"}, {"image": "redamon-agent:latest"}, {"image": "redamon-core-other-x:latest"},
    {"image": "redis:$TAG@sha256:" + "a" * 64}, {"image": None},
    {"cap_add": ["SYS_ADMIN"]}, {"cap_add": ["ALL"]}, {"cap_add": ["NET_ADMIN", "NET_RAW"]},
    {"security_opt": ["seccomp=unconfined"]}, {"security_opt": ["apparmor:unconfined"]},
    {"networks": ["redamon"]}, {"networks": ["pentest-net"]}, {"depends_on": ["postgres"]},
    {"volumes": ["/:/host"]}, {"volumes": ["/var/run/docker.sock:/s"]}, {"volumes": ["../other:/o"]},
    {"volumes": ["./config/../../other:/o"]}, {"volumes": ["~:/home"]}, {"volumes": ["redamon_postgres:/p"]},
    {"volumes": ["${HOME}:/home"]}, {"volumes": ["/anonymous"]}, {"working_dir": "$HOME"}, {"user": "${UID}"},
    {"volumes": ["./gone:/config"]}, {"volumes": ["./config/gone.json:/c.json"]},
    {"environment": {"A": "${A:?set it in .env}"}}, {"environment": {"A": "${A?}"}}, {"environment": ["A=${"]},
    {"command": ["sh", "-c", "echo ${A%x}"]}, {"command": "echo $(date)"}, {"entrypoint": ["$1"]},
    {"healthcheck": {"test": ["CMD-SHELL", "a ${A:-${B:?no}}"]}},
    {"logging": {"driver": "syslog", "options": {"syslog-address": "tcp://127.0.0.1:1"}}},
    {"logging": {"driver": "splunk"}}, {"logging": {"driver": "gelf"}}, {"logging": {"driver": "none"}},
    {"logging": {"options": {"labels": "a"}}}, {"logging": {"driver": "json-file", "options": {"max-size": "$A"}}},
    {"volumes": [{"type": "npipe", "source": "a", "target": "/b"}]},
    {"volumes": [{"type": "image", "source": "redis", "target": "/b"}]},
    {"volumes": [{"type": "cluster", "source": "a", "target": "/b"}]},
    {"volumes": [{"type": "volume", "source": "example-data", "target": "/b", "consistency": "cached"}]},
], ids=lambda s: json.dumps(s)[:60])
def test_what_a_service_may_not(folder, service):
    with pytest.raises(Refused):
        build(compose(service), folder)


@needs_compose
@pytest.mark.parametrize("top", [
    {"networks": {"default": {"external": True, "name": "redamon"}}}, {"networks": {"redamon": {"external": True}}},
    {"include": ["/etc/x.yml"]}, {"secrets": {"a": {"file": "/etc/shadow"}}}, {"configs": {"a": {"file": "/etc/shadow"}}},
    {"name": "redamon"}, {"x-a": 1}, {"models": {}},
    {"volumes": {"example-data": {"driver_opts": {"type": "none", "o": "bind", "device": "/"}}}},
    {"volumes": {"example-data": {"name": "redamon_postgres_data"}}}, {"volumes": ["example-data"]},
    {"volumes": {"example-data": {"external": True}}}, {"volumes": {"example-data": {"driver": "local"}}},
    {"volumes": {"example-data": {"labels": {"com.docker.compose.project": "redamon"}}}},
    {"volumes": {"example-data": {}, "redamon_postgres_data": {}}}, {"volumes": {}},
], ids=lambda s: json.dumps(s)[:60])
def test_what_the_file_may_not(folder, top):
    with pytest.raises(Refused):
        build(compose(**top), folder)


@needs_compose
@pytest.mark.parametrize("name", ["scanner", "agent", "webapp", "example", "examplescanner", "Example-x"])
def test_a_service_carries_its_plugins_name(folder, name):
    with pytest.raises(Refused):
        build({"services": {name: {"image": PINNED}}, "volumes": {"example-data": {}}}, folder)


@needs_compose
@pytest.mark.parametrize("name", ["example-scanner", "example-data", "core-example"])
def test_a_name_that_is_taken(folder, name):
    """A service, a volume or a network of RedAmon or of another plugin: compose would merge the two."""
    build(compose(), folder, taken={"agent", "example-other"})
    with pytest.raises(Refused, match=f"{name} is a name"):
        build(compose(), folder, taken={"agent", name})


@pytest.mark.parametrize("raw", [
    b"", b"services: [", b"a: b", b"services: {}", b"services: [a]", b"services: {example-a: null}", b"\xff\xfe\x00",
    b"services: !!python/object/apply:os.system [id]", b"a: &a [*a]", b"[" * 5000, b"#" * 65537,
], ids=["empty", "cut", "no services", "none in it", "a list", "no mapping", "not text", "an object", "itself", "deep",
        "too large"])
def test_what_is_no_compose_file(raw):
    with pytest.raises(Refused):
        overlay.parse(raw)
