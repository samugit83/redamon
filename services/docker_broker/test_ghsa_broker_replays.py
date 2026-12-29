"""Replays of the 2026-12 docker-broker advisories, rewritten from the reports."""
import copy
import json
import os

import pytest

import broker
from mock_daemon import Daemon, request_bytes, run_through_broker, status_of
from pinned_images import image

REPO = "/srv/red amon"
ALPINE = image("alpine")


@pytest.fixture(autouse=True)
def policy(monkeypatch):
    monkeypatch.setattr(broker, "REPO_ROOT", REPO)
    monkeypatch.setattr(broker, "ALLOWED_BIND_PREFIXES",
                        broker._DEFAULT_BIND_PREFIXES + broker.repo_bind_prefixes(REPO))
    monkeypatch.setattr(broker, "_daemon_paths", {})
    monkeypatch.delenv("HOSTNAME", raising=False)


def _create(host_config, daemon=None):
    """(status, the create body the daemon received or None, the daemon)."""
    [resp], daemon = run_through_broker(
        [request_bytes("POST", "/v1.52/containers/create", {"Image": ALPINE, "HostConfig": host_config})], daemon)
    got = [json.loads(r["body"]) for r in daemon.received if r["path"].endswith("/containers/create")]
    return status_of(resp), (got[0] if got else None), daemon


def _volumes(daemon):
    """name -> device of the volumes the broker asked the daemon for."""
    made = [json.loads(r["body"]) for r in daemon.received if r["path"] == "/volumes/create"]
    assert all(v["DriverOpts"] == {"type": "none", "o": "bind", "device": v["DriverOpts"]["device"]} for v in made)
    return {v["Name"]: v["DriverOpts"]["device"] for v in made}


# ---------------------------------------------------------------------------
# GHSA-xmw4-7g84-8cjh. The daemon
# follows links in a bind source when the container starts, on the host, so no
# check at the create can hold. It resolves a volume's Subpath inside the volume
# and refuses one that leaves it: what must hold here is that no host folder ever
# reaches the daemon as a bind.
# ---------------------------------------------------------------------------
FORMS = {
    "binds": lambda src, ro: {"Binds": [f"{src}:/m" + (":ro" if ro else "")]},
    "mounts": lambda src, ro: {"Mounts": [{"Type": "bind", "Source": src, "Target": "/m", "ReadOnly": ro,
                                           "BindOptions": {"Propagation": "rshared"}}]},
}


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("source,ro,device,subpath", [
    ("/tmp/redamon/run", False, "/tmp/redamon", "run"),
    ("/tmp/redamon/.gau_1/.gau.toml", True, "/tmp/redamon", ".gau_1/.gau.toml"),
    ("/tmp/redamon/a/../b/", False, "/tmp/redamon", "b"),
    ("/tmp/redamon", False, "/tmp/redamon", None),
    # recon/ is what a recon container can write, so the volume starts there: a link
    # in place of recon/wordlists itself must not lead out either.
    (f"{REPO}/recon/wordlists", True, f"{REPO}/recon", "wordlists"),
    (f"{REPO}/recon/wordlists/jhaddix-all.txt", True, f"{REPO}/recon", "wordlists/jhaddix-all.txt"),
    (f"{REPO}/mcp/nuclei-templates", True, f"{REPO}/mcp/nuclei-templates", None),
    (f"{REPO}/scanners/supply_chain_common", True, f"{REPO}/scanners/supply_chain_common", None),
])
def test_a_host_folder_is_only_ever_mounted_through_a_volume(form, source, ro, device, subpath):
    status, body, daemon = _create(FORMS[form](source, ro))
    assert status == 201
    hc = body["HostConfig"]
    assert not hc.get("Binds"), hc
    [mount] = hc["Mounts"]
    assert _volumes(daemon) == {mount["Source"]: device}
    options = {"NoCopy": True, **({"Subpath": subpath} if subpath else {})}
    assert mount == {"Type": "volume", "Source": mount["Source"], "Target": "/m", "ReadOnly": ro,
                     "VolumeOptions": options}


def test_named_volumes_and_several_mounts_are_kept():
    status, body, daemon = _create({
        "Binds": ["nuclei-templates:/root/nuclei-templates", "/tmp/redamon/a:/a:ro", "/tmp/redamon/b:/b"],
        "Mounts": [{"Type": "volume", "Source": "redamon-osv-db", "Target": "/osv", "ReadOnly": True}]})
    assert status == 201
    hc = body["HostConfig"]
    assert hc["Binds"] == ["nuclei-templates:/root/nuclei-templates"]
    assert [(m["Target"], m["ReadOnly"], m.get("VolumeOptions", {}).get("Subpath")) for m in hc["Mounts"]] == [
        ("/a", True, "a"), ("/b", False, "b"), ("/osv", True, None)]
    assert len(_volumes(daemon)) == 1


@pytest.mark.parametrize("spec", ["/tmp/redamon/x", "/tmp/redamon/x:", "/tmp/redamon/x:/m:ro:z"])
def test_a_bind_the_broker_cannot_split_is_refused(spec):
    assert _create({"Binds": [spec]})[0] == 403


def test_a_client_never_names_the_brokers_volumes():
    name = broker.bind_volume_name("/tmp/redamon")
    assert _create({"Binds": [f"{name}:/m:ro"]})[0] == 403
    assert _create({"Mounts": [{"Type": "volume", "Source": name, "Target": "/m", "ReadOnly": True}]})[0] == 403
    [resp], _ = run_through_broker([request_bytes("POST", "/volumes/create", {"Name": name})])
    assert status_of(resp) == 403


@pytest.mark.parametrize("answer", [
    (500, {"message": "boom"}),
    (201, {"Name": "x", "Driver": "local", "Options": None}),       # a plain volume of that name
    (201, {"Name": "x", "Driver": "local", "Options": {"type": "none", "o": "bind", "device": "/etc"}}),
])
def test_no_container_is_made_without_the_right_volume(answer):
    class Odd(Daemon):
        def _answer(self, method, path, query, body):
            return copy.deepcopy(answer) if path == "/volumes/create" else super()._answer(method, path, query, body)
    status, body, _ = _create({"Binds": ["/tmp/redamon/x:/m"]}, Odd())
    assert (status, body) == (403, None)


def test_the_device_is_the_path_the_daemon_keeps_for_the_folder(monkeypatch):
    """Docker Desktop keeps a shared host folder under another path in its VM."""
    class Desktop(Daemon):
        def _answer(self, method, path, query, body):
            if path == "/containers/me/json":
                return 200, {"Id": "a" * 64, "Mounts": [
                    {"Type": "bind", "Source": "/host_mnt/tmp/redamon", "Destination": "/tmp/redamon"},
                    {"Type": "bind", "Source": "/host_mnt/c/redamon/recon", "Destination": "/repo/recon"}]}
            return super()._answer(method, path, query, body)
    monkeypatch.setenv("HOSTNAME", "me")
    _, _, daemon = _create({"Binds": ["/tmp/redamon/x:/m", f"{REPO}/recon/wordlists/l.txt:/l:ro"]}, Desktop())
    assert sorted(_volumes(daemon).values()) == ["/host_mnt/c/redamon/recon", "/host_mnt/tmp/redamon"]


def test_compose_mounts_every_folder_a_tool_mount_starts_from():
    compose = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docker-compose.yml")
    if not os.path.isfile(compose):
        pytest.skip("docker-compose.yml is not in this checkout")
    text = open(compose, encoding="utf-8").read()
    for _, base in broker._mount_bases()[1:]:
        rel = os.path.relpath(base, REPO)
        assert f"- ./{rel}:{broker.REPO_MOUNTS_AT}/{rel}:ro\n" in text, rel


# ---------------------------------------------------------------------------
# GHSA-6h9c-9pmq-7h4p: NET_ADMIN on the host's network changes the host's own.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("cap", ["NET_ADMIN", "CAP_NET_ADMIN", "net_admin", "Cap_Net_Admin", " NET_ADMIN", "ALL"])
@pytest.mark.parametrize("network", ["host", "none", "bridge"])
def test_net_admin_is_refused(cap, network):
    assert _create({"NetworkMode": network, "CapAdd": [cap]})[0] == 403


@pytest.mark.parametrize("cap", ["NET_RAW", "CAP_NET_RAW"])
def test_net_raw_on_the_host_network_is_kept(cap):
    assert _create({"NetworkMode": "host", "CapAdd": [cap]})[0] == 201
