"""An IP typed into a single-tool run is scanned, whatever the project's scope.

Attached to no subdomain ("Generic"), a typed IP was filed as the root domain's
address (dns.domain). The scanners read that entry only when the root is a
target, so in an IP-mode project, or one whose scope leaves the root out, the
IP was dropped: Naabu found "No targets", and the run still ended "completed
successfully". With the root in scope the IP was scanned as the root's own
address, and its ports were recorded under the root's name.

The real partial modules, target extractors, output parsers and admission gate
run; the scanner processes and the graph are fakes. Reserved names and RFC 5737
addresses only.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest import mock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from recon.helpers import circuit_breaker  # noqa: E402
from recon.main_recon_modules import masscan_scan, port_scan  # noqa: E402
from recon.partial_recon_modules import helpers, port_scanning  # noqa: E402

ROOT, ROOT_IP = "example.com", "192.0.2.1"
APP, APP_IP = "app.example.com", "192.0.2.20"
TYPED = "192.0.2.50"
TYPED6 = "2001:db8::50"
EXCLUDED = "198.51.100.7"
IP_ROOT = "ip-targets.cmtypedip0000000000001"
TOOLS = ("Naabu", "Masscan")


@pytest.fixture(autouse=True)
def _fresh_run(monkeypatch):
    circuit_breaker.reset_registry()
    helpers.set_run_roe({})
    helpers.set_run_ip_targets({})
    client = mock.MagicMock()
    client.verify_connection.return_value = True
    client.__enter__ = mock.MagicMock(return_value=client)
    client.__exit__ = mock.MagicMock(return_value=False)
    client.update_graph_from_port_scan.return_value = {}
    graph_db = mock.MagicMock()
    graph_db.Neo4jClient.return_value = client
    monkeypatch.setitem(sys.modules, "graph_db", graph_db)
    monkeypatch.setenv("USER_ID", "u1")
    monkeypatch.setenv("PROJECT_ID", "p1")
    yield client
    circuit_breaker.reset_registry()
    helpers.set_run_roe({})
    helpers.set_run_ip_targets({})


def _run(monkeypatch, tmp_path, tool, ips, *, include_root=False, attach_to=None, roe=None, ip_targets=None):
    """One partial port scan. Returns (statuses, what the scanner was handed,
    the port_scan written to the graph, or None)."""
    root = IP_ROOT if ip_targets else ROOT
    settings = {"NAABU_ENABLED": True, "MASSCAN_ENABLED": True, "SUBDOMAIN_LIST": ["."] if include_root else ["app"],
                **(roe or {}), **({"IP_MODE": True, "TARGET_IPS": ip_targets} if ip_targets else {})}
    helpers.set_run_roe(settings)
    helpers.set_run_ip_targets(settings)
    handed = {}

    def graph(*_a, **_k):
        # The root's own address is there even with the root out of scope: it
        # must stay out of the scan.
        subs = {} if ip_targets else {APP: {"ips": {"ipv4": [APP_IP], "ipv6": []}, "has_records": True}}
        recon = {"domain": root, "domains": [root],
                 "dns": {"domain": {"ips": {"ipv4": [] if ip_targets else [ROOT_IP], "ipv6": []},
                                    "has_records": not ip_targets}, "subdomains": subs},
                 "metadata": {"include_root_domain": include_root}}
        if roe:
            recon["metadata"]["roe"] = dict(roe)
        return helpers.ip_mode_recon(recon, settings)

    def naabu(recon_data, output_file=None, settings=None):
        found, names, ip_map = port_scan.extract_targets_from_recon(recon_data, settings)
        handed.update(ips=set(found), names=set(names), ip_map=dict(ip_map))
        out = tmp_path / "naabu.json"
        out.write_text("".join(json.dumps({"ip": ip, "port": 80}) + "\n" for ip in sorted(found)))
        recon_data["port_scan"] = port_scan.parse_naabu_output(str(out), settings, ip_map, ip_mode=bool(ip_targets))
        return recon_data

    def masscan(recon_data, output_file=None, settings=None):
        found, ip_map = masscan_scan.resolve_targets_to_ips(recon_data, settings)
        handed.update(ips=set(found), names=set(), ip_map=dict(ip_map))
        out = tmp_path / "masscan.json"
        out.write_text("".join(json.dumps({"ip": ip, "port": 80, "proto": "tcp", "rec_type": "status",
                                           "data": {"status": "open"}}) + "\n" for ip in sorted(found)))
        recon_data["masscan_scan"] = masscan_scan.parse_masscan_output(str(out), ip_map, settings,
                                                                       ip_mode=bool(ip_targets))
        return recon_data

    monkeypatch.setattr(port_scanning, "_build_recon_data_from_graph", graph)
    monkeypatch.setattr(port_scan, "run_port_scan", naabu)
    monkeypatch.setattr(masscan_scan, "run_masscan_scan", masscan)
    config = {"_settings": settings, "domains": [root], "domain": root, "include_graph_targets": True,
              "user_targets": {"subdomains": [], "ips": ips, "ip_attach_to": attach_to}}
    statuses = getattr(port_scanning, f"run_{tool.lower()}")(config)
    calls = sys.modules["graph_db"].Neo4jClient.return_value.update_graph_from_port_scan.call_args
    return statuses, handed, calls.kwargs["recon_data"]["port_scan"] if calls else None


@pytest.mark.parametrize("tool", TOOLS)
def test_a_typed_ip_is_scanned_when_the_root_is_no_target(monkeypatch, tmp_path, tool):
    statuses, handed, written = _run(monkeypatch, tmp_path, tool, [TYPED])
    assert TYPED in handed["ips"]
    assert written["by_host"][TYPED]["ports"] == [80]
    assert not statuses


@pytest.mark.parametrize("tool", TOOLS)
def test_the_root_and_its_address_stay_out(monkeypatch, tmp_path, tool):
    _, handed, written = _run(monkeypatch, tmp_path, tool, [TYPED])
    assert handed["ips"] == {TYPED, APP_IP}
    assert ROOT not in handed["names"] and ROOT not in written["by_host"]


@pytest.mark.parametrize("tool", TOOLS)
def test_a_typed_ip_is_scanned_in_an_ip_project(monkeypatch, tmp_path, tool):
    _, handed, written = _run(monkeypatch, tmp_path, tool, [TYPED], ip_targets=[TYPED, "192.0.2.51"])
    assert handed["ips"] == {TYPED}
    assert written["by_host"][TYPED]["ports"] == [80]


@pytest.mark.parametrize("tool", TOOLS)
def test_an_ip_project_still_scans_only_its_own_targets(monkeypatch, tmp_path, tool):
    _, handed, _ = _run(monkeypatch, tmp_path, tool, [TYPED, "192.0.2.99"], ip_targets=[TYPED])
    assert handed["ips"] == {TYPED}


@pytest.mark.parametrize("tool", TOOLS)
def test_an_excluded_typed_ip_is_never_scanned(monkeypatch, tmp_path, tool):
    roe = {"ROE_ENABLED": True, "ROE_EXCLUDED_HOSTS": [EXCLUDED]}
    _, handed, _ = _run(monkeypatch, tmp_path, tool, [TYPED, EXCLUDED], roe=roe)
    assert TYPED in handed["ips"] and EXCLUDED not in handed["ips"]


@pytest.mark.parametrize("tool", TOOLS)
def test_every_address_of_a_typed_range_and_an_ipv6_one_are_scanned(monkeypatch, tmp_path, tool):
    _, handed, _ = _run(monkeypatch, tmp_path, tool, ["198.51.100.8/30", TYPED6])
    assert handed["ips"] == {APP_IP, "198.51.100.9", "198.51.100.10", TYPED6}


@pytest.mark.parametrize("tool", TOOLS)
def test_a_typed_ip_is_neither_the_roots_nor_a_hostname(monkeypatch, tmp_path, tool):
    _, handed, written = _run(monkeypatch, tmp_path, tool, [TYPED], include_root=True)
    assert handed["ips"] == {TYPED, APP_IP, ROOT_IP}           # the root is a target here
    assert TYPED not in handed["names"]
    assert written["by_ip"][TYPED]["hostnames"] == []
    # The root keeps its own address's port, not the typed one's.
    assert {d.get("ip") for d in written["by_host"][ROOT]["port_details"]} == {ROOT_IP}


@pytest.mark.parametrize("tool", TOOLS)
def test_an_attached_ip_still_goes_with_its_subdomain(monkeypatch, tmp_path, tool):
    _, handed, written = _run(monkeypatch, tmp_path, tool, [TYPED], attach_to=APP)
    assert handed["ips"] == {TYPED, APP_IP}
    assert handed["ip_map"][TYPED] == [APP]
    assert written["by_ip"][TYPED]["ports"] == [80]


def test_a_naabu_run_that_scanned_nothing_is_a_failure(monkeypatch, capsys, _fresh_run):
    for name in ("is_docker_installed", "is_docker_running"):
        monkeypatch.setattr(port_scan, name, lambda: True)
    monkeypatch.setattr(port_scan, "pull_naabu_docker_image", lambda *_a: True)
    # The gate refuses every address after the module counted it.
    monkeypatch.setattr(port_scan, "extract_targets_from_recon", lambda *_a, **_k: (set(), set(), {}))
    monkeypatch.setattr(port_scanning, "_build_recon_data_from_graph", lambda *_a, **_k: {
        "domain": ROOT, "dns": {"domain": {"ips": {"ipv4": [], "ipv6": []}, "has_records": False},
                                "subdomains": {}}, "metadata": {"include_root_domain": False}})
    statuses = port_scanning.run_naabu({
        "_settings": {"NAABU_ENABLED": True, "SUBDOMAIN_LIST": []}, "domains": [ROOT],
        "user_targets": {"ips": [TYPED]}})
    out = capsys.readouterr().out
    assert statuses == {ROOT: "failed: Naabu produced no result"}
    assert helpers.run_exit_code(statuses) == 1
    assert "completed successfully" not in out
    assert TYPED in circuit_breaker.coverage_report().skipped_hosts
    _fresh_run.update_graph_from_port_scan.assert_not_called()
    _fresh_run.create_user_input_node.assert_not_called()
