"""Partial-recon entry for the Injection Point Scan (plan 11.2).

Patches the graph builder, the settings and the Neo4j client; the scan itself runs for
real, with every socket refused: a labels-only run sends nothing, typed URL or not.
"""
from __future__ import annotations

import socket
from unittest.mock import MagicMock, patch

import pytest

import recon.partial_recon_modules.injection_point_scanning as mod

BASE = "http://127.0.0.1:8080"
SETTINGS = {"IP_MODE": True, "TARGET_IPS": ["127.0.0.1"]}


@pytest.fixture(autouse=True)
def _tenant_without_network(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("the labels-only partial run opened a socket")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setenv("USER_ID", "user1")
    monkeypatch.setenv("PROJECT_ID", "proj1")


def graph_data(base=BASE):
    data = mod._empty_recon_data(["ip-targets.proj1"], SETTINGS)
    data["http_probe"]["by_url"][base] = {"url": base, "host": "127.0.0.1", "technologies": []}
    data["resource_enum"]["by_base_url"][base] = {"endpoints": {
        "/settings/webhook": {"methods": ["POST"], "sources": ["openapi", "katana"], "parameters": {
            "query": [], "body": [{"name": "webhook_url", "type": "url", "sample_values": []}]}}}}
    data["resource_enum"]["forms"] = []
    return data


def run(config, data=None, settings=None):
    client = MagicMock()
    client.link_injection_point_user_input.return_value = 1
    neo4j_cls = MagicMock()
    neo4j_cls.return_value.__enter__ = MagicMock(return_value=client)
    neo4j_cls.return_value.__exit__ = MagicMock(return_value=False)
    builder = MagicMock(return_value=data if data is not None else graph_data())
    with patch.dict("sys.modules", {"graph_db": MagicMock(Neo4jClient=neo4j_cls)}), \
            patch.object(mod, "scope_roots", return_value=["ip-targets.proj1"]), \
            patch.object(mod, "partial_settings", return_value=dict(settings or SETTINGS)), \
            patch.object(mod, "_graph_subdomains", return_value=[]), \
            patch.object(mod, "_build_injection_point_data_from_graph", builder):
        mod.run_injection_point_scan_partial(config)
    return client, builder


def written(client):
    recon_data, user_id, project_id = client.update_graph_from_injection_point_scan.call_args[0]
    assert (user_id, project_id) == ("user1", "proj1")
    return recon_data["injection_point_scan"]


def test_graph_fields_are_labelled_with_the_module_switched_on(capsys):
    client, builder = run({"include_graph_targets": True})
    assert builder.called
    result = written(client)
    assert [f["injection_field"] for f in result["findings"]] == ["webhook_url"]
    assert result["fields"][0]["hints"] == ["url_fetch"] and "result" not in result["fields"][0]
    assert not client.create_user_input_node.called
    # No body format is known for that JSON route: said, with what helps.
    out = capsys.readouterr().out
    assert "1 route(s) have body fields and no known body format" in out and "full scan" in out


def test_a_run_never_switches_a_test_on():
    seen = {}

    def scan(recon_data, settings):
        seen.update(settings)
        recon_data["injection_point_scan"] = {}
    with patch("recon.injection_points.scanner.run_injection_point_scan", side_effect=scan):
        run({"include_graph_targets": True})
    assert {k: v for k, v in seen.items() if k.startswith("INJECTION_POINT")} == {"INJECTION_POINT_SCAN_ENABLED": True}


def test_a_typed_url_contributes_its_fields_and_real_values():
    client, builder = run({"include_graph_targets": False,
                           "user_targets": {"urls": [BASE + "/view?image_url=https://cdn.test/a.png&page=2"]}})
    assert not builder.called
    result = written(client)
    assert {(f["path"], f["name"], f["type"]) for f in result["fields"]} == {
        ("/view", "image_url", "url"), ("/view", "page", "integer")}
    data = client.create_user_input_node.call_args.kwargs["user_input_data"]
    assert data["tool_id"] == "InjectionPointScan"
    # PRODUCED what the typed page gave, or the run deletes the node as an orphan.
    ui_id, linked, user_id, project_id = client.link_injection_point_user_input.call_args[0]
    assert (ui_id, user_id, project_id) == (data["id"], "user1", "proj1")
    assert [f["injection_field"] for f in linked] == ["image_url"]


def test_only_the_typed_pages_findings_are_linked():
    client, _ = run({"include_graph_targets": True, "user_targets": {"urls": [BASE + "/view?image_url=https://cdn.test/a.png"]}})
    assert {f["path"] for f in written(client)["findings"]} == {"/settings/webhook", "/view"}
    assert [f["path"] for f in client.link_injection_point_user_input.call_args[0][1]] == ["/view"]


def test_a_url_attached_to_a_base_url_makes_no_user_input():
    client, _ = run({"include_graph_targets": False,
                     "user_targets": {"urls": [BASE + "/view?url=1"], "url_attach_to": BASE}})
    assert client.update_graph_from_injection_point_scan.called and not client.create_user_input_node.called


def test_an_out_of_scope_graph_url_is_dropped():
    client, _ = run({"include_graph_targets": True}, data=graph_data("http://127.0.0.2"))
    assert not client.update_graph_from_injection_point_scan.called


def test_bails_with_no_targets(capsys):
    client, _ = run({"include_graph_targets": False})
    assert not client.update_graph_from_injection_point_scan.called
    assert "No targets available" in capsys.readouterr().out


def test_pages_without_a_field_end_with_what_to_do_next(capsys):
    data = graph_data()
    data["resource_enum"]["by_base_url"][BASE]["endpoints"] = {
        "/shop": {"methods": ["GET"], "sources": ["katana"], "parameters": {"query": [], "body": []}}}
    run({"include_graph_targets": True}, data=data)
    out = capsys.readouterr().out
    assert "None of these pages has an input field" in out and "Resource Enumeration" in out


def test_settings_overrides_apply(capsys):
    client, _ = run({"include_graph_targets": True, "settings_overrides": {"INJECTION_POINT_SCAN_ENABLED": False}})
    assert "injection_point_scan" not in client.update_graph_from_injection_point_scan.call_args[0][0]
    assert "[InjectionPoints] disabled" in capsys.readouterr().out


def test_a_user_input_failure_is_reported_not_raised(capsys):
    client = MagicMock()
    client.create_user_input_node.side_effect = RuntimeError("secret-host.test is down")
    mod._record_user_urls(client, [BASE], ["ip-targets.p"], "u", "p", [])
    out = capsys.readouterr().out
    assert "RuntimeError" in out and "secret-host" not in out


def test_the_partial_entry_is_dispatched():
    from pathlib import Path
    src = (Path(mod.__file__).parents[1] / "partial_recon.py").read_text()
    assert 'elif tool_id == "InjectionPointScan":' in src
    assert "run_injection_point_scan_partial(config)" in src
