"""The labels-only scan: what it writes, that it sends nothing, that it never raises."""
from __future__ import annotations

import copy
import json
import socket

import pytest

from recon.helpers import circuit_breaker
from recon.injection_points import collect
from recon.injection_points.scanner import run_injection_point_scan, run_injection_point_scan_isolated

BASE = "https://shop.example"
ON = {"INJECTION_POINT_SCAN_ENABLED": True}


def corpus(**metadata):
    def text(name, value="", kind="text"):
        return {"name": name, "type": kind, "value": value}
    return {
        "subdomains": ["shop.example"], "domain": "shop.example", "metadata": {"filtered_mode": True, **metadata},
        "http_probe": {"by_url": {BASE: {"url": BASE + "/"}}},
        "resource_enum": {
            "by_base_url": {
                BASE: {"endpoints": {
                    "/search": {"methods": ["GET"], "sources": ["katana"], "parameters": {
                        "query": [{"name": "q", "type": "string", "category": "search_params", "sample_values": ["shoes"]}]}},
                    "/old/fetch": {"methods": ["GET"], "sources": ["gau"], "parameters": {
                        "query": [{"name": "image_url", "type": "url", "sample_values": ["https://a.example/i.png"]}]}}}},
                "https://elsewhere.example": {"endpoints": {
                    "/hook": {"methods": ["POST"], "parameters": {"body": [{"name": "webhook_url", "type": "url"}]}}}}},
            "forms": [{"action": BASE + "/settings/webhook", "method": "POST", "found_at": BASE + "/settings",
                       "enctype": "application/x-www-form-urlencoded",
                       "inputs": [text("callback_url"), text("account", "SECRET-HIDDEN", "hidden")]}]}}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("the labels-only scan opened a socket")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def scan(data=None, settings=ON):
    return run_injection_point_scan(data or corpus(), settings)["injection_point_scan"]


def test_off_leaves_no_payload():
    assert "injection_point_scan" not in run_injection_point_scan(corpus(), {})
    assert "injection_point_scan" not in run_injection_point_scan(corpus(), None)


def test_leads_labels_and_formats():
    result = scan()
    assert [(f["injection_field"], f["http_method"], f["path"], f["confidence"]) for f in result["findings"]] == [
        ("image_url", "GET", "/old/fetch", 0.2), ("callback_url", "POST", "/settings/webhook", 0.3)]
    old, hook = result["findings"]
    assert "Seen only in web archives; the page may no longer exist" in old["description"]
    assert hook == {**hook, "severity": "info", "needs_agent_confirmation": True, "injection_class": "ssrf",
                    "injection_proof": "name_only", "injection_subtype": "webhook", "injection_payload": "",
                    "name": 'Possible SSRF in field "callback_url" (POST)', "source": "injection_point_scan"}
    assert {f["name"]: f["hints"] for f in result["fields"]}["q"] == ["query"]
    assert result["endpoints"] == [{"baseurl": BASE, "path": "/settings/webhook", "method": "POST", "body_format": "form",
                                    "changes_state": False}]
    assert (result["summary"]["leads"], result["summary"]["requests_sent"], result["posts"]) == (2, 0, [])


def test_no_result_is_claimed_for_a_field_nobody_tested():
    assert not any({"result", "reason", "tested_at"} & set(f) for f in scan()["fields"])


def test_nothing_out_of_scope_and_no_value_reaches_the_payload():
    text = json.dumps(scan())
    assert "elsewhere.example" not in text and "SECRET-HIDDEN" not in text and "shoes" not in text


def test_an_roe_excluded_host_is_left_out():
    assert scan(settings={**ON, "ROE_ENABLED": True, "ROE_EXCLUDED_HOSTS": ["shop.example"]})["fields"] == []


def test_every_finding_value_is_flat():
    for row in scan()["findings"] + scan()["fields"]:
        for value in row.values():
            assert isinstance(value, (str, int, float, bool)) or all(isinstance(v, str) for v in value)


def test_the_same_corpus_gives_the_same_result():
    one, two = scan(), scan()
    for r in (one, two):
        r["summary"].pop("started_at"), r["summary"].pop("finished_at")
    assert one == two


def test_a_fault_gives_an_empty_payload_and_keeps_last_runs_findings(monkeypatch, capsys):
    circuit_breaker.reset_registry()
    monkeypatch.setattr(collect, "collect", lambda _c: (_ for _ in ()).throw(ValueError("https://shop.example/x")))
    result = scan()
    assert (result["findings"], result["fields"], result["summary"]["error"]) == ([], [], "ValueError")
    assert "injection_point_scan" in circuit_breaker.coverage_report().degraded_sources
    assert "shop.example" not in capsys.readouterr().out


def test_a_failed_crawl_keeps_last_runs_findings():
    circuit_breaker.reset_registry()
    scan(corpus(phase_errors={"resource_enum": "boom"}))
    assert "injection_point_scan" in circuit_breaker.coverage_report().degraded_sources


def test_the_log_holds_counts_only(capsys):
    scan()
    out = capsys.readouterr().out
    assert "[InjectionPoints]" in out and "2 lead(s)" in out
    for word in ("shop.example", "/settings", "callback_url", "image_url"):
        assert word not in out


def test_the_isolated_run_returns_only_its_own_key_and_changes_nothing():
    data = corpus()
    before = copy.deepcopy(data)
    assert set(run_injection_point_scan_isolated(data, ON)) == {"injection_point_scan"}
    assert data == before
