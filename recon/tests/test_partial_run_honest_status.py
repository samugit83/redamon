"""A partial run reports a root as scanned only when it was.

The field report: a partial TLS grab whose tlsx container was refused at once
(exit 125) noted every target not checked, wrote an empty result, and the run
report still listed every root under "Roots scanned", exit 0. Two fixes:

  - a tool that returns no statuses of its own (most of them) reports its
    roots degraded when the run noted coverage it could not check while the
    tool ran, as run_per_root already did for a per-root tool;
  - a partial tlsx run that got no answer from tlsx at all writes nothing and
    fails its roots, as a partial Naabu, Nmap or Masscan run does.

Graph, tools and settings are fakes. Fixture roots are alpha.test / beta.test.
Run: ./redamon.sh test unit (recon section).
"""
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from recon.helpers import circuit_breaker  # noqa: E402
from recon.partial_recon_modules import helpers, tlsx_scanning  # noqa: E402

ROOTS = ["alpha.test", "beta.test"]
CONFIG = {"domains": ROOTS, "domain": "alpha.test"}


@pytest.fixture(autouse=True)
def _fresh_run():
    circuit_breaker.reset_registry()
    yield
    circuit_breaker.reset_registry()


def _run_tool(monkeypatch, dispatch):
    import recon.partial_recon as pr
    monkeypatch.setattr(pr, "_dispatch", dispatch)
    return pr._run_tool("Tlsx", dict(CONFIG))


# --------------------------------------------------------------------------- _run_tool


def test_a_tool_that_cut_coverage_reports_its_roots_degraded(monkeypatch, capsys):
    def dispatch(tool_id, config):
        circuit_breaker.note_degraded("tlsx", hosts=["203.0.113.5:443"], host_source="tlsx",
                                      reason="tlsx did not run")
    statuses, completed = _run_tool(monkeypatch, dispatch)
    assert statuses == {root: helpers.STATUS_DEGRADED for root in ROOTS}
    assert completed is True
    out = capsys.readouterr().out
    assert "Tlsx completed with degraded coverage" in out
    helpers.print_run_report("Tlsx", statuses, {})
    report = capsys.readouterr().out
    assert "Roots scanned (0): none" in report
    assert "alpha.test: degraded" in report
    # It ran: the job is not a failure, it is a partial answer.
    assert helpers.run_exit_code(statuses) == 0


def test_a_tool_that_cut_nothing_is_ok(monkeypatch):
    statuses, completed = _run_tool(monkeypatch, lambda tool_id, config: None)
    assert statuses == {root: helpers.STATUS_OK for root in ROOTS}
    assert completed is True


def test_a_cut_from_before_the_tool_ran_is_not_its_own(monkeypatch):
    circuit_breaker.note_degraded("shodan", sources=["shodan"], reason="earlier")
    statuses, _ = _run_tool(monkeypatch, lambda tool_id, config: None)
    assert statuses == {root: helpers.STATUS_OK for root in ROOTS}


def test_a_tool_that_reports_its_own_statuses_keeps_them(monkeypatch):
    def dispatch(tool_id, config):
        circuit_breaker.note_degraded("tlsx", hosts=["203.0.113.5:443"], host_source="tlsx")
        return {"alpha.test": helpers.STATUS_OK, "beta.test": "failed: x"}
    statuses, _ = _run_tool(monkeypatch, dispatch)
    assert statuses == {"alpha.test": helpers.STATUS_OK, "beta.test": "failed: x"}


# --------------------------------------------------------------------------- partial tlsx


def _graph_recon(domains, *_a, **_kw):
    return {
        "domain": domains[0], "domains": list(domains),
        "port_scan": {"by_ip": {"10.0.2.1": {"ip": "10.0.2.1", "hostnames": ["api.beta.test"],
                                             "ports": [443], "port_details": []}},
                      "by_host": {}, "ip_to_hostnames": {}, "all_ports": [443],
                      "scan_metadata": {}, "summary": {}},
        "dns": {"domain": {"ips": {"ipv4": [], "ipv6": []}, "has_records": False}, "subdomains": {}},
        "metadata": {"include_root_domain": False},
    }


def _tlsx(monkeypatch, enrichment):
    client = MagicMock()
    client.verify_connection.return_value = True
    client.update_graph_from_tlsx.return_value = {}
    client.__enter__ = MagicMock(return_value=client)
    client.__exit__ = MagicMock(return_value=False)
    fake_graph_db = MagicMock()
    fake_graph_db.Neo4jClient.return_value = client
    monkeypatch.setattr(tlsx_scanning, "_build_port_scan_data_from_graph", MagicMock(side_effect=_graph_recon))
    with patch.dict(sys.modules, {"graph_db": fake_graph_db}), \
         patch("recon.main_recon_modules.tls_scan.run_tlsx_enrichment", side_effect=enrichment):
        outcome = tlsx_scanning.run_tlsx({"_settings": {}, **CONFIG})
    return outcome, client


def test_a_tlsx_that_never_answered_writes_nothing_and_fails(monkeypatch, capsys):
    def refused(rd, settings=None):
        rd.setdefault("metadata", {}).setdefault("phase_errors", {})["tlsx"] = \
            "tlsx exited 125: docker: Error response from daemon: denied by docker-broker"
        return rd
    outcome, client = _tlsx(monkeypatch, refused)
    assert outcome == {root: "failed: tlsx exited 125: docker: Error response from daemon: denied by docker-broker"
                       for root in ROOTS}
    client.update_graph_from_tlsx.assert_not_called()
    assert "tlsx produced no result: nothing written" in capsys.readouterr().out
    assert helpers.run_exit_code(outcome) == 1


def test_a_long_failure_is_cut_in_the_report(monkeypatch):
    def refused(rd, settings=None):
        rd.setdefault("metadata", {}).setdefault("phase_errors", {})["tlsx"] = "x" * 500
        return rd
    outcome, _ = _tlsx(monkeypatch, refused)
    assert all(len(status) == len("failed: ") + 120 for status in outcome.values())


def test_a_tlsx_that_answered_still_writes(monkeypatch):
    outcome, client = _tlsx(monkeypatch, lambda rd, settings=None: rd)
    assert outcome is None
    client.update_graph_from_tlsx.assert_called_once()
