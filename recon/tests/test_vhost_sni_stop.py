"""VHost/SNI after a stop: the loop ends, every IP left keeps its findings, one line.

The field log: after a stop, the per-IP loop went on through every remaining
IP, each refused at once and each printing its own "probing failed" line. Now
the first IP after the stop ends the loop, every IP not probed is noted not
checked (so the prune keeps its earlier findings), and the run says so once.

Only I/O is mocked: the curl wrapper, the curl availability probe, the stop flag.
Documentation addresses (RFC 5737) only.
"""
from __future__ import annotations

from unittest import mock

from recon.helpers import circuit_breaker as cb
from recon.main_recon_modules import vhost_sni_enum as v

IPS = ("192.0.2.40", "192.0.2.41", "192.0.2.42")
PAGE = {"status": 200, "size": 100, "body_hash": "live", "canon_hash": "live", "title": None}
SETTINGS = {
    "VHOST_SNI_ENABLED": True,
    "VHOST_SNI_USE_DEFAULT_WORDLIST": False,
    "VHOST_SNI_USE_GRAPH_CANDIDATES": False,
    "VHOST_SNI_INJECT_DISCOVERED": False,
    "VHOST_SNI_CUSTOM_WORDLIST": "admin\nwiki",
    "VHOST_SNI_CONCURRENCY": 1,
}


def _combined():
    return {
        "domain": "example.com",
        "port_scan": {"by_host": {ip: {"ip": ip, "ports": [
            {"port": 443, "scheme": "https"}, {"port": 8443, "scheme": "https"}]} for ip in IPS}},
    }


def _run(stop_after: int | None):
    """Run the enrichment; the stop flag goes up once ``stop_after`` IPs were probed."""
    real = v._probe_single_ip
    probed = []

    def probe(**kwargs):
        probed.append(kwargs["ip"])
        return real(**kwargs)

    def stop_requested():
        return stop_after is not None and len(probed) >= stop_after

    cb.reset_registry()
    with mock.patch.object(v, "_is_curl_available", return_value=True), \
            mock.patch.object(v, "_curl_probe", side_effect=lambda *a, **k: dict(PAGE)), \
            mock.patch.object(v, "_probe_single_ip", side_effect=probe), \
            mock.patch("recon.helpers.shutdown.stop_requested", side_effect=stop_requested):
        out = v.run_vhost_sni_enrichment(_combined(), dict(SETTINGS))
    return out["vhost_sni"], probed


def test_a_stop_ends_the_loop_and_keeps_every_ip_left(capsys):
    payload, probed = _run(stop_after=1)
    out = capsys.readouterr().out
    assert len(probed) == 1
    left = [ip for ip in IPS if ip not in probed]
    assert out.count("[!][VhostSni] Run stopping: 2 IP(s) not probed -- their previous findings are kept") == 1
    assert "probing failed" not in out
    for ip in left:
        assert f"{ip}:443" in payload["unchecked_ports"]
        assert f"{ip}:8443" in payload["unchecked_ports"]
        assert ip in cb.coverage_report().keep_hostnames("vhost_sni_enum")
        assert ip not in payload["by_ip"]
    assert probed[0] not in cb.coverage_report().keep_hostnames("vhost_sni_enum")


def test_a_stop_before_the_first_ip_probes_none(capsys):
    payload, probed = _run(stop_after=0)
    assert probed == []
    assert "Run stopping: 3 IP(s) not probed" in capsys.readouterr().out
    assert sorted(payload["unchecked_ports"]) == sorted(f"{ip}:{p}" for ip in IPS for p in (443, 8443))


def test_without_a_stop_every_ip_is_probed(capsys):
    payload, probed = _run(stop_after=None)
    assert sorted(probed) == sorted(IPS)
    assert "Run stopping" not in capsys.readouterr().out
    assert not payload.get("unchecked_ports")
