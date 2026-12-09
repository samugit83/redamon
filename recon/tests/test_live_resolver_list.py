"""Live-resolver probing for the shared puredns list (VPN-blocking regression).

Behind a VPN that blocks third-party DNS (Mullvad answers only on its own
resolver), the bundled ~12k-resolver download is dead entries, puredns'
separate trusted-resolver validation then rejects every candidate, and the
subdomain filter silently returns nothing. The fix probes a small candidate
set per run (operator knob first, then platform seeds, system resolvers,
public shortlist), rebuilds the shared list from resolvers that answer right
now, and points --resolvers-trusted at the same file.
"""
import os
import sys
from pathlib import Path
from unittest import mock

# Setup path (same convention as test_puredns.py)
PROJECT_ROOT = Path(__file__).parent.parent.parent
RECON_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(RECON_ROOT))

from recon.main_recon_modules import domain_recon as dr


def test_probe_resolver_counts_nxdomain_alive():
    try:
        import dns.resolver
    except ImportError:
        print("SKIP: test_probe_resolver_counts_nxdomain_alive (no dnspython)")
        return

    class FakeResolver:
        def __init__(self, **kwargs):
            pass

        def resolve(self, name, rdtype):
            raise dns.resolver.NXDOMAIN()

    with mock.patch.object(dns.resolver, "Resolver", FakeResolver):
        assert dr._probe_resolver("192.0.2.53") is True
    print("PASS: test_probe_resolver_counts_nxdomain_alive")


def test_probe_resolver_counts_silence_dead():
    try:
        import dns.resolver
    except ImportError:
        print("SKIP: test_probe_resolver_counts_silence_dead (no dnspython)")
        return

    class FakeResolver:
        def __init__(self, **kwargs):
            pass

        def resolve(self, name, rdtype):
            raise OSError("timed out")

    with mock.patch.object(dns.resolver, "Resolver", FakeResolver):
        assert dr._probe_resolver("192.0.2.53") is False
    print("PASS: test_probe_resolver_counts_silence_dead")


def test_live_resolver_list_filters_dead_and_loopback():
    verdicts = {"192.168.65.7": True, "10.64.0.1": True,
                "1.1.1.1": False, "8.8.8.8": True, "9.9.9.9": False}
    # Hermetic: an operator knob set in the ambient environment must not leak in.
    with mock.patch.dict(os.environ, {"REDAMON_RESOLVER_CANDIDATES": ""}), \
            mock.patch.object(dr, "_probe_resolver",
                               side_effect=lambda ip, timeout=2.0: verdicts.get(ip, False)), \
            mock.patch("recon.helpers.system_resolvers.system_resolvers",
                       return_value=["127.0.0.11", "10.255.255.254"]):
        live = dr._live_resolver_list()
    # Loopback/system entries are filtered (default-bridge tool containers have
    # no embedded resolver); dead candidates are dropped; order preserved.
    assert live == ["192.168.65.7", "10.64.0.1", "8.8.8.8"], live
    print("PASS: test_live_resolver_list_filters_dead_and_loopback")


def test_live_resolver_list_honours_operator_knob():
    verdicts = {"192.0.2.53": True}  # 192.0.2.54 is dead -> probe-filtered
    with mock.patch.dict(os.environ,
                         {"REDAMON_RESOLVER_CANDIDATES": "192.0.2.53, 192.0.2.54"}), \
            mock.patch.object(dr, "_probe_resolver",
                               side_effect=lambda ip, timeout=2.0: verdicts.get(ip, False)), \
            mock.patch("recon.helpers.system_resolvers.system_resolvers", return_value=[]):
        live = dr._live_resolver_list()
    # Operator-supplied resolvers are tried first and keep their order.
    assert live == ["192.0.2.53"], live
    print("PASS: test_live_resolver_list_honours_operator_knob")


def test_puredns_command_points_trusted_at_live_list():
    from recon.main_recon_modules.domain_recon import run_puredns_resolve
    from recon.helpers import circuit_breaker as cb

    cb.reset_registry()
    shared = Path("/tmp/redamon")
    shared.mkdir(parents=True, exist_ok=True)
    (shared / "resolvers.txt").write_text("192.168.65.7\n")

    captured_cmd = None

    def capture_run(cmd, **kwargs):
        nonlocal captured_cmd
        captured_cmd = cmd
        return mock.MagicMock(returncode=0, stderr="")

    with mock.patch("recon.main_recon_modules.domain_recon.subprocess.run",
                    side_effect=capture_run), \
            mock.patch.object(dr, "_live_resolver_list", return_value=[]):
        run_puredns_resolve(["a.example.com"], "example.com", {"PUREDNS_ENABLED": True})

    assert captured_cmd is not None, "subprocess.run was not called"
    assert "--resolvers-trusted" in captured_cmd
    idx = captured_cmd.index("--resolvers-trusted")
    assert captured_cmd[idx + 1] == "/data/resolvers.txt"
    assert captured_cmd[captured_cmd.index("-r") + 1] == "/data/resolvers.txt"
    print("PASS: test_puredns_command_points_trusted_at_live_list")

    for f in shared.glob("puredns_*"):
        f.unlink(missing_ok=True)


if __name__ == "__main__":
    test_probe_resolver_counts_nxdomain_alive()
    test_probe_resolver_counts_silence_dead()
    test_live_resolver_list_filters_dead_and_loopback()
    test_live_resolver_list_honours_operator_knob()
    test_puredns_command_points_trusted_at_live_list()
    print("ALL TESTS PASSED")