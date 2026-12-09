"""puredns behind a VPN that answers DNS only on its own resolver (#264).

The bundled public resolver list and puredns' own public trusted resolvers
answer nothing there, and puredns then keeps no subdomain at all. An operator
names the resolvers in REDAMON_RECON_RESOLVERS; unset, puredns runs exactly as
it always has. Nothing is probed over the network, and the shared resolver
list, which every scan reads, is never replaced by one run's choice.
"""
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from recon.helpers import circuit_breaker as cb  # noqa: E402
from recon.main_recon_modules import domain_recon as dr  # noqa: E402

DATA = Path("/tmp/redamon")
SHARED = DATA / "resolvers.txt"


@pytest.fixture
def shared_list():
    cb.reset_registry()
    DATA.mkdir(parents=True, exist_ok=True)
    before = SHARED.read_bytes() if SHARED.exists() else None
    if before is None:
        SHARED.write_text("198.51.100.1\n")
    yield SHARED.read_bytes()
    if before is None:
        SHARED.unlink(missing_ok=True)


def _run(env):
    """Run puredns with a fake docker; return the command and the resolver
    files it named, read while the run was live."""
    seen = {}

    def fake_run(cmd, **kwargs):
        if "resolve" in cmd:
            seen["cmd"] = list(cmd)
            for flag in ("-r", "--resolvers-trusted"):
                if flag in cmd:
                    name = Path(cmd[cmd.index(flag) + 1]).name
                    seen[flag] = (DATA / name).read_text()
        return mock.MagicMock(returncode=0, stdout="", stderr="")

    with mock.patch.dict(os.environ, env, clear=False), \
            mock.patch.object(dr.subprocess, "run", side_effect=fake_run):
        if not env.get("REDAMON_RECON_RESOLVERS"):
            os.environ.pop("REDAMON_RECON_RESOLVERS", None)
        dr.run_puredns_resolve(["a.example.com"], "example.com", {"PUREDNS_ENABLED": True})
    return seen


def test_the_list_keeps_ip_addresses_in_order_once():
    with mock.patch.dict(os.environ, {"REDAMON_RECON_RESOLVERS": " 192.0.2.53, 192.0.2.54,192.0.2.53, 2001:db8::53 "}):
        assert dr._operator_resolvers() == ["192.0.2.53", "192.0.2.54", "2001:db8::53"]


def test_an_entry_that_is_not_an_ip_address_is_dropped():
    with mock.patch.dict(os.environ, {"REDAMON_RECON_RESOLVERS": "192.0.2.53,ns.example.com,--pre=sh,192.0.2.54:53"}):
        assert dr._operator_resolvers() == ["192.0.2.53"]


def test_unset_is_the_command_puredns_always_ran(shared_list):
    seen = _run({})
    cmd = seen["cmd"]
    assert cmd[cmd.index("-r") + 1] == "/data/resolvers.txt"
    assert "--resolvers-trusted" not in cmd


def test_set_names_the_operator_list_for_both_phases(shared_list):
    seen = _run({"REDAMON_RECON_RESOLVERS": "192.0.2.53,192.0.2.54"})
    cmd = seen["cmd"]
    resolvers = cmd[cmd.index("-r") + 1]
    assert resolvers != "/data/resolvers.txt"
    assert cmd[cmd.index("--resolvers-trusted") + 1] == resolvers
    assert seen["-r"] == "192.0.2.53\n192.0.2.54\n"


def test_set_never_touches_the_shared_list_and_leaves_no_file(shared_list):
    seen = _run({"REDAMON_RECON_RESOLVERS": "192.0.2.53"})
    assert SHARED.read_bytes() == shared_list
    assert not (DATA / Path(seen["cmd"][seen["cmd"].index("-r") + 1]).name).exists()


def test_a_value_with_no_ip_address_is_the_same_as_unset(shared_list):
    seen = _run({"REDAMON_RECON_RESOLVERS": "not-an-address"})
    assert seen["cmd"][seen["cmd"].index("-r") + 1] == "/data/resolvers.txt"
    assert "--resolvers-trusted" not in seen["cmd"]


def test_nothing_is_probed_over_the_network():
    src = Path(dr.__file__).read_text(encoding="utf-8")
    assert "_probe_resolver" not in src and "_live_resolver_list" not in src
