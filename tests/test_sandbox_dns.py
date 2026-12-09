"""The resolvers pinned into every Kali sandbox (KALI_SANDBOX_DNS, #264).

Unset, the public pair sandboxes have always had. Behind a VPN that answers DNS
only on its own resolver, the operator names resolvers, or `host` to pin none
so the sandbox follows the Docker daemon's resolver. Docker refuses to start a
container with a malformed resolver, so an entry that is not an IP address must
never reach it. Loaded by path, as tests/test_sandbox_contract.py does, so the
orchestrator's copy is the one under test (the two are byte-identical).
"""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORCH_PATH = os.path.join(ROOT, "recon_orchestrator", "sandbox_contract.py")


def _load():
    spec = importlib.util.spec_from_file_location("_orch_sandbox_contract_dns", ORCH_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


c = _load()


def test_unset_or_blank_is_the_public_pair_sandboxes_always_had():
    assert c.sandbox_dns(None) == ("8.8.8.8", "8.8.4.4")
    assert c.sandbox_dns("") == ("8.8.8.8", "8.8.4.4")
    assert c.sandbox_dns("   ") == ("8.8.8.8", "8.8.4.4")


def test_host_pins_none():
    assert c.sandbox_dns("host") == ()
    assert c.sandbox_dns(" HOST ") == ()


def test_a_list_is_kept_in_order_once():
    assert c.sandbox_dns("192.0.2.53, 192.0.2.54,192.0.2.53") == ("192.0.2.53", "192.0.2.54")
    assert c.sandbox_dns("2001:db8::53") == ("2001:db8::53",)


def test_an_entry_that_is_not_an_ip_address_is_dropped():
    assert c.sandbox_dns("192.0.2.53,ns.example.com,192.0.2.54:53") == ("192.0.2.53",)


def test_a_value_with_no_ip_address_is_the_default():
    assert c.sandbox_dns("ns.example.com") == ("8.8.8.8", "8.8.4.4")


def test_the_module_value_comes_from_the_environment():
    assert c.DNS == c.sandbox_dns(os.environ.get("KALI_SANDBOX_DNS"))
