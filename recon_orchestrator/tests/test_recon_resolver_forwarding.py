"""The operator's puredns resolvers reach the recon containers.

compose forwards REDAMON_RECON_RESOLVERS to the orchestrator, which hands it
to a recon container only when set; puredns reads it there
(recon/main_recon_modules/domain_recon.py _operator_resolvers). Mirrors
test_governor_env_forwarding.py: forwarding is set-only, both recon spawn
sites carry it, and compose hands the knob to the orchestrator.
"""
import os
import re
from pathlib import Path
from unittest import mock

import container_manager as cm

REPO = Path(__file__).resolve().parents[2]
COMPOSE = REPO / "docker-compose.yml"


def test_only_a_set_knob_is_forwarded():
    with mock.patch.dict(os.environ, {"REDAMON_RECON_RESOLVERS": "192.0.2.53"}, clear=True):
        assert cm._recon_resolver_overrides() == {"REDAMON_RECON_RESOLVERS": "192.0.2.53"}
    with mock.patch.dict(os.environ, {"REDAMON_RECON_RESOLVERS": "   "}, clear=True):
        assert cm._recon_resolver_overrides() == {}
    with mock.patch.dict(os.environ, {}, clear=True):
        assert cm._recon_resolver_overrides() == {}


def test_both_recon_spawn_sites_forward_it():
    src = Path(cm.__file__).read_text(encoding="utf-8")
    assert src.count("**_recon_resolver_overrides(),") == 2


def test_compose_hands_both_dns_knobs_to_the_orchestrator():
    if not COMPOSE.exists():
        import pytest
        pytest.skip(f"compose file not mounted ({COMPOSE})")
    text = COMPOSE.read_text(encoding="utf-8")
    start = text.index("\n  recon-orchestrator:\n")
    end = re.search(r"\n  [a-z][\w-]*:\n", text[start + 1:]).start() + start + 1
    service = text[start:end]
    assert "REDAMON_RECON_RESOLVERS: ${REDAMON_RECON_RESOLVERS:-}" in service
    assert "KALI_SANDBOX_DNS: ${KALI_SANDBOX_DNS:-}" in service
