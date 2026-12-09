"""The operator's resolver-candidate knob reaches the recon containers.

compose forwards REDAMON_RESOLVER_CANDIDATES to the orchestrator only when
set, and the live-resolver probe that consumes it runs inside the recon
container (recon/main_recon_modules/domain_recon.py). Mirrors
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
    with mock.patch.dict(os.environ, {"REDAMON_RESOLVER_CANDIDATES": "192.0.2.53"}, clear=True):
        assert cm._resolver_candidate_overrides() == {"REDAMON_RESOLVER_CANDIDATES": "192.0.2.53"}
    with mock.patch.dict(os.environ, {"REDAMON_RESOLVER_CANDIDATES": "   "}, clear=True):
        assert cm._resolver_candidate_overrides() == {}
    with mock.patch.dict(os.environ, {}, clear=True):
        assert cm._resolver_candidate_overrides() == {}


def test_both_recon_spawn_sites_forward_it():
    src = Path(cm.__file__).read_text(encoding="utf-8")
    assert src.count("**_resolver_candidate_overrides(),") == 2


def test_compose_hands_the_knob_to_the_orchestrator():
    text = COMPOSE.read_text(encoding="utf-8")
    start = text.index("\n  recon-orchestrator:\n")
    end = re.search(r"\n  [a-z][\w-]*:\n", text[start + 1:]).start() + start + 1
    service = text[start:end]
    assert "REDAMON_RESOLVER_CANDIDATES: ${REDAMON_RESOLVER_CANDIDATES:-}" in service