"""A private plugin's access key is masked everywhere text is masked.

One fixture for the four places that do it: both log-redaction copies, the evidence bundles, and
(redact.accessKey.test.ts) the webapp. A place that learns the shape late is where the key leaks.
"""
import importlib.util
import json
import time
from pathlib import Path

import pytest

from cypherfix_triage.evidence import redact_secret_shapes

HERE = Path(__file__).resolve().parent
AGENTIC = HERE.parent
VECTORS = json.loads((HERE / "fixtures/access_key_redaction_vectors.json").read_text())["vectors"]


def _log_copy(path: Path, name: str):
    if not path.is_file():
        pytest.skip(f"{path} is not mounted")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.redact_text


@pytest.fixture(params=["agent log", "orchestrator log", "evidence"])
def mask(request):
    if request.param == "evidence":
        return redact_secret_shapes
    if request.param == "agent log":
        return _log_copy(AGENTIC / "log_redaction.py", "_agent_redaction")
    return _log_copy(AGENTIC.parent / "recon_orchestrator/log_archive/redaction.py", "_orch_redaction")


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_the_key_and_its_token_are_masked(mask, vector):
    out = mask(vector["input"])
    for secret in vector["gone"]:
        assert secret not in out
    for text in vector["kept"]:
        assert text in out
    assert mask(out) == out


@pytest.mark.parametrize("text", ["-eyJaaaaa" * 30_000, "rdmk1.a" * 40_000, "github_pat_a-" * 20_000],
                         ids=["token starts", "access key starts", "GitHub token starts"])
def test_a_hostile_run_is_masked_in_linear_time(mask, text):
    started = time.monotonic()
    mask(text)
    # The textbook JWT pattern takes over ten seconds on the first.
    assert time.monotonic() - started < 2
