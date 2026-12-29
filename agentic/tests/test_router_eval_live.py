"""LIVE: how well the project's own model routes the eval messages to the built-in skills.

Every case is one call of the real classifier, with exactly the case's skills on; nothing
is written to the project. Self-skips unless a cases file, a project and the webapp are
there and the project's model is a provider's. It costs one model call per case.

  export REDAMON_ROUTER_EVAL_PROJECT=<project id>      # whose model and provider are used
  export INTERNAL_API_KEY="$(grep -m1 '^INTERNAL_API_KEY=' .env | cut -d= -f2-)"
  docker run --rm --network redamon-network --user "$(id -u):$(id -g)" \\
    -v "$PWD:/repo" -v "<folder of cases.yaml>:/eval" -w /repo/agentic \\
    -e PYTHONPATH=/repo/agentic:/repo -e HOME=/tmp -e WEBAPP_API_URL=http://webapp:3000 \\
    -e INTERNAL_API_KEY -e REDAMON_ROUTER_EVAL_PROJECT \\
    -e REDAMON_ROUTER_EVAL_CASES=/eval/cases.yaml -e REDAMON_ROUTER_EVAL_OUT=/eval/results.json \\
    --entrypoint python redamon-agent:latest -m pytest tests/test_router_eval_live.py -q -s

Optional: REDAMON_ROUTER_EVAL_BASELINE (an earlier results.json: positives that were right
there must still be), REDAMON_ROUTER_EVAL_ONLY (case ids or globs, `xss/*,*/overlap/*`),
REDAMON_ROUTER_EVAL_PARALLEL (4). REDAMON_ROUTER_EVAL_OUT gets the results as JSON and the
printed report next to it as .md.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import os
from pathlib import Path

import pytest

import router_eval
from agent_in_the_loop import is_loop_model

CASES = os.environ.get("REDAMON_ROUTER_EVAL_CASES", "")
PROJECT = os.environ.get("REDAMON_ROUTER_EVAL_PROJECT", "")
ONLY = os.environ.get("REDAMON_ROUTER_EVAL_ONLY", "")
BASELINE = os.environ.get("REDAMON_ROUTER_EVAL_BASELINE", "")
OUT = os.environ.get("REDAMON_ROUTER_EVAL_OUT", "")
PARALLEL = int(os.environ.get("REDAMON_ROUTER_EVAL_PARALLEL", "4"))


def _skip(why: str):
    pytest.skip(f"router eval: {why}")


@pytest.fixture(scope="module")
def cases():
    if not (CASES and Path(CASES).is_file()):
        _skip("no cases file (REDAMON_ROUTER_EVAL_CASES)")
    return router_eval.load_cases(CASES)


def _project_model():
    """The project's model id and a client for it, or a skip that says what is missing."""
    from llm_builder import ProvidersUnreachable, build_llm_from_providers, fetch_user_providers
    from project_settings import AGENT_SETTING_COLUMNS, INTERNAL_HEADERS
    import requests

    webapp = os.environ.get("WEBAPP_API_URL", "").rstrip("/")
    if not PROJECT:
        _skip("no project (REDAMON_ROUTER_EVAL_PROJECT)")
    if not (webapp and INTERNAL_HEADERS["X-Internal-Key"]):
        _skip("the stack is not named (WEBAPP_API_URL and INTERNAL_API_KEY)")
    try:
        answer = requests.get(f"{webapp}/api/projects/{PROJECT}", headers=INTERNAL_HEADERS, timeout=30)
    except requests.RequestException as exc:
        _skip(f"the webapp at {webapp} is not reachable ({type(exc).__name__})")
    if answer.status_code != 200:
        _skip(f"the webapp answered HTTP {answer.status_code} for the project")
    project = answer.json()
    model = project.get(AGENT_SETTING_COLUMNS["OPENAI_MODEL"]) or ""
    if not model:
        _skip("the project has no model")
    if is_loop_model(model):
        _skip("the project's model is Agent in the Loop: outside a chat run nobody answers its steps")
    try:
        return model, build_llm_from_providers(model, fetch_user_providers(project.get("userId", "")))
    except ProvidersUnreachable:
        _skip("the project owner's model providers could not be read")
    except ValueError as exc:
        _skip(f"no client for {model}: {type(exc).__name__} (is its provider key set?)")


@pytest.fixture(scope="module")
def run(cases):
    chosen = router_eval.select_cases(cases, ONLY)
    if not chosen:
        _skip(f"no case matches REDAMON_ROUTER_EVAL_ONLY={ONLY}")
    model, llm = _project_model()
    sizes = contextvars.copy_context().run(router_eval.prompt_sizes)
    results = asyncio.run(router_eval.run_cases(chosen, llm, parallel=PARALLEL))
    if OUT:
        Path(OUT).write_text(router_eval.to_json(results, model=model, sizes=sizes), encoding="utf-8")
    text = router_eval.report(results, model=model, sizes=sizes)
    print("\n" + text)
    if OUT:
        Path(OUT).with_suffix(".md").write_text(text + "\n", encoding="utf-8")
    return results


def test_every_case_got_an_answer(run):
    assert [f"{r.id}: {r.why}" for r in run if r.status != "answered"] == []


def test_overall_accuracy_is_at_least_90_percent(run):
    if ONLY:
        pytest.skip("router eval: a partial run has no overall accuracy")
    assert router_eval.accuracy(run) >= 0.9


def test_no_positive_case_is_newly_misrouted(run):
    if not BASELINE:
        pytest.skip("router eval: no earlier results to compare with (REDAMON_ROUTER_EVAL_BASELINE)")
    before = json.loads(Path(BASELINE).read_text(encoding="utf-8"))["results"]
    assert [f"{r.id}: {r.got}" for r in router_eval.newly_misrouted(run, before)] == []


def test_the_overlap_set_names_no_third_skill(run):
    if not any(r.kind == router_eval.OVERLAP for r in run):
        pytest.skip("router eval: no overlap case in this run")
    assert [f"{r.id}: {r.got}" for r in router_eval.third_skill(run)] == []
