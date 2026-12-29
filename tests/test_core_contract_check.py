"""tooling/core_plugins/contract_check.py: a Core plugin's Python stays inside the contract."""
import importlib.util
import json
from pathlib import Path

import pytest

from core_plugin_example_tree import EXAMPLE

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("contract_check", REPO / "tooling/core_plugins/contract_check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
CORE = check.core_modules()
ALLOWED = {"graph_db.schema": {"LABELS": "allowed"}}
CONTRACT = check.Contract()


def said(source, depth=1):
    return "; ".join(what for _, what in check.check_source(source, depth, CORE, ALLOWED, CONTRACT)[0])


def used(source):
    return set(check.check_source(source, 1, CORE, ALLOWED, CONTRACT)[1])


def test_the_example_passes(capsys):
    assert check.problems(EXAMPLE) == []
    assert check.main([str(EXAMPLE)]) == 0 and capsys.readouterr().out == "python contract: ok\n"


def test_it_knows_the_modules_of_every_service():
    assert {"agentic", "recon", "recon_orchestrator", "graph_db", "recon_settings", "tools", "orchestrator", "project_settings", "state",
            "container_manager", "log_archive", "network_recon_server", "broker"} <= CORE
    assert not {"json", "logging", "core_hooks", "yaml", "requests", "neo4j"} & CORE


@pytest.mark.parametrize("source", [
    "from core_hooks.agent import AgentTool", "import core_hooks.recon", "from core_hooks import agent", "import json, os.path, asyncio, subprocess",
    "import httpx\nfrom pydantic import BaseModel", "from .text import WORDS", "from . import text", "from graph_db.schema import LABELS",
    "import sys\nprint(sys.argv)", "class A:\n    pass\nsetattr(A, 'x', 1)", "import re\nre.compile('x')",
    "def register(hooks):\n    hooks.name = 1", "modules = {}\nmodules['a'] = 1", "from core_hooks.agent import AgentTool\nx = AgentTool.name",
])
def test_what_it_may_do(source):
    assert said(source) == ""


@pytest.mark.parametrize("source, why", [
    ("import tools", "imports tools, a module of RedAmon"), ("from orchestrator_helpers.roe_gate import x", "imports orchestrator_helpers.roe_gate"),
    ("from recon.helpers import circuit_breaker", "a module of RedAmon"), ("def f():\n    import state", "imports state"),
    ("from knowledge_base.kb_orchestrator import x", "a module of RedAmon"), ("import supply_chain_common.purl", "a module of RedAmon"),
    ("from tooling.scripts import x", "a module of RedAmon"), ("from services.knowledge_base import x", "a module of RedAmon"),
    ("from core_plugin_other.agent import x", "another plugin's never"), ("import core_plugin_other", "another plugin's never"),
    ("import graph_db", "imports graph_db"), ("import graph_db.schema", "imports graph_db.schema whole"),
    ("from graph_db.schema import KEYS", "imports KEYS from graph_db.schema"), ("from graph_db.schema import *", "imports * from graph_db.schema"),
    ("from core_hooks.agent import *", "imports * from core_hooks.agent"), ("from core_hooks._runtime import loader", "not part of the contract"),
    ("from core_hooks import _runtime", "core_hooks._runtime, which is not part"), ("import core_hooks._runtime.loader as x", "not part of the contract"),
    ("from .. import other", "outside its own package"), ("from ..recon import x", "outside its own package"),
    *((f"import {m}", f"imports {m}") for m in ("importlib", "importlib.util", "ctypes", "socket", "_socket", "builtins", "runpy", "pkgutil")),
    ("from importlib import import_module as m", "imports importlib"), ("from socket import socket", "imports socket"),
    ("__import__('tools')", "uses __import__"), ("f = __import__", "uses __import__"), ("x.__import__('tools')", "uses __import__"),
    ("exec('import tools')", "uses exec"), ("eval('1')", "uses eval"), ("__builtins__['x']", "uses __builtins__"),
    ("import sys\nsys.modules['tools']", "uses sys.modules"), ("import sys as s\nx = s.modules", "uses sys.modules"),
    ("from sys import modules", "uses sys.modules"), ("def f():\n    return sys.modules\nimport sys", "uses sys.modules"),
    ("import sys\ngetattr(sys, 'mod' + 'ules')", "reads sys by a name"),
    ("from core_hooks import agent\nsetattr(agent, 'x', 1)", "changes a module of RedAmon"),
    ("from core_hooks import agent as a\na.PHASES = ()", "changes a module of RedAmon"), ("import core_hooks.agent\ncore_hooks.agent.x = 1", "changes"),
    ("import core_hooks.agent\ndel core_hooks.agent.x", "changes"), ("from graph_db.schema import LABELS\nsetattr(LABELS.x, 'y', 1)", "changes"),
    ("from core_hooks import agent\nagent.__dict__['x'] = 1", "reaches into"), ("from core_hooks import agent\nvars(agent)['x'] = 1", "reaches into"),
])
def test_what_it_may_not(source, why):
    assert why in said(source)


def test_the_file_and_the_line_are_named_and_an_image_is_its_own(tmp_path, capsys):
    (tmp_path / "core-plugin.json").write_text(json.dumps({"services": {"agent": "python/agent"}}))
    for path, text in {"python/agent/__init__.py": "x = 1\n\nimport tools\n", "python/agent/deep/a.py": "from .. import x\nfrom ... import y\n",
                       "python/agent/bad.py": "def (", "images/tool/main.py": "import socket, utils\n", "python/agent/tests/test_a.py": "import tools\n",
                       "scripts/run.py": "from . import x\n"}.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    assert check.main([str(tmp_path)]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(": ")[0] for line in lines] == [
        "python/agent/__init__.py:3", "python/agent/bad.py", "python/agent/deep/a.py:2", "scripts/run.py:1", "python contract"]
    assert check.main([]) == 2 and check.main([str(tmp_path / "gone")]) == 2


@pytest.mark.parametrize("source, uses", [
    ("from core_hooks.recon import ReconStage as R\ndef register(hooks):\n    hooks.add_stage(R(name='x', place='osint', run=f))",
     {"ReconStage", "ReconStage.name", "ReconStage.place=osint", "ReconStage.run", "ReconHooks.add_stage", "ReconHooks.add_stage.stage"}),
    ("from core_hooks import recon\nrecon.PartialTool('X', f, True)",
     {"PartialTool", "PartialTool.tool_id", "PartialTool.run", "PartialTool.ip_mode"}),
    ("import core_hooks.agent\nx = core_hooks.agent.PHASES", {"PHASES"}),
    ("def register(hooks):\n    hooks.add_route('POST', path='/x', handler=f)",
     {"OrchestratorHooks.add_route", "OrchestratorHooks.add_route.method=POST", "OrchestratorHooks.add_route.path", "OrchestratorHooks.add_route.handler"}),
    ("class AgentTool:\n    pass\nAgentTool(name='x')", set()),
])
def test_each_use_of_a_hook_is_read(source, uses):
    assert used(source) == uses


@pytest.mark.parametrize("source, why", [
    ("from core_hooks.recon import ReconStage\nReconStage(**x)", "the arguments of ReconStage unnamed"),
    ("def register(hooks):\n    hooks.add_route(*x)", "the arguments of OrchestratorHooks.add_route unnamed"),
    ("from core_hooks.recon import ReconStage\nReconStage(place=PLACE)", "ReconStage.place is not a plain text"),
])
def test_a_use_that_cannot_be_read_is_refused(source, why):
    assert why in said(source)


def test_a_use_that_the_example_lacks_is_refused(tmp_path, capsys):
    (tmp_path / "core-plugin.json").write_text(json.dumps({"services": {"recon": "recon"}}))
    (tmp_path / "recon").mkdir()
    (tmp_path / "recon/__init__.py").write_text(
        "from core_hooks.recon import ReconStage\n\nReconStage(name='x', place='osint', run=f, new_argument=1)\n")
    assert check.main([str(tmp_path)]) == 1
    assert capsys.readouterr().out.splitlines()[0] == \
        "recon/__init__.py:3: uses ReconStage.new_argument, which the example plugin does not use"


def test_the_contract_is_read_whole():
    assert {"add_tool", "add_attack_skill", "add_prompt", "add_mixin", "add_job_kind", "add_route", "add_log_group", "add_stage",
            "add_partial_tool"} == set(CONTRACT.methods)
    assert CONTRACT.arguments["OrchestratorHooks.add_route"] == ["method", "path", "handler", "action"]


#: What the core makes itself, or what a plugin writes out as plain text instead.
NOT_USED = {"PromptText", "Route", "METHODS", "PLACES", "CORE_ALWAYS_AVAILABLE", "CORE_REMOVAL_REFUSED_WHILE",
            "always_available", "removal_refused_while"}
#: A plugin is given one of these.
GIVEN = {"ToolContext", "JobRequest", "RouteRequest"}


def test_the_example_uses_every_hook_in_every_way():
    # What it lacks is a way no test of RedAmon goes, and a plugin that needs it is refused.
    from core_hooks import orchestrator, recon
    values = {"ReconStage.place": recon.PLACES, "OrchestratorHooks.add_route.method": orchestrator.METHODS}
    every = CONTRACT.names - NOT_USED
    for hook in CONTRACT.arguments.keys() - NOT_USED - GIVEN:
        for use in (f"{hook}.{argument}" for argument in CONTRACT.arguments[hook]):
            every |= {f"{use}={value}" for value in values.get(use, ())} or {use}
    assert set(values) == check._BY_VALUE
    assert every - check.uses_of(EXAMPLE) == set()
