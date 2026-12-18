"""Each chat runs on its own model (Conversation.agentModel).

The agent asks the project route for the turn's settings with the chat's session id;
the webapp answers `chatAgentModel` for a chat of that project. The chat's model
replaces the project's OPENAI_MODEL before the `custom/` and `instance/` resolution,
so the provider row matches the model the turn runs on, and two chats of one project
run on two models at once. Without a session id (text-to-Cypher, code-intel) the
project's model stays.

Runs inside the agent container (`./agentic/run_tests.sh tests/test_chat_model_per_session.py`).
"""
from __future__ import annotations

import ast
import asyncio
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

OWN_OPENAI = {"id": "own-1", "providerType": "openai", "apiKey": "sk-own", "userId": "owner-1"}
OWN_CUSTOM = {"id": "own-2", "providerType": "openai_compatible", "apiKey": "k-own",
              "baseUrl": "http://own.example.com/v1", "modelIdentifier": "m-own", "userId": "owner-1"}
INST_OPENAI = {"id": "inst-1", "providerType": "instance", "instanceProviderType": "openai",
               "name": "Shared OpenAI", "apiKey": "sk-instance", "userId": "owner-1"}


def _fake_webapp(project_model, chats, providers=(OWN_OPENAI, OWN_CUSTOM, INST_OPENAI), seen=None):
    """The project route answers chatAgentModel only for a session id it knows."""
    def get(url, *args, **kwargs):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        if seen is not None:
            seen.append(url)
        if "/llm-providers" in url:
            resp.json.return_value = list(providers)
        elif "/api/projects/" in url:
            body = {"userId": "owner-1", "agentOpenaiModel": project_model}
            sid = parse_qs(urlsplit(url).query).get("sessionId", [None])[0]
            if sid is not None:
                body["chatAgentModel"] = chats.get(sid)
            resp.json.return_value = body
        else:
            resp.json.return_value = {}
        return resp
    return get


def _project_url(urls):
    return next(u for u in urls if "/api/projects/" in u)


def test_the_chat_id_is_sent_and_the_chat_model_replaces_the_projects():
    import project_settings as ps
    urls: list[str] = []
    with patch("requests.get", side_effect=_fake_webapp("gpt-5", {"s1": "claude-opus-4-6"}, seen=urls)):
        settings = ps.fetch_agent_settings("p1", "http://webapp", session_id="s1")
    assert parse_qs(urlsplit(_project_url(urls)).query)["sessionId"] == ["s1"]
    assert settings["OPENAI_MODEL"] == "claude-opus-4-6"


def test_a_session_id_is_encoded_in_the_query():
    import project_settings as ps
    urls: list[str] = []
    sid = "s 1&includeSkillContent=false#x"
    with patch("requests.get", side_effect=_fake_webapp("gpt-5", {sid: "loop/mcp"}, seen=urls)):
        settings = ps.fetch_agent_settings("p1", "http://webapp", session_id=sid)
    query = parse_qs(urlsplit(_project_url(urls)).query)
    assert query["sessionId"] == [sid]
    assert query["includeSkillContent"] == ["true"]
    assert settings["OPENAI_MODEL"] == "loop/mcp"


def test_without_a_session_id_the_projects_model_stays():
    import project_settings as ps
    urls: list[str] = []
    with patch("requests.get", side_effect=_fake_webapp("gpt-5", {"s1": "loop/mcp"}, seen=urls)):
        settings = ps.fetch_agent_settings("p1", "http://webapp")
    assert "sessionId" not in _project_url(urls)
    assert settings["OPENAI_MODEL"] == "gpt-5"


def test_a_chat_model_sent_without_a_session_id_is_ignored():
    """Only the answer to this chat's request may set its model."""
    import project_settings as ps

    def get(url, *args, **kwargs):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        resp.json.return_value = ({"userId": "owner-1", "agentOpenaiModel": "gpt-5", "chatAgentModel": "loop/mcp"}
                                  if "/api/projects/" in url else [])
        return resp

    with patch("requests.get", side_effect=get):
        settings = ps.fetch_agent_settings("p1", "http://webapp")
    assert settings["OPENAI_MODEL"] == "gpt-5"


def test_a_chat_without_its_own_model_runs_on_the_projects():
    import project_settings as ps
    for stored in (None, "", "   ", 42):
        with patch("requests.get", side_effect=_fake_webapp("gpt-5", {"s1": stored})):
            settings = ps.fetch_agent_settings("p1", "http://webapp", session_id="s1")
        assert settings["OPENAI_MODEL"] == "gpt-5", stored


def test_a_chat_on_a_custom_provider_gets_that_providers_row():
    """The custom/ resolution reads the chat's model, not the project's."""
    import project_settings as ps
    with patch("requests.get", side_effect=_fake_webapp("gpt-5", {"s1": " custom/own-2 "})):
        settings = ps.fetch_agent_settings("p1", "http://webapp", session_id="s1")
    assert settings["OPENAI_MODEL"] == "custom/own-2"
    assert settings["CUSTOM_LLM_CONFIG"] == OWN_CUSTOM


def test_a_chat_on_an_instance_provider_gets_that_row_and_the_project_keeps_its_own():
    import project_settings as ps
    chats = {"s1": "instance/inst-1/gpt-5", "s2": None}
    with patch("requests.get", side_effect=_fake_webapp("custom/own-2", chats)):
        chat = ps.fetch_agent_settings("p1", "http://webapp", session_id="s1")
        other = ps.fetch_agent_settings("p1", "http://webapp", session_id="s2")
    assert chat["OPENAI_MODEL"] == "instance/inst-1/gpt-5"
    assert chat["CUSTOM_LLM_CONFIG"] == INST_OPENAI
    assert other["OPENAI_MODEL"] == "custom/own-2"
    assert other["CUSTOM_LLM_CONFIG"] == OWN_CUSTOM


def test_load_project_settings_passes_the_chat_on():
    import project_settings as ps
    with patch.dict("os.environ", {"WEBAPP_API_URL": "http://webapp"}), \
            patch.object(ps, "fetch_agent_settings", return_value={"OPENAI_MODEL": "loop/mcp"}) as fetch:
        ps.load_project_settings("p1", "s1")
    assert fetch.call_args.kwargs["session_id"] == "s1"


def test_two_chats_of_one_project_run_on_their_own_models_at_once():
    """Each task binds its own settings, so neither turn reads the other's model."""
    import project_settings as ps
    chats = {"api": "gpt-5", "loop": "loop/mcp"}

    async def turn(sid, started, other_started):
        ps.load_project_settings("p1", sid)
        started.set()
        await other_started.wait()
        return ps.get_setting("OPENAI_MODEL")

    async def both():
        a, b = asyncio.Event(), asyncio.Event()
        return await asyncio.gather(turn("api", a, b), turn("loop", b, a))

    with patch.dict("os.environ", {"WEBAPP_API_URL": "http://webapp"}), \
            patch("requests.get", side_effect=_fake_webapp("claude-opus-4-6", chats)):
        assert asyncio.run(both()) == ["gpt-5", "loop/mcp"]


def test_apply_project_settings_loads_the_chats_settings():
    from orchestrator_helpers import llm_setup
    orchestrator = MagicMock(spec=[])
    with patch.object(llm_setup, "load_project_settings",
                      return_value={"OPENAI_MODEL": "gpt-5", "USER_LLM_PROVIDERS": [OWN_OPENAI]}) as load, \
            patch.object(llm_setup, "ChatOpenAI"), patch.object(llm_setup, "set_llm_context"):
        llm_setup.apply_project_settings(orchestrator, "p1", "s1")
    load.assert_called_once_with("p1", "s1")


def test_every_entry_point_of_a_turn_passes_its_chat():
    """invoke, the streaming run and the four resumes all load the chat's model."""
    source = (Path(__file__).resolve().parent.parent / "orchestrator.py").read_text()
    calls = [node for node in ast.walk(ast.parse(source))
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
             and node.func.attr == "_apply_project_settings"]
    assert len(calls) == 6
    for call in calls:
        args = [ast.unparse(a) for a in call.args] + [ast.unparse(k.value) for k in call.keywords]
        assert args == ["project_id", "session_id"], ast.unparse(call)
