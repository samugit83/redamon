"""Focused tests for the OrcaRouter provider integration.

Covers:
  - prefix routing, including nested vendor/model ids
  - setup_llm validation and ChatOpenAI wiring
  - model discovery, shape filtering, bounds, and seed fallback
  - fetch_all_models aggregator dispatch
  - key propagation through the main and feature/instance builders
  - existing provider routing unaffected

Run in the agent image: python -m unittest tests.test_orcarouter_provider -v
"""

import asyncio
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

_agentic_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _agentic_dir)

from orchestrator_helpers.llm_setup import (
    _build_llm_from_settings,
    parse_model_provider,
    setup_llm,
)
from orchestrator_helpers.model_providers import (
    _ORCAROUTER_FALLBACK_MODELS,
    fetch_all_models,
    fetch_orcarouter_models,
)


ORCA_MODEL_IDS = [
    "openai/gpt-5.5",
    "anthropic/claude-opus-4.8",
    "google/gemini-3.5-flash",
    "deepseek/deepseek-v4-pro",
    "orcarouter/auto",
]


class TestParseModelProviderOrcaRouter(unittest.TestCase):
    def test_prefix_preserves_nested_model_id(self):
        self.assertEqual(
            parse_model_provider("orcarouter/openai/gpt-5.5"),
            ("orcarouter", "openai/gpt-5.5"),
        )
        self.assertEqual(
            parse_model_provider("orcarouter/orcarouter/auto"),
            ("orcarouter", "orcarouter/auto"),
        )

    def test_unknown_id_passes_through(self):
        self.assertEqual(
            parse_model_provider("orcarouter/vendor/future-model"),
            ("orcarouter", "vendor/future-model"),
        )

    def test_bare_id_still_routes_to_openai(self):
        self.assertEqual(parse_model_provider("openai/gpt-5.5"), ("openai", "openai/gpt-5.5"))

    def test_existing_prefixes_still_route(self):
        self.assertEqual(parse_model_provider("mistral/mistral-small"), ("mistral", "mistral-small"))
        self.assertEqual(parse_model_provider("openrouter/anthropic/claude"), ("openrouter", "anthropic/claude"))
        self.assertEqual(parse_model_provider("custom/abc"), ("custom", "abc"))


class TestSetupLlmOrcaRouter(unittest.TestCase):
    def test_missing_key_raises(self):
        with self.assertRaises(ValueError) as ctx:
            setup_llm("orcarouter/openai/gpt-5.5")
        self.assertIn("OrcaRouter API key is required for model 'orcarouter/openai/gpt-5.5'", str(ctx.exception))

    def test_empty_key_raises(self):
        with self.assertRaises(ValueError):
            setup_llm("orcarouter/openai/gpt-5.5", orcarouter_api_key="")

    @patch("orchestrator_helpers.llm_setup.ChatOpenAI")
    def test_builds_chatopenai_with_orcarouter_endpoint(self, mock_chat):
        mock_chat.return_value = MagicMock()
        llm = setup_llm("orcarouter/openai/gpt-5.5", orcarouter_api_key="sk-orca-test")
        kwargs = mock_chat.call_args.kwargs
        self.assertEqual(kwargs["model"], "openai/gpt-5.5")
        self.assertEqual(kwargs["api_key"], "sk-orca-test")
        self.assertEqual(kwargs["base_url"], "https://api.orcarouter.ai/v1")
        self.assertEqual(kwargs["temperature"], 0)
        self.assertIs(llm, mock_chat.return_value)

    @patch("orchestrator_helpers.llm_setup.ChatOpenAI")
    def test_other_provider_unaffected(self, mock_chat):
        mock_chat.return_value = MagicMock()
        setup_llm("gpt-4o-mini", openai_api_key="sk-openai", orcarouter_api_key="sk-orca-unused")
        kwargs = mock_chat.call_args.kwargs
        self.assertEqual(kwargs["api_key"], "sk-openai")
        self.assertNotIn("base_url", kwargs)


class TestFetchOrcaRouterModels(unittest.TestCase):
    def test_empty_key_returns_empty(self):
        self.assertEqual(asyncio.run(fetch_orcarouter_models(api_key="")), [])

    @patch("orchestrator_helpers.model_providers.httpx.AsyncClient")
    def test_success_prefers_live_catalog_and_preserves_metadata(self, mock_client_cls):
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json = MagicMock(return_value={
            "object": "list",
            "data": [
                {"id": "openai/gpt-5.5", "name": "GPT-5.5", "context_length": 400000},
                {"id": "anthropic/claude-opus-4.8"},
                {"id": "", "name": "ignored"},
                {"id": 123},
                "not-an-object",
            ],
        })
        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_resp)
        mock_client_cls.return_value.__aenter__.return_value = mock_client
        mock_client_cls.return_value.__aexit__.return_value = None

        result = asyncio.run(fetch_orcarouter_models(api_key="sk-orca-test"))
        self.assertEqual([m["id"] for m in result], [
            "orcarouter/openai/gpt-5.5",
            "orcarouter/anthropic/claude-opus-4.8",
        ])
        first = result[0]
        self.assertEqual(first["name"], "GPT-5.5")
        self.assertEqual(first["context_length"], 400000)
        self.assertEqual(first["description"], "OrcaRouter")
        self.assertEqual(result[1]["name"], "anthropic/claude-opus-4.8")
        self.assertIsNone(result[1]["context_length"])
        # Live discovery is authoritative: seed models are not mixed in.
        self.assertNotIn("orcarouter/orcarouter/auto", [m["id"] for m in result])

    @patch("orchestrator_helpers.model_providers.httpx.AsyncClient")
    def test_http_error_falls_back_to_seed(self, mock_client_cls):
        mock_client = AsyncMock()
        mock_client.get = AsyncMock(side_effect=Exception("connection refused"))
        mock_client_cls.return_value.__aenter__.return_value = mock_client
        mock_client_cls.return_value.__aexit__.return_value = None

        result = asyncio.run(fetch_orcarouter_models(api_key="sk-orca-test"))
        ids = [m["id"] for m in result]
        for mid, _name in _ORCAROUTER_FALLBACK_MODELS:
            self.assertIn(f"orcarouter/{mid}", ids)
        for mid in ORCA_MODEL_IDS:
            self.assertIn(f"orcarouter/{mid}", ids)

    @patch("orchestrator_helpers.model_providers.httpx.AsyncClient")
    def test_empty_data_falls_back_to_seed(self, mock_client_cls):
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json = MagicMock(return_value={"data": []})
        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_resp)
        mock_client_cls.return_value.__aenter__.return_value = mock_client
        mock_client_cls.return_value.__aexit__.return_value = None

        result = asyncio.run(fetch_orcarouter_models(api_key="sk-orca-test"))
        self.assertEqual(len(result), len(_ORCAROUTER_FALLBACK_MODELS))

    @patch("orchestrator_helpers.model_providers.httpx.AsyncClient")
    def test_live_listing_is_bounded(self, mock_client_cls):
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json = MagicMock(return_value={
            "data": [{"id": f"vendor/model-{i}"} for i in range(700)],
        })
        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_resp)
        mock_client_cls.return_value.__aenter__.return_value = mock_client
        mock_client_cls.return_value.__aexit__.return_value = None

        result = asyncio.run(fetch_orcarouter_models(api_key="sk-orca-test"))
        self.assertEqual(len(result), 500)


class TestAggregatorWiring(unittest.TestCase):
    @patch("orchestrator_helpers.model_providers.fetch_orcarouter_models", new_callable=AsyncMock)
    def test_provider_type_is_dispatched(self, mock_fetch):
        mock_fetch.return_value = [{
            "id": "orcarouter/openai/gpt-5.5", "name": "GPT-5.5",
            "context_length": None, "description": "OrcaRouter",
        }]
        result = asyncio.run(fetch_all_models(providers=[{
            "id": "orca-1",
            "providerType": "orcarouter",
            "name": "Team Orca",
            "apiKey": "sk-orca-test",
        }]))
        self.assertIn("OrcaRouter (Team Orca)", result)
        self.assertEqual(result["OrcaRouter (Team Orca)"][0]["id"], "orcarouter/openai/gpt-5.5")
        mock_fetch.assert_called_once_with(api_key="sk-orca-test")


class TestKeyPropagation(unittest.TestCase):
    @patch("orchestrator_helpers.llm_setup.ChatOpenAI")
    def test_build_from_settings_uses_orcarouter_key(self, mock_chat):
        mock_chat.return_value = MagicMock()
        _build_llm_from_settings(
            "orcarouter/openai/gpt-5.5",
            {"USER_LLM_PROVIDERS": [{"providerType": "orcarouter", "apiKey": "sk-orca-settings"}]},
        )
        kwargs = mock_chat.call_args.kwargs
        self.assertEqual(kwargs["api_key"], "sk-orca-settings")
        self.assertEqual(kwargs["base_url"], "https://api.orcarouter.ai/v1")

    @patch("orchestrator_helpers.llm_setup.ChatOpenAI")
    def test_build_from_providers_uses_orcarouter_key(self, mock_chat):
        from llm_builder import build_llm_from_providers
        mock_chat.return_value = MagicMock()
        build_llm_from_providers(
            "orcarouter/orcarouter/auto",
            [{"providerType": "orcarouter", "apiKey": "sk-orca-feature"}],
        )
        kwargs = mock_chat.call_args.kwargs
        self.assertEqual(kwargs["model"], "orcarouter/auto")
        self.assertEqual(kwargs["api_key"], "sk-orca-feature")

    def test_instance_provider_serves_only_its_own_orcarouter_models(self):
        from llm_builder import instance_build_args
        row = {
            "id": "inst-orca",
            "providerType": "instance",
            "instanceProviderType": "orcarouter",
            "apiKey": "sk-orca-instance",
        }
        self.assertEqual(
            instance_build_args("instance/inst-orca/orcarouter/openai/gpt-5.5", row),
            ("orcarouter/openai/gpt-5.5", {"orcarouter_api_key": "sk-orca-instance"}),
        )


if __name__ == "__main__":
    unittest.main()
