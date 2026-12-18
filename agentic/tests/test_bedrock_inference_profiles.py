"""Bedrock models served only through an inference profile (every Claude since 4.x).

The listing offers them by their profile ids, a model built from a base id Bedrock
serves only through a profile is called through it, and the self-heal fixes the
"on-demand throughput isn't supported" 400 for an id this process has not seen.
Nothing names a model or a routing prefix: the last catalogue test uses a vendor,
model and geography that do not exist.

The AWS answers are hand-written fixtures (public catalogue shapes, no account).
"""

from __future__ import annotations

import asyncio
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

_agentic_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _agentic_dir)

from orchestrator_helpers import bedrock_models  # noqa: E402
from orchestrator_helpers.bedrock_models import (  # noqa: E402
    bedrock_call_id,
    bedrock_catalog,
    list_bedrock_models,
    needs_inference_profile,
    with_inference_profile,
)

ON_DEMAND_ERROR = (
    "An error occurred (ValidationException) when calling the ConverseStream operation: "
    "Invocation of model ID anthropic.claude-opus-5-5 with on-demand throughput isn't "
    "supported. Retry your request with the ID or ARN of an inference profile that "
    "contains this model."
)


def _fm(model_id, name, provider, *, types=("ON_DEMAND",), status="ACTIVE",
        out=("TEXT",), streaming=True):
    return {
        "modelId": model_id, "modelName": name, "providerName": provider,
        "inputModalities": ["TEXT"], "outputModalities": list(out),
        "inferenceTypesSupported": list(types),
        "modelLifecycle": {"status": status},
        "responseStreamingSupported": streaming,
    }


def _profile(profile_id, model_id, regions, *, status="ACTIVE", name=None):
    return {
        "inferenceProfileId": profile_id,
        "inferenceProfileName": name or profile_id,
        "status": status,
        "type": "SYSTEM_DEFINED",
        "models": [{"modelArn": f"arn:aws:bedrock:{r}::foundation-model/{model_id}"} for r in regions],
    }


OPUS = "anthropic.claude-opus-5-5"
NOVA = "amazon.nova-micro-v1:0"
FOUNDATION = [
    _fm(NOVA, "Nova Micro", "Amazon"),
    _fm(OPUS, "Claude Opus 5.5", "Anthropic", types=("INFERENCE_PROFILE",)),
    _fm("anthropic.claude-old-v1:0", "Claude Old", "Anthropic", status="LEGACY"),
    _fm("acme.no-stream-v1", "No Stream", "Acme", streaming=False),
    _fm("acme.painter-v1", "Painter", "Acme", out=("IMAGE",)),
]
PROFILES = [
    _profile(f"us.{OPUS}", OPUS, ["us-east-1", "us-east-2", "us-west-2"]),
    _profile(f"global.{OPUS}", OPUS, ["us-east-1", "us-west-2", "eu-west-1", "ap-northeast-1"]),
    _profile(f"us.{NOVA}", NOVA, ["us-east-1", "us-west-2"]),
    _profile("us.anthropic.claude-old-v1:0", "anthropic.claude-old-v1:0", ["us-east-1", "us-west-2"]),
    _profile(f"eu.{OPUS}", OPUS, ["eu-west-1", "eu-central-1"], status="DEPRECATED"),
]


class _Client:
    """A boto3 ``bedrock`` control-plane client answering from fixtures."""

    def __init__(self, foundation=FOUNDATION, profile_pages=(PROFILES,), profiles_error=None):
        self.foundation = foundation
        self.pages = list(profile_pages)
        self.profiles_error = profiles_error
        self.foundation_calls = []
        self.profile_calls = []

    def list_foundation_models(self, **kwargs):
        self.foundation_calls.append(kwargs)
        return {"modelSummaries": self.foundation}

    def list_inference_profiles(self, **kwargs):
        self.profile_calls.append(kwargs)
        if self.profiles_error:
            raise self.profiles_error
        index = len(self.profile_calls) - 1
        page = {"inferenceProfileSummaries": self.pages[index]}
        if index + 1 < len(self.pages):
            page["nextToken"] = f"page-{index + 1}"
        return page


class _Cache(unittest.TestCase):
    def setUp(self):
        bedrock_models._PROFILE_FOR_BASE.clear()
        self.addCleanup(bedrock_models._PROFILE_FOR_BASE.clear)


class CatalogTests(unittest.TestCase):

    def test_profile_only_models_are_listed_by_their_profiles_widest_first(self):
        models, _ = bedrock_catalog(FOUNDATION, PROFILES)
        self.assertEqual([m["id"] for m in models], [
            f"bedrock/{NOVA}",
            f"bedrock/us.{NOVA}",
            f"bedrock/global.{OPUS}",
            f"bedrock/us.{OPUS}",
        ])
        names = {m["id"]: m["name"] for m in models}
        self.assertEqual(names[f"bedrock/global.{OPUS}"], "Claude Opus 5.5 (Anthropic) · global")
        self.assertEqual(names[f"bedrock/{NOVA}"], "Nova Micro (Amazon)")

    def test_a_base_id_served_only_by_profiles_maps_to_the_narrowest(self):
        _, profile_for = bedrock_catalog(FOUNDATION, PROFILES)
        self.assertEqual(profile_for, {OPUS: f"us.{OPUS}"})

    def test_legacy_non_streaming_and_non_text_models_are_left_out_with_their_profiles(self):
        models, profile_for = bedrock_catalog(FOUNDATION, PROFILES)
        ids = " ".join(m["id"] for m in models)
        for absent in ("claude-old", "no-stream", "painter", f"eu.{OPUS}"):
            self.assertNotIn(absent, ids)
        self.assertNotIn("anthropic.claude-old-v1:0", profile_for)

    def test_a_model_and_routing_that_do_not_exist_yet_need_no_code(self):
        future = "acme.frontier-9"
        models, profile_for = bedrock_catalog(
            [_fm(future, "Frontier 9", "Acme", types=())],
            [_profile(f"mars.{future}", future, ["mars-north-1", "mars-south-1"]),
             _profile(f"solar.{future}", future, ["mars-north-1", "mars-south-1", "us-east-1"])],
        )
        self.assertEqual([m["id"] for m in models], [f"bedrock/solar.{future}", f"bedrock/mars.{future}"])
        self.assertEqual(models[1]["name"], "Frontier 9 (Acme) · mars")
        self.assertEqual(profile_for, {future: f"mars.{future}"})


class ListingTests(_Cache):

    def test_both_lists_are_read_every_profile_page_and_the_mapping_remembered(self):
        client = _Client(profile_pages=(PROFILES[:2], PROFILES[2:]))
        models = list_bedrock_models(client, "us-east-1")
        self.assertEqual(client.foundation_calls, [{"byOutputModality": "TEXT"}])
        self.assertEqual([c.get("typeEquals") for c in client.profile_calls], ["SYSTEM_DEFINED"] * 2)
        self.assertEqual(client.profile_calls[1].get("nextToken"), "page-1")
        self.assertIn(f"bedrock/global.{OPUS}", [m["id"] for m in models])
        self.assertEqual(bedrock_call_id(OPUS, "us-east-1"), f"us.{OPUS}")
        self.assertEqual(bedrock_call_id(OPUS, "eu-west-1"), OPUS)
        self.assertEqual(bedrock_call_id(NOVA, "us-east-1"), NOVA)

    def test_profiles_it_may_not_list_leave_the_on_demand_models(self):
        client = _Client(profiles_error=PermissionError("AccessDeniedException"))
        models = list_bedrock_models(client, "us-east-1")
        self.assertEqual([m["id"] for m in models], [f"bedrock/{NOVA}"])

    def test_a_failing_model_list_still_raises(self):
        client = _Client()
        client.list_foundation_models = MagicMock(side_effect=PermissionError("UnrecognizedClientException"))
        with self.assertRaises(PermissionError):
            list_bedrock_models(client, "us-east-1")


class FetchTests(_Cache):

    def test_iam_keys_build_the_client_and_list_profiles(self):
        from orchestrator_helpers.model_providers import fetch_bedrock_models
        client = _Client()
        with patch("boto3.client", return_value=client) as make:
            models = asyncio.run(fetch_bedrock_models(
                region="us-east-1", access_key_id="AKIAEXAMPLE", secret_access_key="secret"))
        self.assertEqual(make.call_args.args, ("bedrock",))
        self.assertEqual(make.call_args.kwargs["aws_access_key_id"], "AKIAEXAMPLE")
        self.assertIn(f"bedrock/us.{OPUS}", [m["id"] for m in models])

    def test_a_bearer_key_stays_set_for_both_calls_and_is_removed_after(self):
        from orchestrator_helpers.model_providers import fetch_bedrock_models
        seen = []

        class _Watching(_Client):
            def list_foundation_models(self, **kwargs):
                seen.append(os.environ.get("AWS_BEARER_TOKEN_BEDROCK"))
                return super().list_foundation_models(**kwargs)

            def list_inference_profiles(self, **kwargs):
                seen.append(os.environ.get("AWS_BEARER_TOKEN_BEDROCK"))
                return super().list_inference_profiles(**kwargs)

        os.environ.pop("AWS_BEARER_TOKEN_BEDROCK", None)
        with patch("boto3.client", return_value=_Watching()):
            asyncio.run(fetch_bedrock_models(region="us-east-1", bearer_token="bedrock-key"))
        self.assertEqual(seen, ["bedrock-key", "bedrock-key"])
        self.assertNotIn("AWS_BEARER_TOKEN_BEDROCK", os.environ)


def _bedrock_llm(model_id=OPUS, client=None):
    llm = SimpleNamespace(model_id=model_id, region_name="us-east-1",
                          bedrock_client=client or _Client())
    llm.model_copy = MagicMock(side_effect=lambda update: SimpleNamespace(**{**vars(llm), **update}))
    return llm


class HealTests(_Cache):

    def test_the_bedrock_error_is_recognised_and_others_are_not(self):
        self.assertTrue(needs_inference_profile(Exception(ON_DEMAND_ERROR)))
        for other in ("The provided model identifier is invalid.",
                      "temperature is deprecated for this model",
                      "You don't have access to the model with the specified model ID."):
            self.assertFalse(needs_inference_profile(Exception(other)), other)

    def test_a_base_id_is_called_through_its_narrowest_profile(self):
        client = _Client()
        llm = _bedrock_llm(client=client)
        healed = with_inference_profile(llm, Exception(ON_DEMAND_ERROR))
        self.assertEqual(healed.model_id, f"us.{OPUS}")
        self.assertEqual(llm.model_id, OPUS)
        self.assertEqual(len(client.foundation_calls), 1)
        # The second heal in the region needs no listing.
        with_inference_profile(_bedrock_llm(client=client), Exception(ON_DEMAND_ERROR))
        self.assertEqual(len(client.foundation_calls), 1)

    def test_no_heal_for_another_error_another_model_kind_or_no_profile(self):
        self.assertIsNone(with_inference_profile(_bedrock_llm(), Exception("throttled")))
        not_bedrock = SimpleNamespace(model_name="gpt-x")
        self.assertIsNone(with_inference_profile(not_bedrock, Exception(ON_DEMAND_ERROR)))
        unknown = _bedrock_llm(model_id="acme.unknown-v1")
        self.assertIsNone(with_inference_profile(unknown, Exception(ON_DEMAND_ERROR)))

    def test_a_listing_that_fails_gives_no_heal(self):
        client = _Client()
        client.list_foundation_models = MagicMock(side_effect=PermissionError("denied"))
        self.assertIsNone(with_inference_profile(_bedrock_llm(client=client), Exception(ON_DEMAND_ERROR)))

    def test_the_shared_heal_reports_it_once(self):
        from orchestrator_helpers.llm_retry import heal_llm_param_error, heal_note
        healed = heal_llm_param_error(_bedrock_llm(), Exception(ON_DEMAND_ERROR))
        self.assertEqual(healed[1], "inference_profile")
        self.assertEqual(healed[0].model_id, f"us.{OPUS}")
        self.assertIsNone(heal_llm_param_error(
            _bedrock_llm(), Exception(ON_DEMAND_ERROR), already_healed=frozenset({"inference_profile"})))
        self.assertIn("inference profile", heal_note("inference_profile"))
        self.assertEqual(heal_note("temperature"), "model rejected `temperature`; retrying without it")

    def test_retry_llm_call_recovers_through_the_profile(self):
        from orchestrator_helpers.llm_retry import retry_llm_call
        answer = SimpleNamespace(content="ok", response_metadata={})
        llm = _bedrock_llm()
        llm.ainvoke = AsyncMock(side_effect=Exception(ON_DEMAND_ERROR))
        routed = SimpleNamespace(model_id=f"us.{OPUS}", ainvoke=AsyncMock(return_value=answer))
        llm.model_copy = MagicMock(return_value=routed)
        result = asyncio.run(retry_llm_call(llm, ["hi"], label="t", max_attempts=1))
        self.assertIs(result, answer)
        llm.model_copy.assert_called_once_with(update={"model_id": f"us.{OPUS}"})


class SetupTests(_Cache):

    def _build(self, model, **kwargs):
        from orchestrator_helpers.llm_setup import setup_llm
        with patch("langchain_aws.ChatBedrockConverse") as converse:
            setup_llm(model, **kwargs)
        return converse.call_args.kwargs

    def test_a_remembered_profile_only_id_is_built_with_its_profile_and_no_temperature(self):
        bedrock_models._PROFILE_FOR_BASE[("us-east-1", OPUS)] = f"us.{OPUS}"
        kwargs = self._build(f"bedrock/{OPUS}", aws_access_key_id="AKIAEXAMPLE",
                             aws_secret_access_key="secret", aws_region="us-east-1")
        self.assertEqual(kwargs["model"], f"us.{OPUS}")
        self.assertIsNone(kwargs["temperature"])
        self.assertEqual(kwargs["region_name"], "us-east-1")

    def test_an_id_with_its_routing_is_kept_and_older_claude_keeps_temperature(self):
        haiku = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
        kwargs = self._build(f"bedrock/{haiku}", aws_bearer_token="bedrock-key", aws_region="us-east-1")
        self.assertEqual(kwargs["model"], haiku)
        self.assertEqual(kwargs["temperature"], 0)
        self.assertEqual(kwargs["bedrock_api_key"], "bedrock-key")

    def test_a_model_of_another_vendor_keeps_temperature(self):
        kwargs = self._build(f"bedrock/{NOVA}", aws_access_key_id="AKIAEXAMPLE",
                             aws_secret_access_key="secret", aws_region="us-east-1")
        self.assertEqual((kwargs["model"], kwargs["temperature"]), (NOVA, 0))

    def test_a_custom_bedrock_provider_gets_the_same_rules(self):
        bedrock_models._PROFILE_FOR_BASE[("eu-west-1", OPUS)] = f"eu.{OPUS}"
        kwargs = self._build("custom/prov-1", custom_llm_config={
            "providerType": "bedrock", "modelIdentifier": OPUS, "awsRegion": "eu-west-1",
            "awsAccessKeyId": "AKIAEXAMPLE", "awsSecretKey": "secret", "temperature": 0.2,
        })
        self.assertEqual(kwargs["model"], f"eu.{OPUS}")
        self.assertIsNone(kwargs["temperature"])
        self.assertEqual(kwargs["region_name"], "eu-west-1")


if __name__ == "__main__":
    unittest.main()
