"""Which id to call a Bedrock model by, and the Bedrock models the pickers list.

Bedrock serves a model in a region in one of two ways: on demand, by its base
id (``amazon.nova-micro-v1:0``), or only through an inference profile, an id
that also says where AWS may route the request (``us.anthropic.claude-opus-5-5``,
``global.anthropic.claude-opus-5-5``). Every Claude model since 4.x is served
the second way: a call by its base id answers "Invocation of model ID ... with
on-demand throughput isn't supported. Retry your request with the ID or ARN of
an inference profile that contains this model."

Nothing here names a model, a vendor or a routing prefix. The ids, and the
regions each profile routes to, come from AWS (ListFoundationModels and
ListInferenceProfiles), so a model or a geography AWS adds later is listed and
called the right way with no change here.

A base id that Bedrock serves only through a profile (typed by hand, saved
before this list existed, or a model AWS later stops serving on demand) is
called through the NARROWEST profile that serves it, the one routing to the
fewest regions: an id that never chose a routing is not sent further than it
must be (``us.`` before ``global.``).
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

# (region, base model id) -> the inference profile id to call it by, for models
# Bedrock serves only through a profile. Filled by every listing and every heal.
# It holds AWS's public catalogue metadata only (no key, nothing of an account),
# so it is shared by every person whose provider uses that region.
_PROFILE_FOR_BASE: dict[tuple[str, str], str] = {}

# ListInferenceProfiles is paged; a token that never ends must not hang a picker.
_MAX_PROFILE_PAGES = 50


def _arn_model_id(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]


def _arn_region(arn: str) -> str:
    parts = arn.split(":")
    return parts[3] if len(parts) > 3 else ""


def _serves_chat(summary: dict) -> bool:
    """Active, text in and out, streaming: what the agent can chat with."""
    return (
        "TEXT" in summary.get("inputModalities", [])
        and "TEXT" in summary.get("outputModalities", [])
        and summary.get("modelLifecycle", {}).get("status", "") == "ACTIVE"
        and bool(summary.get("responseStreamingSupported", False))
    )


def _entry(call_id: str, summary: dict, routing: str = "") -> dict:
    provider = summary.get("providerName", "")
    name = f"{summary.get('modelName', call_id)} ({provider})"
    return {
        "id": f"bedrock/{call_id}",
        "name": f"{name} · {routing}" if routing else name,
        "context_length": None,
        "description": f"AWS Bedrock — {provider}" + (", inference profile" if routing else ""),
    }


def bedrock_catalog(
    foundation_models: list[dict], profiles: list[dict],
) -> tuple[list[dict], dict[str, str]]:
    """The models a picker lists, and the profile to call each profile-only model by.

    ``foundation_models`` and ``profiles`` are AWS's answers
    (``modelSummaries`` of ListFoundationModels, ``inferenceProfileSummaries``
    of ListInferenceProfiles) for one region. A model served on demand is
    listed by its base id; every profile serving it is listed too, widest
    routing first, labelled with its routing (the part of the profile id before
    the base id). The second value maps each base id Bedrock serves ONLY
    through a profile to its narrowest profile.
    """
    usable = {
        s["modelId"]: s for s in foundation_models
        if isinstance(s, dict) and s.get("modelId") and _serves_chat(s)
    }

    # base id -> [(regions the profile routes to, profile id, routing label)]
    routes: dict[str, list[tuple[int, str, str]]] = {}
    for profile in profiles:
        profile_id = profile.get("inferenceProfileId", "") if isinstance(profile, dict) else ""
        if not profile_id or profile.get("status", "ACTIVE") != "ACTIVE":
            continue
        arns = [m.get("modelArn", "") for m in profile.get("models", []) if isinstance(m, dict)]
        bases = {_arn_model_id(arn) for arn in arns} & usable.keys()
        if len(bases) != 1:
            # Serves no chat model of this region, or several: nothing to call it for.
            continue
        base = bases.pop()
        routing = (profile_id[: -len(base) - 1] if profile_id.endswith("." + base)
                   else profile.get("inferenceProfileName") or profile_id)
        regions = len({_arn_region(arn) for arn in arns})
        routes.setdefault(base, []).append((regions, profile_id, routing))

    models: list[dict] = []
    profile_for: dict[str, str] = {}
    for base, summary in usable.items():
        on_demand = "ON_DEMAND" in summary.get("inferenceTypesSupported", [])
        if on_demand:
            models.append(_entry(base, summary))
        served_by = routes.get(base, [])
        for _, profile_id, routing in sorted(served_by, key=lambda r: (-r[0], r[1])):
            models.append(_entry(profile_id, summary, routing))
        if served_by and not on_demand:
            profile_for[base] = min(served_by, key=lambda r: (r[0], r[1]))[1]
    return models, profile_for


def _system_profiles(client: Any) -> list[dict]:
    profiles: list[dict] = []
    token = None
    for _ in range(_MAX_PROFILE_PAGES):
        kwargs: dict[str, Any] = {"typeEquals": "SYSTEM_DEFINED", "maxResults": 1000}
        if token:
            kwargs["nextToken"] = token
        page = client.list_inference_profiles(**kwargs)
        profiles.extend(page.get("inferenceProfileSummaries", []))
        token = page.get("nextToken")
        if not token:
            break
    return profiles


def list_bedrock_models(client: Any, region: str) -> list[dict]:
    """The chat models of ``region``, asked of AWS through the control-plane
    ``client`` (boto3 ``bedrock``); remembers the profile of each profile-only one.

    A failing ListFoundationModels raises (bad credentials, wrong region). A
    failing ListInferenceProfiles (a policy without
    ``bedrock:ListInferenceProfiles``) leaves only the on-demand models, and
    says so in the log.
    """
    foundation = client.list_foundation_models(byOutputModality="TEXT").get("modelSummaries", [])
    try:
        profiles = _system_profiles(client)
    except Exception as e:
        logger.warning(
            "Bedrock inference profiles not listed in %s (%s): only models served "
            "on demand are offered; allow bedrock:ListInferenceProfiles to list the rest.",
            region, type(e).__name__,
        )
        profiles = []
    models, profile_for = bedrock_catalog(foundation, profiles)
    for base, profile_id in profile_for.items():
        _PROFILE_FOR_BASE[(region, base)] = profile_id
    return models


def bedrock_call_id(model_id: str, region: str) -> str:
    """The id to call ``model_id`` by in ``region``: its narrowest inference
    profile when Bedrock serves it only through one and this process has seen
    that (a model listing, an earlier heal), else ``model_id`` unchanged.

    Never asks AWS, so building a model stays offline; a base id this process
    has not seen yet is fixed by ``with_inference_profile`` on its first call.
    """
    return _PROFILE_FOR_BASE.get((region, model_id), model_id)


def needs_inference_profile(exc: BaseException) -> bool:
    """Bedrock refusing a base id it serves only through an inference profile."""
    text = str(exc).lower()
    return "on-demand throughput" in text and "inference profile" in text


def with_inference_profile(llm: Any, exc: BaseException) -> Any:
    """A copy of a Bedrock chat model that calls its model through its
    narrowest inference profile, for the 400 of ``needs_inference_profile``;
    ``None`` for any other error, a model that is not Bedrock's, or a model no
    profile serves. Never mutates ``llm``.

    On the first such error for a region it lists that region's models through
    the model's own control-plane client (``bedrock_client``, built from the
    same credentials): a short blocking call, once per region per process, on a
    path that would otherwise fail outright.
    """
    if not needs_inference_profile(exc):
        return None
    model_id = getattr(llm, "model_id", None)
    client = getattr(llm, "bedrock_client", None)
    region = getattr(llm, "region_name", None) or ""
    if not isinstance(model_id, str) or not model_id or client is None:
        return None
    profile_id = _PROFILE_FOR_BASE.get((region, model_id))
    if profile_id is None:
        try:
            list_bedrock_models(client, region)
        except Exception as e:
            logger.warning(
                "Bedrock serves %s only through an inference profile, and its "
                "profiles could not be listed in %s (%s).",
                model_id, region, type(e).__name__,
            )
            return None
        profile_id = _PROFILE_FOR_BASE.get((region, model_id))
    if not profile_id or profile_id == model_id:
        return None
    try:
        return llm.model_copy(update={"model_id": profile_id})
    except Exception:
        return None
