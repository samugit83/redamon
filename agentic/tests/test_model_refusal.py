"""A model's safety refusal is reported as one, never as unparseable JSON (issue #262).

Claude Opus 5.5's cyber classifier declines some requests with an HTTP 200
whose ``stop_reason`` is ``refusal`` and whose content is empty. The scope
guardrail, the attack-path classifier and the recon /llm/* endpoints read only
the text, found none, retried the same request three times and reported "no
parseable JSON". These tests feed that answer through the real code and assert
it raises ``ModelRefusalError`` once, unretried, in words a person can act on.

Run inside the agent image:
    ./agentic/run_tests.sh tests/test_model_refusal.py
"""

from __future__ import annotations

import os
import sys
import unittest
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

_agentic_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _agentic_dir)

from langchain_core.messages import AIMessage  # noqa: E402

from orchestrator_helpers.llm_retry import (  # noqa: E402
    ModelRefusalError,
    RateLimitWaiter,
    ainvoke_through_rate_limits,
    describe_llm_failure,
    heal_llm_param_error,
    is_transient_llm_error,
    llm_error_reason,
    model_refusal,
    raise_if_refused,
    retry_llm_call,
)


def _refusal(category="cyber", content=None) -> AIMessage:
    return AIMessage(
        content=[] if content is None else content,
        response_metadata={
            "stop_reason": "refusal",
            "stop_details": {"type": "refusal", "category": category, "explanation": None},
        },
    )


_VERDICT = AIMessage(content='{"allowed": true, "reason": "lab domain"}',
                     response_metadata={"stop_reason": "end_turn"})


class ModelRefusalDetectionTests(unittest.TestCase):

    def test_an_answer_is_not_a_refusal(self):
        self.assertIsNone(model_refusal(_VERDICT))
        self.assertIsNone(model_refusal(AIMessage(content="x")))
        # Tests across the suite answer with MagicMocks: their metadata is no dict.
        self.assertIsNone(model_refusal(MagicMock(content="x")))
        self.assertIs(raise_if_refused(_VERDICT), _VERDICT)

    def test_refusal_carries_its_category(self):
        err = model_refusal(_refusal("cyber"))
        self.assertIsInstance(err, ModelRefusalError)
        self.assertEqual(err.category, "cyber")
        self.assertIn("category cyber", str(err))
        self.assertIn("Choose another model", str(err))

    def test_partial_output_before_a_refusal_is_still_a_refusal(self):
        partial = _refusal(content=[{"type": "text", "text": '{"allowed": tr'}])
        with self.assertRaises(ModelRefusalError):
            raise_if_refused(partial)

    def test_category_outside_the_fixed_vocabulary_is_dropped(self):
        for odd in ("Cyber", "../etc/passwd", "x" * 41, 7, None):
            err = model_refusal(_refusal(odd))
            self.assertIsNone(err.category, odd)
            self.assertIn("no category given", str(err))
        bare = AIMessage(content=[], response_metadata={"stop_reason": "refusal"})
        self.assertIsNone(model_refusal(bare).category)

    def test_refusal_is_never_retried_or_healed(self):
        err = ModelRefusalError("cyber")
        self.assertTrue(err.no_retry)
        self.assertFalse(is_transient_llm_error(err))
        from llm_builder import provider_error_kind
        self.assertIsNone(provider_error_kind(err))
        self.assertIsNone(heal_llm_param_error(MagicMock(), err))

    def test_failure_words_name_the_refusal(self):
        err = ModelRefusalError("cyber")
        self.assertEqual(llm_error_reason(err), "llm_error: ModelRefusalError (declined, cyber)")
        self.assertEqual(describe_llm_failure(err),
                         "the model's safety filter declined the request (category cyber)")
        self.assertEqual(describe_llm_failure(ModelRefusalError()),
                         "the model's safety filter declined the request")


class LangChainAnthropicShapeTests(unittest.TestCase):
    """The detection reads where langchain-anthropic puts the API's stop_reason."""

    def _format(self, **api_fields):
        try:
            from anthropic.types import Message
            from langchain_anthropic import ChatAnthropic
        except ImportError as exc:  # pragma: no cover - the agent image has both
            self.skipTest(f"langchain-anthropic not installed: {exc}")
        data = Message.model_validate({
            "id": "msg_test", "type": "message", "role": "assistant",
            "model": "claude-opus-5-5", "stop_sequence": None,
            "usage": {"input_tokens": 900, "output_tokens": 0}, **api_fields,
        })
        llm = ChatAnthropic(model="claude-opus-5-5", api_key="sk-ant-test", max_tokens=16384)
        return llm._format_output(data).generations[0].message

    def test_api_refusal_before_output_is_detected(self):
        msg = self._format(content=[], stop_reason="refusal",
                           stop_details={"type": "refusal", "category": "cyber", "explanation": None})
        self.assertEqual(model_refusal(msg).category, "cyber")

    def test_thinking_then_text_answer_passes(self):
        msg = self._format(
            content=[{"type": "thinking", "thinking": "", "signature": "sig"},
                     {"type": "text", "text": '{"allowed": true, "reason": "lab"}'}],
            stop_reason="end_turn", stop_details=None)
        self.assertIsNone(model_refusal(msg))


class SharedCallHelperTests(unittest.IsolatedAsyncioTestCase):

    async def test_retry_llm_call_raises_on_the_first_refusal(self):
        llm = MagicMock()
        llm.ainvoke = AsyncMock(return_value=_refusal())
        with patch("orchestrator_helpers.llm_retry.asyncio.sleep", new_callable=AsyncMock):
            with self.assertRaises(ModelRefusalError):
                await retry_llm_call(llm, ["m"], label="think")
        self.assertEqual(llm.ainvoke.await_count, 1)

    async def test_ainvoke_through_rate_limits_raises_the_refusal(self):
        llm = MagicMock()
        llm.ainvoke = AsyncMock(return_value=_refusal())
        with self.assertRaises(ModelRefusalError):
            await ainvoke_through_rate_limits(llm, ["m"], waiter=RateLimitWaiter("guardrail"))
        self.assertEqual(llm.ainvoke.await_count, 1)


class GuardrailAndClassifierTests(unittest.IsolatedAsyncioTestCase):

    async def test_guardrail_raises_the_refusal_after_one_call(self):
        from orchestrator_helpers.guardrail import _invoke_guardrail
        llm = MagicMock()
        llm.ainvoke = AsyncMock(return_value=_refusal())
        with patch("orchestrator_helpers.guardrail.asyncio.sleep", new_callable=AsyncMock):
            with self.assertRaises(ModelRefusalError) as caught:
                await _invoke_guardrail(llm, "Target domain: shop.acme-lab.test")
        self.assertEqual(llm.ainvoke.await_count, 1)
        # This text is what the "Scope Guardrail: Check Failed" message shows.
        self.assertIn("declined this request", str(caught.exception))
        self.assertNotIn("parseable JSON", str(caught.exception))

    async def test_guardrail_still_reads_a_verdict(self):
        from orchestrator_helpers.guardrail import _invoke_guardrail
        llm = MagicMock()
        llm.ainvoke = AsyncMock(return_value=_VERDICT)
        self.assertEqual(await _invoke_guardrail(llm, "p"),
                         {"allowed": True, "reason": "lab domain"})

    async def test_classifier_takes_its_default_after_one_call(self):
        from orchestrator_helpers.phase import classify_attack_path
        llm = MagicMock()
        llm.ainvoke = AsyncMock(return_value=_refusal())
        with patch("orchestrator_helpers.phase.asyncio.sleep", new_callable=AsyncMock):
            result = await classify_attack_path(llm, "summarize the recon results")
        self.assertEqual(result, ("cve_exploit", "informational", None, None, []))
        self.assertEqual(llm.ainvoke.await_count, 1)


class _RefusingLLM:
    def __init__(self):
        self.calls = 0

    async def ainvoke(self, messages):
        self.calls += 1
        return _refusal()


class EndpointTests(unittest.TestCase):
    MASTER = "refusal-test-master-key"

    @classmethod
    def setUpClass(cls):
        @asynccontextmanager
        async def fake_lifespan(_app):
            yield
        with patch("api.lifespan", fake_lifespan):
            import api as api_module
            cls.api = api_module
            from fastapi.testclient import TestClient
            cls.TestClient = TestClient

    def test_waf_classify_reports_the_refusal_not_non_json(self):
        llm = _RefusingLLM()
        with patch.object(self.api, "_build_llm_with_model_for_user", return_value=llm), \
                patch.dict(os.environ, {"INTERNAL_API_KEY": self.MASTER}):
            resp = self.TestClient(self.api.app).post(
                "/llm/waf-classify",
                json={"url": "http://shop.acme-lab.test/", "status_code": 403,
                      "response_time_ms": 10, "headers": {"Server": "nginx"},
                      "body_sample": "<h1>403</h1>", "model": "claude-opus-5-5"},
                headers={"x-internal-key": self.MASTER})
        self.assertEqual(resp.status_code, 502)
        self.assertIn("declined this request", resp.json()["error"])
        self.assertNotIn("non-JSON", resp.json()["error"])
        self.assertEqual(llm.calls, 1)

    def test_feature_call_answers_model_refused(self):
        import asyncio
        response, failure = asyncio.run(self.api._invoke_feature_llm(
            "Command whisperer", "claude-opus-5-5", _RefusingLLM(), ["m"]))
        self.assertIsNone(response)
        self.assertEqual(failure.status_code, 502)
        import json
        body = json.loads(failure.body)
        self.assertEqual(body["code"], "model_refused")
        self.assertIn("category cyber", body["error"])


if __name__ == "__main__":
    unittest.main()
