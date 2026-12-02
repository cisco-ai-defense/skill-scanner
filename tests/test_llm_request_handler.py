# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for _sanitize_schema_for_google in LLMRequestHandler.

Verifies that the sanitizer correctly converts JSON Schema constructs
that are incompatible with the Google GenAI SDK's structured output format.
"""

import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from skill_scanner.core.analyzers.llm_request_handler import LLMRequestHandler


@pytest.fixture
def handler() -> LLMRequestHandler:
    """Build an LLMRequestHandler with a mock provider config.

    Uses MagicMock to avoid ProviderConfig side effects (Gemini SDK
    detection, API key resolution) that are irrelevant to schema
    sanitization tests.
    """
    return LLMRequestHandler(provider_config=MagicMock())


class TestSanitizeSchemaForGoogle:
    """Tests for _sanitize_schema_for_google."""

    def test_converts_nullable_union_type(self, handler: LLMRequestHandler) -> None:
        schema = {"type": ["string", "null"], "description": "optional"}
        result = handler._sanitize_schema_for_google(schema)
        assert result == {"type": "STRING", "nullable": True, "description": "optional"}

    def test_normalizes_scalar_type_case(self, handler: LLMRequestHandler) -> None:
        schema = {"type": "string", "description": "required"}
        result = handler._sanitize_schema_for_google(schema)
        assert result == {"type": "STRING", "description": "required"}

    def test_strips_additional_properties(self, handler: LLMRequestHandler) -> None:
        schema = {
            "type": "object",
            "properties": {
                "inner": {"type": "object", "additionalProperties": False, "properties": {}},
            },
            "additionalProperties": False,
        }
        result = handler._sanitize_schema_for_google(schema)
        assert "additionalProperties" not in result
        assert "additionalProperties" not in result["properties"]["inner"]

    def test_handles_nested_array_items(self, handler: LLMRequestHandler) -> None:
        schema = {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "evidence": {"type": ["string", "null"]},
                },
            },
        }
        result = handler._sanitize_schema_for_google(schema)
        assert result["items"]["properties"]["evidence"] == {
            "type": "STRING",
            "nullable": True,
        }

    @pytest.mark.parametrize(
        "json_type,expected",
        [
            ("string", "STRING"),
            ("number", "NUMBER"),
            ("integer", "INTEGER"),
            ("boolean", "BOOLEAN"),
            ("array", "ARRAY"),
            ("object", "OBJECT"),
        ],
    )
    def test_all_json_types_uppercased(self, handler: LLMRequestHandler, json_type: str, expected: str) -> None:
        result = handler._sanitize_schema_for_google({"type": json_type})
        assert result["type"] == expected

    def test_null_only_union_raises(self, handler: LLMRequestHandler) -> None:
        with pytest.raises(NotImplementedError, match="null-only types"):
            handler._sanitize_schema_for_google({"type": ["null"]})

    def test_scalar_null_type_raises(self, handler: LLMRequestHandler) -> None:
        with pytest.raises(NotImplementedError, match="null-only types"):
            handler._sanitize_schema_for_google({"type": "null"})

    def test_multi_type_union_raises(self, handler: LLMRequestHandler) -> None:
        with pytest.raises(NotImplementedError, match="multi-type unions"):
            handler._sanitize_schema_for_google({"type": ["string", "number"]})

    def test_multi_type_nullable_union_raises(self, handler: LLMRequestHandler) -> None:
        with pytest.raises(NotImplementedError, match="multi-type unions"):
            handler._sanitize_schema_for_google({"type": ["string", "number", "null"]})

    def test_shipped_response_schema(self, handler: LLMRequestHandler) -> None:
        """Verify sanitization of the actual llm_response_schema.json shipped with the package."""
        schema_path = (
            Path(__file__).resolve().parents[1] / "skill_scanner" / "data" / "prompts" / "llm_response_schema.json"
        )
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        result = handler._sanitize_schema_for_google(schema)

        finding_props = result["properties"]["findings"]["items"]["properties"]

        for field in ("aisubtech", "location", "evidence", "remediation"):
            assert finding_props[field]["type"] == "STRING", f"{field} type not normalized"
            assert finding_props[field]["nullable"] is True, f"{field} not marked nullable"

        assert finding_props["severity"]["type"] == "STRING"
        assert "nullable" not in finding_props["severity"]

        assert "additionalProperties" not in result
        assert "additionalProperties" not in result["properties"]["findings"]["items"]


class TestDropParams:
    """Regression: acompletion must be called with drop_params=True for model compatibility."""

    @pytest.mark.asyncio
    async def test_acompletion_called_with_drop_params(self):
        """LLMRequestHandler._make_litellm_request must pass drop_params=True."""
        from unittest.mock import AsyncMock, MagicMock, patch

        from skill_scanner.core.analyzers.llm_provider_config import ProviderConfig
        from skill_scanner.core.analyzers.llm_request_handler import LLMRequestHandler

        provider_config = MagicMock(spec=ProviderConfig)
        provider_config.model = "gpt-5.4-2026-03-05"
        provider_config.use_google_sdk = False
        provider_config.get_request_params.return_value = {"api_key": "test-key"}

        handler = LLMRequestHandler(
            provider_config=provider_config,
            temperature=0.0,
        )
        handler.response_schema = None  # disable structured output for simplicity

        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[
            0
        ].message.content = '{"findings": [], "overall_assessment": "safe", "primary_threats": []}'

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            new_callable=AsyncMock,
        ) as mock_acompletion:
            mock_acompletion.return_value = mock_response
            await handler.make_request([{"role": "user", "content": "test"}])

        assert mock_acompletion.called, "acompletion should have been called"
        call_kwargs = mock_acompletion.call_args
        kwargs = call_kwargs.kwargs if call_kwargs.kwargs else call_kwargs[1]
        assert kwargs.get("drop_params") is True, f"acompletion must be called with drop_params=True, got: {kwargs}"

    @pytest.mark.asyncio
    async def test_forwards_provider_user_param_to_acompletion(self):
        """LLMRequestHandler forwards the optional provider request params unchanged."""
        from skill_scanner.core.analyzers.llm_provider_config import ProviderConfig
        from skill_scanner.core.analyzers.llm_request_handler import LLMRequestHandler

        raw_user = '{"appkey":"test-appkey"}'
        provider_config = MagicMock(spec=ProviderConfig)
        provider_config.model = "gpt-5-nano"
        provider_config.use_google_sdk = False
        provider_config.get_request_params.return_value = {"api_key": "test-key", "user": raw_user}

        handler = LLMRequestHandler(provider_config=provider_config, temperature=0.0)
        handler.response_schema = None

        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = '{"findings": []}'

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            new_callable=AsyncMock,
        ) as mock_acompletion:
            mock_acompletion.return_value = mock_response
            await handler.make_request([{"role": "user", "content": "test"}])

        kwargs = mock_acompletion.call_args.kwargs
        assert kwargs["user"] == raw_user
        assert kwargs.get("drop_params") is True


class TestLiteLLMRequestFallback:
    """Tests for switching from json_schema to plain JSON output."""

    @pytest.fixture
    def litellm_handler(self) -> LLMRequestHandler:
        provider_config = MagicMock()
        provider_config.model = "gpt-4o"
        provider_config.use_google_sdk = False
        provider_config.get_request_params.return_value = {}
        return LLMRequestHandler(provider_config=provider_config, max_retries=0)

    @staticmethod
    def _mock_litellm_response(content: str) -> MagicMock:
        response = MagicMock()
        response.choices = [MagicMock(message=MagicMock(content=content))]
        return response

    @pytest.mark.asyncio
    async def test_falls_back_to_json_object_when_backend_rejects_schema(self, litellm_handler: LLMRequestHandler):
        error = RuntimeError("Azure error: Missing required parameter: 'response_format.json_schema'.")
        plain_json_response = TestLiteLLMRequestFallback._mock_litellm_response(
            '{"overall_assessment":"unsafe","findings":[]}'
        )

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=[error, plain_json_response]),
        ) as mocked_acompletion:
            result = await litellm_handler.make_request([{"role": "user", "content": "Scan this"}], context="demo")

        assert result == '{"overall_assessment":"unsafe","findings":[]}'
        assert mocked_acompletion.await_count == 2
        assert mocked_acompletion.await_args_list[0].kwargs["response_format"]["type"] == "json_schema"
        assert mocked_acompletion.await_args_list[1].kwargs["response_format"]["type"] == "json_object"
        assert litellm_handler._use_plain_json_output is True

    @pytest.mark.asyncio
    async def test_transient_error_on_json_fallback_uses_remaining_retry_budget(
        self, litellm_handler: LLMRequestHandler
    ):
        litellm_handler.max_retries = 1
        schema_error = RuntimeError("Missing required parameter: 'response_format.json_schema'")
        transient_error = RuntimeError("HTTP 502 Bad Gateway")
        ok = self._mock_litellm_response('{"overall_assessment":"safe","findings":[]}')

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=[schema_error, transient_error, ok]),
        ) as completion:
            result = await litellm_handler.make_request([{"role": "user", "content": "Scan this"}], context="demo")

        assert result == '{"overall_assessment":"safe","findings":[]}'
        assert [call.kwargs["response_format"]["type"] for call in completion.await_args_list] == [
            "json_schema",
            "json_object",
            "json_object",
        ]

    @pytest.mark.asyncio
    async def test_force_json_object_env_skips_schema_attempt(self, litellm_handler: LLMRequestHandler):
        plain_json_response = TestLiteLLMRequestFallback._mock_litellm_response(
            '{"overall_assessment":"unsafe","findings":[]}'
        )

        with (
            patch.dict(os.environ, {"SKILL_SCANNER_LLM_FORCE_JSON_OBJECT": "1"}, clear=False),
            patch(
                "skill_scanner.core.analyzers.llm_request_handler.acompletion",
                AsyncMock(return_value=plain_json_response),
            ) as mocked_acompletion,
        ):
            forced_handler = LLMRequestHandler(provider_config=litellm_handler.provider_config, max_retries=0)
            result = await forced_handler.make_request([{"role": "user", "content": "Scan this"}], context="demo")

        assert result == '{"overall_assessment":"unsafe","findings":[]}'
        assert mocked_acompletion.await_count == 1
        assert mocked_acompletion.await_args_list[0].kwargs["response_format"]["type"] == "json_object"


class TestTransientErrorRetry:
    """Transient provider errors (overloaded/503/timeout) are retried, not fatal."""

    @pytest.fixture
    def handler(self) -> LLMRequestHandler:
        provider_config = MagicMock()
        provider_config.model = "gpt-4o"
        provider_config.use_google_sdk = False
        provider_config.get_request_params.return_value = {}
        return LLMRequestHandler(provider_config=provider_config, max_retries=2, rate_limit_delay=0)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "message",
        [
            "Overloaded",
            "503 Service Unavailable",
            "HTTP 502 Bad Gateway",
            "HTTP 504 Gateway Timeout",
            "HTTP 529",
            "Request timed out",
        ],
    )
    async def test_retries_transient_error_then_succeeds(self, handler: LLMRequestHandler, message: str):
        ok = MagicMock()
        ok.choices = [MagicMock(message=MagicMock(content="{}"))]

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=[RuntimeError(message), ok]),
        ) as mocked:
            result = await handler.make_request([{"role": "user", "content": "x"}], context="demo")

        assert result == "{}"
        assert mocked.await_count == 2

    @pytest.mark.asyncio
    async def test_retries_litellm_status_without_status_in_message(self, handler: LLMRequestHandler, caplog):
        from litellm.exceptions import ServiceUnavailableError

        error = ServiceUnavailableError(
            message="AzureException ServiceUnavailableError - upstream failed api_key=PRIVATE_LOG_TOKEN",
            llm_provider="azure",
            model="deployment",
        )
        assert "503" not in str(error)
        ok = MagicMock()
        ok.choices = [MagicMock(message=MagicMock(content="{}"))]

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=[error, ok]),
        ) as mocked:
            result = await handler.make_request([{"role": "user", "content": "x"}], context="demo")

        assert result == "{}"
        assert mocked.await_count == 2
        assert "PRIVATE_LOG_TOKEN" not in caplog.text

    @pytest.mark.asyncio
    async def test_retries_litellm_overload_status(self, handler: LLMRequestHandler):
        from litellm.exceptions import APIError

        error = APIError(status_code=529, message="Upstream error", llm_provider="openai", model="deployment")
        ok = MagicMock()
        ok.choices = [MagicMock(message=MagicMock(content="{}"))]

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=[error, ok]),
        ) as mocked:
            result = await handler.make_request([{"role": "user", "content": "x"}], context="demo")

        assert result == "{}"
        assert mocked.await_count == 2

    @pytest.mark.asyncio
    async def test_retries_empty_timeout_by_exception_type(self, handler: LLMRequestHandler):
        ok = MagicMock()
        ok.choices = [MagicMock(message=MagicMock(content="{}"))]

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=[TimeoutError(), ok]),
        ) as mocked:
            result = await handler.make_request([{"role": "user", "content": "x"}], context="demo")

        assert result == "{}"
        assert mocked.await_count == 2

    @pytest.mark.asyncio
    async def test_permanent_status_is_not_retried_despite_message(self, handler: LLMRequestHandler):
        error = RuntimeError("Service Unavailable")
        error.status_code = 401

        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=error),
        ) as mocked:
            with pytest.raises(RuntimeError):
                await handler.make_request([{"role": "user", "content": "x"}], context="demo")

        assert mocked.await_count == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize("message", ["invalid api key", "invalid model: max_output_tokens=503"])
    async def test_non_transient_error_is_not_retried(self, handler: LLMRequestHandler, message: str):
        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=RuntimeError(message)),
        ) as mocked:
            with pytest.raises(RuntimeError):
                await handler.make_request([{"role": "user", "content": "x"}], context="demo")

        assert mocked.await_count == 1

    @pytest.mark.asyncio
    async def test_exhausted_retry_does_not_log_provider_error_text(self, handler: LLMRequestHandler, caplog):
        handler.max_retries = 0
        error = RuntimeError("HTTP 502 Bad Gateway: api_key=PRIVATE_LOG_TOKEN")
        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=error),
        ):
            with pytest.raises(RuntimeError):
                await handler.make_request([{"role": "user", "content": "x"}], context="demo")

        assert "PRIVATE_LOG_TOKEN" not in caplog.text
        assert "RuntimeError" in caplog.text


class TestTokenUsageHelpers:
    """Token extraction helpers and handler.last_usage state."""

    @pytest.fixture
    def litellm_handler(self) -> LLMRequestHandler:
        provider_config = MagicMock()
        provider_config.model = "gpt-4o"
        provider_config.use_google_sdk = False
        provider_config.get_request_params.return_value = {}
        return LLMRequestHandler(provider_config=provider_config, max_retries=0)

    @staticmethod
    def _litellm_response(content: str, prompt: int = 0, completion: int = 0, total: int = 0) -> MagicMock:
        response = MagicMock()
        response.choices = [MagicMock(message=MagicMock(content=content))]
        response.usage = MagicMock(prompt_tokens=prompt, completion_tokens=completion, total_tokens=total)
        return response

    def test_empty_token_usage_returns_zeros(self) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _empty_token_usage

        u = _empty_token_usage()
        assert u == {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}

    def test_extract_token_usage_reads_litellm_fields(self) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_token_usage

        response = self._litellm_response("ok", prompt=100, completion=40, total=140)
        u = _extract_token_usage(response)
        assert u == {"input_tokens": 100, "output_tokens": 40, "total_tokens": 140}

    def test_extract_token_usage_computes_total_when_absent(self) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_token_usage

        response = self._litellm_response("ok", prompt=50, completion=10, total=0)
        u = _extract_token_usage(response)
        assert u["total_tokens"] == 60

    def test_extract_token_usage_returns_zeros_when_no_usage_attr(self) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_token_usage

        response = MagicMock(spec=[])  # no .usage attribute
        u = _extract_token_usage(response)
        assert u == {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}

    def test_add_token_usage_accumulates_in_place(self) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _add_token_usage, _empty_token_usage

        total = _empty_token_usage()
        _add_token_usage(total, {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15})
        _add_token_usage(total, {"input_tokens": 20, "output_tokens": 8, "total_tokens": 28})
        assert total == {"input_tokens": 30, "output_tokens": 13, "total_tokens": 43}

    @pytest.mark.asyncio
    async def test_make_request_populates_last_usage(self, litellm_handler: LLMRequestHandler) -> None:
        response = self._litellm_response('{"findings":[]}', prompt=200, completion=80, total=280)
        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(return_value=response),
        ):
            await litellm_handler.make_request([{"role": "user", "content": "scan"}])

        assert litellm_handler.last_usage == {"input_tokens": 200, "output_tokens": 80, "total_tokens": 280}

    @pytest.mark.asyncio
    async def test_make_request_resets_last_usage_between_calls(self, litellm_handler: LLMRequestHandler) -> None:
        first = self._litellm_response('{"findings":[]}', prompt=100, completion=40, total=140)
        second = self._litellm_response('{"findings":[]}', prompt=50, completion=20, total=70)
        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(side_effect=[first, second]),
        ):
            await litellm_handler.make_request([{"role": "user", "content": "first"}])
            assert litellm_handler.last_usage["input_tokens"] == 100
            await litellm_handler.make_request([{"role": "user", "content": "second"}])
            assert litellm_handler.last_usage["input_tokens"] == 50

    @pytest.mark.asyncio
    async def test_make_request_last_usage_zero_when_provider_omits_usage(
        self, litellm_handler: LLMRequestHandler
    ) -> None:
        response = MagicMock()
        response.choices = [MagicMock(message=MagicMock(content='{"findings":[]}}'))]
        response.usage = None
        with patch(
            "skill_scanner.core.analyzers.llm_request_handler.acompletion",
            AsyncMock(return_value=response),
        ):
            await litellm_handler.make_request([{"role": "user", "content": "scan"}])

        assert litellm_handler.last_usage == {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}


class TestExtractGoogleSdkTokenUsage:
    """Tests for _extract_google_sdk_token_usage."""

    def test_reads_google_sdk_fields(self) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_google_sdk_token_usage

        response = MagicMock()
        response.usage_metadata = SimpleNamespace(
            prompt_token_count=120, candidates_token_count=45, total_token_count=165
        )
        u = _extract_google_sdk_token_usage(response)
        assert u == {"input_tokens": 120, "output_tokens": 45, "total_tokens": 165}

    def test_computes_total_when_absent(self) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_google_sdk_token_usage

        response = MagicMock()
        response.usage_metadata = SimpleNamespace(prompt_token_count=50, candidates_token_count=10, total_token_count=0)
        u = _extract_google_sdk_token_usage(response)
        assert u["total_tokens"] == 60

    @pytest.mark.parametrize("total", [None, 0, 205])
    def test_total_includes_tool_use_and_preserves_provider_total(self, total: int | None) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_google_sdk_token_usage

        response = SimpleNamespace(
            usage_metadata=SimpleNamespace(
                prompt_token_count=120,
                candidates_token_count=45,
                thoughts_token_count=30,
                tool_use_prompt_token_count=10,
                total_token_count=total,
            )
        )

        assert _extract_google_sdk_token_usage(response) == {
            "input_tokens": 120,
            "output_tokens": 75,
            "total_tokens": 205,
        }

    @pytest.mark.parametrize("thoughts", [None, 0, 30])
    @pytest.mark.parametrize("total", [None, 0, 195])
    def test_includes_thinking_tokens(self, thoughts: int | None, total: int | None) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_google_sdk_token_usage

        response = SimpleNamespace(
            usage_metadata=SimpleNamespace(
                prompt_token_count=120,
                candidates_token_count=45,
                thoughts_token_count=thoughts,
                total_token_count=total,
            )
        )
        assert _extract_google_sdk_token_usage(response) == {
            "input_tokens": 120,
            "output_tokens": 45 + (thoughts or 0),
            "total_tokens": total or 165 + (thoughts or 0),
        }

    @pytest.mark.parametrize("tool_use", [None, 0, 10])
    def test_does_not_double_count_inclusive_candidates(self, tool_use: int | None) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_google_sdk_token_usage

        total = 195 + (tool_use or 0)
        response = SimpleNamespace(
            usage_metadata=SimpleNamespace(
                prompt_token_count=120,
                candidates_token_count=75,
                thoughts_token_count=30,
                tool_use_prompt_token_count=tool_use,
                total_token_count=total,
            )
        )
        assert _extract_google_sdk_token_usage(response) == {
            "input_tokens": 120,
            "output_tokens": 75,
            "total_tokens": total,
        }

    def test_returns_zeros_when_no_usage_metadata(self) -> None:
        from skill_scanner.core.analyzers.llm_request_handler import _extract_google_sdk_token_usage

        response = MagicMock(spec=[])  # no .usage_metadata attribute
        u = _extract_google_sdk_token_usage(response)
        assert u == {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}


class TestGoogleSdkRequestTokenUsage:
    """Token usage extraction for the Google GenAI SDK request path.

    _make_google_sdk_request talks to the google-genai SDK directly (not
    LiteLLM), so it needs its own usage extraction call. These tests mock the
    module-level ``genai`` object rather than requiring google-genai to be
    installed.
    """

    @pytest.fixture
    def google_handler(self) -> LLMRequestHandler:
        provider_config = MagicMock()
        provider_config.model = "gemini-2.0-flash"
        provider_config.use_google_sdk = True
        provider_config.api_key = "test-key"
        provider_config.get_request_params.return_value = {}
        handler = LLMRequestHandler(provider_config=provider_config, max_retries=0)
        handler.response_schema = None  # disable structured output for simplicity
        return handler

    @staticmethod
    def _google_response(text: str, prompt: int = 0, candidates: int = 0, total: int = 0) -> MagicMock:
        response = MagicMock()
        response.text = text
        response.usage_metadata = SimpleNamespace(
            prompt_token_count=prompt, candidates_token_count=candidates, total_token_count=total
        )
        return response

    @pytest.mark.asyncio
    async def test_make_request_populates_last_usage_for_google_sdk(self, google_handler: LLMRequestHandler) -> None:
        response = self._google_response('{"findings":[]}', prompt=300, candidates=90, total=390)
        mock_genai = MagicMock()
        mock_genai.Client.return_value.models.generate_content.return_value = response

        with patch("skill_scanner.core.analyzers.llm_request_handler.genai", mock_genai):
            result = await google_handler.make_request([{"role": "user", "content": "scan"}])

        assert result == '{"findings":[]}'
        assert google_handler.last_usage == {"input_tokens": 300, "output_tokens": 90, "total_tokens": 390}

    @pytest.mark.asyncio
    async def test_make_request_last_usage_zero_when_google_sdk_omits_usage(
        self, google_handler: LLMRequestHandler
    ) -> None:
        response = MagicMock(spec=["text"])
        response.text = '{"findings":[]}'
        mock_genai = MagicMock()
        mock_genai.Client.return_value.models.generate_content.return_value = response

        with patch("skill_scanner.core.analyzers.llm_request_handler.genai", mock_genai):
            await google_handler.make_request([{"role": "user", "content": "scan"}])

        assert google_handler.last_usage == {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
