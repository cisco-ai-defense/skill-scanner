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

"""End-to-end regression tests for Runcrate provider integration."""

from __future__ import annotations

import json
import os
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from skill_scanner.core.analyzers.adjudicator import Adjudicator
from skill_scanner.core.analyzers.behavioral.alignment.alignment_llm_client import AlignmentLLMClient
from skill_scanner.core.analyzers.llm_analyzer import LLMAnalyzer
from skill_scanner.core.analyzers.llm_provider_config import ProviderConfig
from skill_scanner.core.analyzers.meta_analyzer import MetaAnalyzer

DEFAULT_MODEL = "deepseek-ai/DeepSeek-V4-Flash"
RUNCRATE_BASE_URL = "https://api.runcrate.ai/v1"


def test_environment_provider_selects_runcrate_default_model() -> None:
    """An environment-only provider must select the Runcrate default."""
    with patch.dict(
        os.environ,
        {
            "SKILL_SCANNER_LLM_PROVIDER": "runcrate",
            "SKILL_SCANNER_LLM_API_KEY": "test-key",
        },
        clear=True,
    ):
        analyzer = LLMAnalyzer()

    assert analyzer.model == f"openai/{DEFAULT_MODEL}"
    assert analyzer.provider_config.get_request_params() == {
        "api_key": "test-key",
        "api_base": RUNCRATE_BASE_URL,
    }


def test_runcrate_model_prefix_routes_via_openai_adapter() -> None:
    """The runcrate/ prefix routes through LiteLLM's OpenAI adapter with the default endpoint."""
    analyzer = LLMAnalyzer(
        model=f"runcrate/{DEFAULT_MODEL}",
        api_key="test-key",
    )

    assert analyzer.model == f"openai/{DEFAULT_MODEL}"
    assert analyzer.provider_config.is_runcrate
    assert analyzer.provider_config.get_request_params() == {
        "api_key": "test-key",
        "api_base": RUNCRATE_BASE_URL,
    }


def test_runcrate_provider_override_with_bare_model_uses_default_endpoint() -> None:
    """The explicit runcrate provider maps a bare model id to the OpenAI adapter."""
    analyzer = LLMAnalyzer(
        model="meta-llama/Llama-3.3-70B-Instruct-Turbo",
        provider="runcrate",
        api_key="test-key",
    )

    assert analyzer.model == "openai/meta-llama/Llama-3.3-70B-Instruct-Turbo"
    assert analyzer.provider_config.get_request_params()["api_base"] == RUNCRATE_BASE_URL


def test_runcrate_custom_base_url_overrides_default_endpoint() -> None:
    """An explicit base_url overrides the Runcrate default endpoint."""
    analyzer = LLMAnalyzer(
        model=f"runcrate/{DEFAULT_MODEL}",
        api_key="test-key",
        base_url="https://runcrate.internal/v1",
    )

    assert analyzer.provider_config.get_request_params() == {
        "api_key": "test-key",
        "api_base": "https://runcrate.internal/v1",
    }


def test_runcrate_preserves_existing_openai_adapter_prefix() -> None:
    """An already-normalized model must not become ``openai/openai/...``."""
    analyzer = LLMAnalyzer(
        model=f"openai/{DEFAULT_MODEL}",
        provider="runcrate",
        api_key="test-key",
    )

    assert analyzer.model == f"openai/{DEFAULT_MODEL}"


@pytest.mark.parametrize(
    "downstream",
    ["google/gemini-2.5-pro", "google/vertex-model", "azure/gpt-4o"],
)
def test_runcrate_not_hijacked_by_downstream_model_name(downstream: str) -> None:
    """The runcrate prefix wins over native gemini/vertex/azure substring detection."""
    config = ProviderConfig(model=f"runcrate/{downstream}", api_key="test-key")

    assert config.is_runcrate
    assert not (config.is_gemini or config.is_vertex or config.is_azure)
    assert config.model == f"openai/{downstream}"
    assert config.get_request_params()["api_base"] == RUNCRATE_BASE_URL


@pytest.mark.asyncio
async def test_meta_analyzer_uses_runcrate_adapter_and_endpoint() -> None:
    """Meta-analysis must use the same normalized route as primary analysis."""
    with patch.dict(
        os.environ,
        {
            "SKILL_SCANNER_LLM_PROVIDER": "runcrate",
            "SKILL_SCANNER_LLM_API_KEY": "test-key",
        },
        clear=True,
    ):
        analyzer = MetaAnalyzer()

    response = MagicMock()
    response.choices = [MagicMock()]
    response.choices[0].message.content = "{}"
    with patch(
        "skill_scanner.core.analyzers.meta_analyzer.acompletion",
        new_callable=AsyncMock,
        return_value=response,
    ) as mock_acompletion:
        await analyzer._make_llm_request("system", "user")

    assert analyzer.model == f"openai/{DEFAULT_MODEL}"
    kwargs = mock_acompletion.call_args.kwargs
    assert kwargs["model"] == f"openai/{DEFAULT_MODEL}"
    assert kwargs["api_key"] == "test-key"
    assert kwargs["api_base"] == RUNCRATE_BASE_URL


def test_adjudicator_uses_runcrate_adapter_and_endpoint() -> None:
    """Adjudication must not send LiteLLM the unrecognized Runcrate prefix."""
    with patch.dict(
        os.environ,
        {
            "SKILL_SCANNER_LLM_PROVIDER": "runcrate",
            "SKILL_SCANNER_LLM_API_KEY": "test-key",
        },
        clear=True,
    ):
        adjudicator = Adjudicator(max_retries=0)

    response = {
        "choices": [
            {
                "message": {
                    "content": '{"verdict":"real","confidence":5,"reason":"test"}',
                }
            }
        ]
    }
    with patch("litellm.completion", return_value=response) as mock_completion:
        result = adjudicator._call_llm("test prompt")

    assert result == {"verdict": "real", "confidence": 5, "reason": "test"}
    kwargs = mock_completion.call_args.kwargs
    assert kwargs["model"] == f"openai/{DEFAULT_MODEL}"
    assert kwargs["api_key"] == "test-key"
    assert kwargs["api_base"] == RUNCRATE_BASE_URL


@pytest.mark.asyncio
async def test_alignment_client_uses_shared_runcrate_provider_config() -> None:
    """The behavioral alignment client must resolve the Runcrate key and endpoint via ProviderConfig."""
    with patch.dict(os.environ, {}, clear=True):
        client = AlignmentLLMClient(
            model=f"runcrate/{DEFAULT_MODEL}",
            api_key="test-key",
        )

    response = MagicMock()
    response.choices = [MagicMock(message=MagicMock(content="{}"))]
    with patch(
        "skill_scanner.core.analyzers.behavioral.alignment.alignment_llm_client.acompletion",
        new_callable=AsyncMock,
        return_value=response,
    ) as mock_acompletion:
        assert await client._make_llm_request("test") == "{}"
    kwargs = mock_acompletion.call_args.kwargs
    assert kwargs["model"] == f"openai/{DEFAULT_MODEL}"
    assert kwargs["api_key"] == "test-key"
    assert kwargs["api_base"] == RUNCRATE_BASE_URL


@pytest.mark.parametrize(
    ("model", "provider", "message"),
    [
        (f"runcrate/{DEFAULT_MODEL}", "ollama", "Ollama runs locally"),
        ("ollama/llama2", "runcrate", "Ollama runs locally"),
        (f"runcrate/{DEFAULT_MODEL}", "apple-fm", "Apple Foundation Models run on-device"),
        ("apple-fm/system", "runcrate", "Apple Foundation Models run on-device"),
    ],
)
def test_runcrate_rejects_local_selection(model: str, provider: str, message: str) -> None:
    """A local Ollama or Apple FM selection must never route skill content to Runcrate."""
    with pytest.raises(ValueError, match=message):
        ProviderConfig(model=model, provider=provider, api_key="test-key")


@pytest.mark.parametrize(
    ("model", "provider"),
    [
        (f"runcrate/{DEFAULT_MODEL}", "ollama"),
        ("ollama/llama2", "runcrate"),
        ("bedrock-mantle/gemma-4", "ollama"),
        ("ollama/llama2", "bedrock-mantle"),
        ("orcarouter/anthropic/claude-sonnet-5", "ollama"),
        ("ollama/llama2", "orcarouter"),
        ("openrouter/openai/gpt-5.6-sol", "ollama"),
        ("ollama/llama2", "openrouter"),
        ("openrouter/openai/gpt-5.6-sol", "apple-fm"),
        ("apple-fm/system", "orcarouter"),
    ],
)
def test_local_remote_conflict_is_rejected_before_endpoint_selection(model: str, provider: str) -> None:
    """Every local/remote provider and model combination fails before a route is chosen."""
    with pytest.raises(ValueError, match="cannot be combined"):
        ProviderConfig(model=model, provider=provider, api_key="test-key")


@pytest.mark.parametrize(
    ("model", "provider"),
    [
        ("orcarouter/test-model", "runcrate"),
        (f"runcrate/{DEFAULT_MODEL}", "orcarouter"),
        ("bedrock-mantle/test-model", "runcrate"),
        (f"runcrate/{DEFAULT_MODEL}", "bedrock-mantle"),
        ("openrouter/test-model", "runcrate"),
        (f"runcrate/{DEFAULT_MODEL}", "openrouter"),
    ],
)
def test_runcrate_rejects_competing_remote_route(model: str, provider: str) -> None:
    with pytest.raises(ValueError, match="Conflicting remote provider selection"):
        ProviderConfig(model=model, provider=provider, api_key="test-key")


@pytest.mark.parametrize("env_provider", ["ollama", "apple-fm"])
def test_environment_local_provider_rejects_runcrate_model(env_provider: str) -> None:
    """The provider environment variable is a caller choice and is checked the same way."""
    with patch.dict(
        os.environ,
        {
            "SKILL_SCANNER_LLM_PROVIDER": env_provider,
            "SKILL_SCANNER_LLM_API_KEY": "test-key",
        },
        clear=True,
    ):
        with pytest.raises(ValueError, match="cannot be combined"):
            LLMAnalyzer(model=f"runcrate/{DEFAULT_MODEL}")


class _RecordingTransport:
    """Replaces httpx's network transport so no request leaves the process."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = {
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "created": 0,
            "model": DEFAULT_MODEL,
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "stop",
                    "message": {
                        "role": "assistant",
                        "content": '{"verdict":"real","confidence":5,"reason":"test"}',
                    },
                }
            ],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        return httpx.Response(200, json=body, request=request)


@pytest.fixture
def recording_transport(monkeypatch: pytest.MonkeyPatch) -> _RecordingTransport:
    transport = _RecordingTransport()
    monkeypatch.setattr(
        httpx.HTTPTransport,
        "handle_request",
        lambda _self, request: transport.handle_request(request),
    )
    return transport


def test_ambient_openai_key_is_never_sent_to_runcrate(recording_transport: _RecordingTransport) -> None:
    """Without a Runcrate key an ambient OPENAI_API_KEY must not reach the Runcrate endpoint."""
    with patch.dict(
        os.environ,
        {
            "SKILL_SCANNER_LLM_PROVIDER": "runcrate",
            "OPENAI_API_KEY": "sk-ambient-openai-key",
        },
        clear=True,
    ):
        with pytest.raises(ValueError, match="API key required"):
            ProviderConfig(model=f"runcrate/{DEFAULT_MODEL}")
        with pytest.raises(ValueError, match="API key required"):
            LLMAnalyzer(model=f"runcrate/{DEFAULT_MODEL}")
        adjudicator = Adjudicator(max_retries=0)
        assert adjudicator._call_llm("test prompt") is None

    assert recording_transport.requests == []


def test_runcrate_request_carries_only_the_runcrate_key(recording_transport: _RecordingTransport) -> None:
    """With a Runcrate key set, the Authorization header holds it and never the OpenAI key."""
    with patch.dict(
        os.environ,
        {
            "SKILL_SCANNER_LLM_PROVIDER": "runcrate",
            "SKILL_SCANNER_LLM_API_KEY": "runcrate-test-key",
            "OPENAI_API_KEY": "sk-ambient-openai-key",
        },
        clear=True,
    ):
        adjudicator = Adjudicator(max_retries=0)
        result = adjudicator._call_llm("test prompt")

    assert result == {"verdict": "real", "confidence": 5, "reason": "test"}
    assert len(recording_transport.requests) == 1
    request = recording_transport.requests[0]
    assert request.url.host == "api.runcrate.ai"
    assert request.headers["authorization"] == "Bearer runcrate-test-key"
    assert "sk-ambient-openai-key" not in json.dumps(dict(request.headers))
