# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Keep copy-paste model examples available and routable."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ANALYZER_DOC = ROOT / "docs/architecture/analyzers/llm-analyzer.md"

# Old examples that are retired or unavailable to new projects.
RETIRED_MODEL_EXAMPLES = [
    (".env.example", "vertex_ai/gemini-1.5-pro"),
    ("docs/architecture/analyzers/llm-analyzer.md", "claude-opus-4-20250514"),
    ("docs/architecture/analyzers/llm-analyzer.md", "gpt-4-turbo"),
    ("docs/architecture/analyzers/llm-analyzer.md", "gemini-2.0-flash-exp"),
    ("docs/reference/dependencies-and-llm-providers.md", "vertex_ai/gemini-2.5-pro"),
    ("docs/reference/dependencies-and-llm-providers.md", "gemini/gemini-2.5-flash"),
]


@pytest.mark.parametrize(("relative_path", "retired_model"), RETIRED_MODEL_EXAMPLES)
def test_examples_do_not_name_retired_models(relative_path, retired_model):
    text = (ROOT / relative_path).read_text(encoding="utf-8")
    assert retired_model not in text


def _models_in_section(heading: str) -> list[str]:
    """Read model IDs from a copy-paste analyzer example section."""
    text = ANALYZER_DOC.read_text(encoding="utf-8")
    _, marker, remainder = text.partition(f"### {heading}\n")
    assert marker, f"Missing {heading} example section"
    section = remainder.split("\n### ", 1)[0]
    return re.findall(r'LLMAnalyzer\(model="([^"]+)"', section)


def test_openai_example_routes_with_locked_litellm():
    """The concrete OpenAI example must work with the project's locked LiteLLM."""
    import litellm

    from skill_scanner.core.analyzers.llm_provider_config import ProviderConfig

    models = [model for model in _models_in_section("OpenAI GPT") if "<" not in model]
    assert len(models) == 1
    config = ProviderConfig(model=models[0], api_key="test-key")

    assert litellm.get_llm_provider(config.model)[1] == "openai"


def test_prefixed_gemini_example_routes_without_google_sdk(monkeypatch):
    """The documented LiteLLM route must not require the optional Google SDK."""
    import litellm

    from skill_scanner.core.analyzers import llm_provider_config

    models = [model for model in _models_in_section("Google Gemini") if model.startswith("gemini/")]
    assert len(models) == 1
    monkeypatch.setattr(llm_provider_config, "GOOGLE_GENAI_AVAILABLE", False)
    config = llm_provider_config.ProviderConfig(model=models[0], api_key="test-key")

    assert not config.use_google_sdk
    assert litellm.get_llm_provider(config.model)[1] == "gemini"


def test_direct_gemini_example_keeps_full_model_id_without_google_sdk(monkeypatch):
    """LiteLLM fallback must retain the gemini- model prefix."""
    from skill_scanner.core.analyzers import llm_provider_config

    models = [model for model in _models_in_section("Google Gemini") if model.startswith("gemini-")]
    assert len(models) == 1
    monkeypatch.setattr(llm_provider_config, "GOOGLE_GENAI_AVAILABLE", False)
    config = llm_provider_config.ProviderConfig(model=models[0], api_key="test-key")

    assert not config.use_google_sdk
    assert config.model == f"gemini/{models[0]}"
