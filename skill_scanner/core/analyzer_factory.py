# Copyright 2026 Cisco Systems, Inc.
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

"""
Centralized analyzer construction.

Every entry point (CLI, API, pre-commit hook, eval runner, SkillScanner
fallback) **must** build analyzers through the helpers in this module so that:

* All core analyzers receive the active ``ScanPolicy``.
* The ``policy.analyzers.*`` toggles are respected everywhere.
* Adding or removing a core analyzer only requires a change here.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

from ..llm_reasoning import ReasoningConfigurationError
from ..llm_token_options import resolve_llm_max_tokens
from .analyzers.base import BaseAnalyzer, UnavailableAnalyzer
from .analyzers.bytecode_analyzer import BytecodeAnalyzer
from .analyzers.correlation_analyzer import CorrelationAnalyzer
from .analyzers.pipeline_analyzer import PipelineAnalyzer
from .analyzers.static import StaticAnalyzer
from .scan_policy import ScanPolicy

logger = logging.getLogger(__name__)


class AnalyzerConfigurationError(ValueError):
    """An explicitly requested analyzer could not be built.

    Raised instead of logging a warning so that a requested LLM, behavioral or
    meta analysis never turns into a successful deterministic-only scan.
    """


LLM_CONFIGURATION_HINT = (
    "Set SKILL_SCANNER_LLM_MODEL and SKILL_SCANNER_LLM_API_KEY (or cloud credentials for "
    "Bedrock and Vertex), and install the provider extra if it needs one, for example "
    "pip install 'cisco-ai-skill-scanner[bedrock]'."
)


def build_core_analyzers(
    policy: ScanPolicy,
    *,
    custom_yara_rules_path: str | Path | None = None,
    extra_rules_dirs: list[Path] | None = None,
    trusted_pack_dirs: list[Path] | None = None,
) -> list[BaseAnalyzer]:
    """Build core analyzers, respecting ``policy.analyzers`` toggles.

    This is the **single source of truth** for which core analyzers exist
    and how they are configured.  ``SkillScanner.__init__``, the CLI, the
    API router, the pre-commit hook, and the eval runner all delegate here.

    Args:
        policy: The active scan policy.
        custom_yara_rules_path: Optional path to a directory of custom YARA
            rule files (``.yara``).  Forwarded to :class:`StaticAnalyzer`.
        extra_rules_dirs: Additional signature rule directories from
            community/external packs (e.g. ATR).
        trusted_pack_dirs: Administrator-approved v2 rule pack directories.
            Forwarded to :class:`StaticAnalyzer`.

    Returns:
        A list of core analyzer instances with *policy* attached.
    """
    analyzers: list[BaseAnalyzer] = []

    if policy.analyzers.static:
        analyzers.append(
            StaticAnalyzer(
                custom_yara_rules_path=custom_yara_rules_path,
                policy=policy,
                extra_rules_dirs=extra_rules_dirs,
                trusted_pack_dirs=trusted_pack_dirs,
            )
        )
    if policy.analyzers.bytecode:
        analyzers.append(BytecodeAnalyzer(policy=policy))
    if policy.analyzers.pipeline:
        analyzers.append(PipelineAnalyzer(policy=policy))
    if getattr(policy.analyzers, "correlation", False):
        analyzers.append(CorrelationAnalyzer(policy=policy))

    return analyzers


def build_analyzers(
    policy: ScanPolicy,
    *,
    custom_yara_rules_path: str | Path | None = None,
    extra_rules_dirs: list[Path] | None = None,
    trusted_pack_dirs: list[Path] | None = None,
    use_behavioral: bool = False,
    use_llm: bool = False,
    llm_model: str | None = None,
    llm_api_key: str | None = None,
    llm_base_url: str | None = None,
    llm_api_version: str | None = None,
    llm_provider: str | None = None,
    llm_user: str | None = None,
    use_virustotal: bool = False,
    vt_api_key: str | None = None,
    vt_upload_files: bool = False,
    use_aidefense: bool = False,
    aidefense_api_key: str | None = None,
    aidefense_api_url: str | None = None,
    use_trigger: bool = False,
    use_osv: bool = False,
    llm_consensus_runs: int = 1,
    llm_max_tokens: int | None = None,
    llm_reasoning_effort: str | None = None,
    llm_decompose: bool = False,
    system_one_endpoint: str | None = None,
    system_one_model: str | None = None,
) -> list[BaseAnalyzer]:
    """Build the full analyzer list (core + optional).

    Core analyzers are toggled by ``policy.analyzers.*``.
    Optional analyzers are toggled by explicit boolean flags.

    This function is designed to be called from the CLI, API, pre-commit
    hook, and eval scripts so that every entry point uses the exact same
    construction logic.

    Args:
        extra_rules_dirs: Additional signature rule directories from
            community/external packs (e.g. ATR).
        trusted_pack_dirs: Administrator-approved v2 rule pack directories.
            Forwarded to the core :class:`StaticAnalyzer`.
        llm_max_tokens: Override the default ``max_tokens`` for the
            :class:`LLMAnalyzer`. When *None*,
            ``SKILL_SCANNER_LLM_MAX_TOKENS`` takes precedence over the
            policy's ``llm_analysis.max_output_tokens`` value.
        llm_user: Optional raw Chat Completions user field for
            OpenAI-compatible LLM routes.
        llm_reasoning_effort: Optional reasoning-depth control. When *None*,
            LLM clients resolve ``SKILL_SCANNER_LLM_REASONING_EFFORT`` and
            otherwise preserve provider defaults.
        llm_decompose: Run the LLM analyzer once per focus and union the
            findings instead of one general pass. Off by default because it
            multiplies model calls by the number of focuses.
        system_one_endpoint: Optional System One screening endpoint. Advisory
            only: the tier records a calibrated probability and never changes a
            finding, a severity or the verdict.
        system_one_model: Model name for the System One endpoint. Required
            whenever *system_one_endpoint* is set, and rejected without it,
            because neither half is usable alone.

    Returns:
        A list of analyzer instances ready to be passed to
        :class:`SkillScanner`.
    """
    analyzers = build_core_analyzers(
        policy,
        custom_yara_rules_path=custom_yara_rules_path,
        extra_rules_dirs=extra_rules_dirs,
        trusted_pack_dirs=trusted_pack_dirs,
    )

    # -- Optional analyzers (flag-driven) -----------------------------------

    if use_behavioral:
        try:
            from .analyzers.behavioral_analyzer import BehavioralAnalyzer

            analyzers.append(
                BehavioralAnalyzer(
                    llm_provider=llm_provider,
                    llm_reasoning_effort=llm_reasoning_effort,
                )
            )
        except (ImportError, ValueError, TypeError) as exc:
            raise AnalyzerConfigurationError(f"the behavioral analyzer could not be loaded: {exc}") from exc

    if use_llm:
        effective_max_tokens = resolve_llm_max_tokens(
            llm_max_tokens,
            default=policy.llm_analysis.max_output_tokens,
        )
        try:
            from .analyzers.llm_analyzer import LLMAnalyzer

            env_model = os.getenv("SKILL_SCANNER_LLM_MODEL")
            model = llm_model or env_model
            key = llm_api_key or os.getenv("SKILL_SCANNER_LLM_API_KEY")
            base_url = llm_base_url or os.getenv("SKILL_SCANNER_LLM_BASE_URL")
            api_version = llm_api_version or os.getenv("SKILL_SCANNER_LLM_API_VERSION")
            provider = llm_provider or os.getenv("SKILL_SCANNER_LLM_PROVIDER")
            extra_kwargs: dict = {}
            extra_kwargs["max_tokens"] = effective_max_tokens
            llm = LLMAnalyzer(
                model=model,
                api_key=key,
                base_url=base_url,
                api_version=api_version,
                provider=provider,
                llm_user=llm_user,
                reasoning_effort=llm_reasoning_effort,
                policy=policy,
                decompose=llm_decompose,
                **extra_kwargs,
            )
            if llm_consensus_runs > 1:
                llm.consensus_runs = llm_consensus_runs
            analyzers.append(llm)
        except ReasoningConfigurationError:
            # A requested LLM control must never turn ``--use-llm`` into a
            # successful deterministic-only scan.
            raise
        except (ImportError, ValueError, TypeError) as exc:
            raise AnalyzerConfigurationError(
                f"the LLM analyzer could not be loaded: {exc}. {LLM_CONFIGURATION_HINT}"
            ) from exc

    if use_virustotal:
        try:
            from .analyzers.virustotal_analyzer import VirusTotalAnalyzer

            key = vt_api_key or os.getenv("VIRUSTOTAL_API_KEY")
            if not key:
                logger.warning("VirusTotal requested but no API key.  Set VIRUSTOTAL_API_KEY or pass vt_api_key")
                analyzers.append(UnavailableAnalyzer("virustotal_analyzer", "no API key: set VIRUSTOTAL_API_KEY"))
            else:
                analyzers.append(VirusTotalAnalyzer(api_key=key, enabled=True, upload_files=vt_upload_files))
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load VirusTotal analyzer: %s", exc)
            analyzers.append(UnavailableAnalyzer("virustotal_analyzer", f"could not be loaded: {exc}"))

    if use_aidefense:
        try:
            from .analyzers.aidefense_analyzer import AIDefenseAnalyzer

            key = aidefense_api_key or os.getenv("AI_DEFENSE_API_KEY")
            url = aidefense_api_url or os.getenv("AI_DEFENSE_API_URL")
            if not key:
                logger.warning("AI Defense requested but no API key.  Set AI_DEFENSE_API_KEY or pass aidefense_api_key")
                analyzers.append(UnavailableAnalyzer("aidefense_analyzer", "no API key: set AI_DEFENSE_API_KEY"))
            else:
                analyzers.append(AIDefenseAnalyzer(api_key=key, api_url=url))
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load AI Defense analyzer: %s", exc)
            analyzers.append(UnavailableAnalyzer("aidefense_analyzer", f"could not be loaded: {exc}"))

    if use_trigger:
        try:
            from .analyzers.trigger_analyzer import TriggerAnalyzer

            analyzers.append(TriggerAnalyzer())
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load Trigger analyzer: %s", exc)
            analyzers.append(UnavailableAnalyzer("trigger_analyzer", f"could not be loaded: {exc}"))

    if system_one_model and not system_one_endpoint:
        # Neither half is usable alone. Accepting the model and quietly building no
        # screening tier would let a typo in the endpoint flag read as a successful run
        # with screening enabled.
        raise ValueError("system_one_endpoint is required when system_one_model is set")

    if system_one_endpoint:
        if not system_one_model:
            raise ValueError("system_one_model is required when system_one_endpoint is set")
        from .analyzers.system_one_analyzer import SystemOneAnalyzer

        analyzers.append(
            SystemOneAnalyzer(
                system_one_endpoint,
                model=system_one_model,
                api_key=os.getenv("SKILL_SCANNER_SYSTEM_ONE_API_KEY"),
                policy=policy,
            )
        )

    if use_osv:
        try:
            from .analyzers.osv_analyzer import OSVAnalyzer

            analyzers.append(OSVAnalyzer(enabled=True, policy=policy))
        except (ImportError, ValueError, TypeError) as exc:
            logger.warning("Could not load OSV analyzer: %s", exc)
            analyzers.append(UnavailableAnalyzer("osv_analyzer", f"could not be loaded: {exc}"))

    return analyzers
