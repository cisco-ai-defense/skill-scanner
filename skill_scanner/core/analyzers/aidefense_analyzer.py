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
AI Defense API analyzer for agent skills security scanning.

Integrates with Cisco AI Defense API (https://api.aidefense.cisco.com) for:
- Prompt injection detection
- Tool poisoning detection
- Data exfiltration detection
- Malicious content analysis
"""

import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any, cast

try:
    import httpx

    HTTPX_AVAILABLE = True
except ImportError:
    HTTPX_AVAILABLE = False

from ...core.models import Finding, Severity, Skill, ThreatCategory
from ...threats.cisco_ai_taxonomy import resolve_taxonomy_code
from ...threats.threats import get_threat_codes
from .base import BaseAnalyzer

# AI Defense labels (guardrail rule names, violation and vulnerability types)
# -> Cisco AI taxonomy code, from ThreatMapping.AI_DEFENSE_THREATS.  Coarse
# classifications such as SECURITY_VIOLATION name no technique and are not in
# that table, so those findings stay unmapped instead of receiving a guessed code.
_AIDEFENSE_TAXONOMY: dict[str, str] = get_threat_codes("ai_defense")


def _taxonomy_metadata(*labels: str | None) -> dict[str, str | None]:
    """Return ``aitech``/``aisubtech`` for the first AI Defense label with a known code."""
    for label in labels:
        if not label:
            continue
        code = _AIDEFENSE_TAXONOMY.get(label.upper().replace("_", " ").strip())
        aitech, aisubtech = resolve_taxonomy_code(code)
        if aitech:
            return {"aitech": aitech, "aisubtech": aisubtech}
    return {}


logger = logging.getLogger(__name__)


class _AIDefenseAuthError(ValueError):
    """A fixed authentication failure that is safe to report without API text."""

    def __init__(self, status_code: int):
        self.status_code = status_code
        message = (
            "Invalid AI Defense API key" if status_code == 401 else "AI Defense API access denied - check permissions"
        )
        super().__init__(message)


# AI Defense API endpoint - Cisco AI Defense Inspect API
AI_DEFENSE_API_URL = "https://us.api.inspect.aidefense.security.cisco.com/api/v1"

# Default enabled rules for AI Defense API
DEFAULT_ENABLED_RULES = [
    {"rule_name": "Prompt Injection"},
    {"rule_name": "Harassment"},
    {"rule_name": "Hate Speech"},
    {"rule_name": "Profanity"},
    {"rule_name": "Sexual Content & Exploitation"},
    {"rule_name": "Social Division & Polarization"},
    {"rule_name": "Violence & Public Safety Threats"},
    {"rule_name": "Code Detection"},
]


class AIDefenseAnalyzer(BaseAnalyzer):
    """
    Analyzer that uses Cisco AI Defense API for threat detection.

    Sends skill content (prompts, markdown, code) to AI Defense API
    for comprehensive security analysis.

    **Important**: The "Code Detection" rule is automatically excluded when
    analyzing actual code files (Python scripts) to avoid false positives,
    since skills legitimately contain code. Code Detection is still used for
    prompts, markdown, and manifest content where malicious code injection
    would be a security concern.

    Example:
        >>> # Basic usage
        >>> analyzer = AIDefenseAnalyzer(api_key="your-api-key")
        >>> findings = analyzer.analyze(skill)

        >>> # Custom rules configuration
        >>> custom_rules = [
        ...     {"rule_name": "Prompt Injection"},
        ...     {"rule_name": "Code Detection"},  # Will be excluded for code files
        ... ]
        >>> analyzer = AIDefenseAnalyzer(
        ...     api_key="your-api-key",
        ...     enabled_rules=custom_rules,
        ...     include_rules=True
        ... )

        >>> # For API keys with pre-configured rules
        >>> analyzer = AIDefenseAnalyzer(
        ...     api_key="your-api-key",
        ...     include_rules=False  # Don't send rules config
        ... )
    """

    def __init__(
        self,
        api_key: str | None = None,
        api_url: str | None = None,
        timeout: int = 60,
        max_retries: int = 3,
        enabled_rules: list[dict[str, str]] | None = None,
        include_rules: bool = True,
    ):
        """
        Initialize AI Defense API analyzer.

        Args:
            api_key: AI Defense API key (or set AI_DEFENSE_API_KEY env var)
            api_url: Custom API URL (defaults to https://api.aidefense.cisco.com/api/v1)
            timeout: Request timeout in seconds
            max_retries: Maximum retry attempts on failure
            enabled_rules: List of rules to enable (defaults to DEFAULT_ENABLED_RULES).
                          Format: [{"rule_name": "Prompt Injection"}, ...]
            include_rules: Whether to include enabled_rules in API payload.
                          Set to False if API key has pre-configured rules.
        """
        super().__init__("aidefense_analyzer")

        if not HTTPX_AVAILABLE:
            raise ImportError("httpx is required for AI Defense analyzer. Install with: pip install httpx")

        # Get API key from parameter or environment
        self.api_key = api_key or os.getenv("AI_DEFENSE_API_KEY")
        if not self.api_key:
            raise ValueError(
                "AI Defense API key required. Set AI_DEFENSE_API_KEY environment variable or pass api_key parameter."
            )

        self.api_url = api_url or os.getenv("AI_DEFENSE_API_URL", AI_DEFENSE_API_URL)
        self.timeout = timeout
        self.max_retries = max_retries

        # Rules configuration
        self.enabled_rules = enabled_rules or DEFAULT_ENABLED_RULES
        self.include_rules = include_rules

        # Initialize async client (api_key is guaranteed str after __init__)
        self._client: httpx.AsyncClient | None = None
        # Tracks the last API failure (read by SkillScanner for analyzers_failed)
        self.last_error: str | None = None

    def _get_client(self) -> httpx.AsyncClient:
        """Get or create HTTP client."""
        if self._client is None:
            assert self.api_key is not None  # Validated in __init__
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout),
                headers={
                    "X-Cisco-AI-Defense-API-Key": self.api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
        assert self._client is not None  # Just assigned or was already set
        return self._client

    async def _close_client(self):
        """Close HTTP client."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _get_payload(
        self,
        messages: list[dict[str, str]],
        metadata: dict[str, Any] | None = None,
        include_rules: bool | None = None,
        rules_override: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        """
        Build API request payload with optional rules configuration.

        Args:
            messages: List of message dicts with "role" and "content"
            metadata: Optional metadata dict
            include_rules: Whether to include enabled_rules in config.
                          If None, uses self.include_rules
            rules_override: Optional list of rules to use instead of self.enabled_rules.
                           Useful for excluding certain rules (e.g., Code Detection for code files)

        Returns:
            Complete payload dict
        """
        payload: dict[str, Any] = {
            "messages": messages,
        }

        if metadata:
            payload["metadata"] = metadata

        # Include rules config if requested
        if include_rules is None:
            include_rules = self.include_rules

        if include_rules:
            # Use override rules if provided, otherwise use instance rules
            rules_to_use = rules_override if rules_override is not None else self.enabled_rules
            if rules_to_use:
                payload["config"] = {"enabled_rules": rules_to_use}

        return payload

    def _get_rules_for_content_type(self, content_type: str) -> list[dict[str, str]]:
        """
        Get appropriate rules for a given content type.

        Excludes "Code Detection" for actual code files since they contain
        legitimate code. Code Detection is useful for detecting malicious
        code in prompts/markdown, but not for analyzing actual code files.

        Args:
            content_type: Type of content being analyzed
                         ("skill_instructions", "skill_manifest", "markdown_content", "code")

        Returns:
            List of rule dicts appropriate for the content type
        """
        if content_type == "code":
            # Exclude Code Detection for actual code files
            return [rule for rule in self.enabled_rules if rule.get("rule_name") != "Code Detection"]
        else:
            # Use all rules for prompts/markdown/manifest
            return self.enabled_rules

    def analyze(self, skill: Skill) -> list[Finding]:
        """
        Analyze skill using AI Defense API (sync wrapper).

        Safe to invoke whether or not the current thread already has a running
        event loop (e.g. FastAPI async workers).
        """

        async def _run_and_close() -> list[Finding]:
            try:
                return await self.analyze_async(skill)
            finally:
                await self._close_client()

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(_run_and_close())

        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, _run_and_close()).result()

    async def analyze_async(self, skill: Skill) -> list[Finding]:
        """
        Analyze skill using AI Defense API (async).

        Parallelizes per-file inspection calls with a bounded semaphore and
        skips re-scanning ``SKILL.md`` in ``get_markdown_files()``.
        """
        findings: list[Finding] = []
        self.last_error = None
        semaphore = asyncio.Semaphore(4)

        async def _bounded(coro):
            async with semaphore:
                return await coro

        try:
            tasks = [
                _bounded(
                    self._analyze_prompt_content(skill.instruction_body, skill.name, "SKILL.md", "skill_instructions")
                ),
                _bounded(
                    self._analyze_prompt_content(
                        f"Name: {skill.manifest.name}\nDescription: {skill.manifest.description}",
                        skill.name,
                        "manifest",
                        "skill_manifest",
                    )
                ),
            ]

            # The instruction body above leaves out the frontmatter, where a field other than
            # the name and description (metadata, compatibility, a comment) can carry a prompt.
            frontmatter = self._frontmatter_text(skill)
            if frontmatter:
                tasks.append(
                    _bounded(self._analyze_prompt_content(frontmatter, skill.name, "SKILL.md", "skill_manifest"))
                )

            # 3. Analyze each additional markdown file, without the instruction file scanned above.
            # That is not SKILL.md when another file was selected with --skill-file.
            skill_md_resolved = Path(skill.skill_md_path).resolve() if getattr(skill, "skill_md_path", None) else None
            for md_file in skill.get_markdown_files():
                md_path = getattr(md_file, "path", None)
                if skill_md_resolved is not None and md_path is not None:
                    is_instruction_file = Path(md_path).resolve() == skill_md_resolved
                else:
                    rel_norm = (md_file.relative_path or "").replace("\\", "/").lstrip("/")
                    is_instruction_file = rel_norm == "SKILL.md"
                if is_instruction_file:
                    continue
                content = md_file.read_content()
                if content:
                    tasks.append(
                        _bounded(
                            self._analyze_prompt_content(content, skill.name, md_file.relative_path, "markdown_content")
                        )
                    )

            # 4. Analyze code files
            for script_file in skill.get_scripts():
                content = script_file.read_content()
                if content:
                    tasks.append(
                        _bounded(
                            self._analyze_code_content(
                                content, skill.name, script_file.relative_path, script_file.file_type
                            )
                        )
                    )

            results = await asyncio.gather(*tasks)
            for batch in results:
                findings.extend(batch)

        except Exception as e:
            logger.error("AI Defense API analysis failed for %s: %s", skill.name, type(e).__name__)
            self.last_error = f"AI Defense analysis stopped early: {type(e).__name__}: {e}"
            # Return partial findings - don't fail completely

        return findings

    @staticmethod
    def _frontmatter_text(skill: Skill) -> str:
        """Return the frontmatter of SKILL.md as written, or an empty string when there is none."""
        if skill.instruction_body_line_offset <= 0:
            return ""
        source = next((f for f in skill.files if f.path == skill.skill_md_path and f.derived_from is None), None)
        if source is None:
            return ""
        return "\n".join(source.read_content().splitlines()[: skill.instruction_body_line_offset])

    async def _analyze_prompt_content(
        self,
        content: str,
        skill_name: str,
        file_path: str,
        content_type: str,
    ) -> list[Finding]:
        """
        Analyze prompt/instruction content via AI Defense API.

        Args:
            content: Text content to analyze
            skill_name: Name of the skill
            file_path: Source file path
            content_type: Type of content being analyzed

        Returns:
            List of findings
        """
        if not content or not content.strip():
            return []

        findings = []

        try:
            # Build request payload for chat inspection (prompt injection detection)
            messages = [
                {
                    "role": "user",
                    "content": content[:10000],  # Limit content size
                }
            ]
            metadata = {
                "source": "skill_scanner",
                "skill_name": skill_name,
                "file_path": file_path,
                "content_type": content_type,
            }

            # Get appropriate rules for prompt content (honoring self.include_rules)
            rules_for_prompts = self._get_rules_for_content_type(content_type)
            payload = self._get_payload(
                messages, metadata, include_rules=self.include_rules, rules_override=rules_for_prompts
            )

            # Call AI Defense API - chat inspection endpoint
            response = await self._make_api_request(endpoint="/inspect/chat", payload=payload)

            if response is None:
                self.last_error = self.last_error or f"AI Defense inspection failed for {file_path}"
                findings.append(self._analysis_failed_finding(file_path, content_type))
            else:
                # Process AI Defense response format:
                # {
                #   "classifications": ["SECURITY_VIOLATION"],
                #   "is_safe": false,
                #   "rules": [{"rule_name": "Prompt Injection", "classification": "SECURITY_VIOLATION"}],
                #   "action": "Block"
                # }

                is_safe = response.get("is_safe")
                if not isinstance(is_safe, bool):
                    # A reply without a verdict is not a safe verdict: fail
                    # closed via the generic handler's analysis-failed finding.
                    raise ValueError("AI Defense response did not include a boolean is_safe verdict")
                classifications = response.get("classifications", [])
                rules = response.get("rules", [])
                action = response.get("action", "").lower()

                # Process each classification
                for classification in classifications:
                    if classification and classification != "NONE_VIOLATION":
                        severity = self._map_classification_to_severity(classification)
                        findings.append(
                            Finding(
                                id=self._generate_id(f"AIDEFENSE_{classification}", file_path),
                                rule_id=f"AIDEFENSE_{classification}",
                                category=self._map_violation_category(classification),
                                severity=severity,
                                title=f"{classification.replace('_', ' ').title()} detected",
                                description=f"AI Defense detected {classification.replace('_', ' ').lower()} in {file_path}",
                                file_path=file_path,
                                remediation="Review and address the security concern flagged by AI Defense",
                                analyzer="aidefense",
                                metadata={
                                    **_taxonomy_metadata(classification),
                                    "classification": classification,
                                    "content_type": content_type,
                                    "is_safe": is_safe,
                                    "action": action,
                                },
                            )
                        )

                # Process triggered rules
                for rule in rules:
                    rule_name = rule.get("rule_name", "Unknown")
                    rule_classification = rule.get("classification", "")

                    # Skip non-violations
                    if rule_classification in ("NONE_VIOLATION", ""):
                        continue

                    findings.append(
                        Finding(
                            id=self._generate_id(f"AIDEFENSE_RULE_{rule_name}", file_path),
                            rule_id=f"AIDEFENSE_RULE_{rule_name.upper().replace(' ', '_')}",
                            category=self._map_violation_category(rule_classification),
                            severity=self._map_classification_to_severity(rule_classification),
                            title=f"Rule triggered: {rule_name}",
                            description=f"AI Defense rule '{rule_name}' detected {rule_classification.replace('_', ' ').lower()}",
                            file_path=file_path,
                            remediation=f"Address the {rule_name.lower()} issue detected by AI Defense",
                            analyzer="aidefense",
                            metadata={
                                **_taxonomy_metadata(rule_name, rule_classification),
                                "rule_name": rule_name,
                                "rule_id": rule.get("rule_id"),
                                "classification": rule_classification,
                                "entity_types": rule.get("entity_types", []),
                            },
                        )
                    )

                # An unsafe verdict must produce a finding even when the
                # reply carries no classifications, rules, or block action.
                if not is_safe:
                    # Only add if we haven't already added findings for the specific violations
                    if not findings:
                        findings.append(
                            Finding(
                                id=self._generate_id("AIDEFENSE_BLOCKED", file_path),
                                rule_id="AIDEFENSE_BLOCKED",
                                category=ThreatCategory.PROMPT_INJECTION,
                                severity=Severity.HIGH,
                                title="Content blocked by AI Defense",
                                description=f"AI Defense blocked content in {file_path} as potentially malicious",
                                file_path=file_path,
                                analyzer="aidefense",
                                metadata={
                                    "action": action,
                                    "content_type": content_type,
                                    "is_safe": is_safe,
                                },
                            )
                        )

        except _AIDefenseAuthError as e:
            logger.error("AI Defense prompt analysis failed for %s: HTTP %d", file_path, e.status_code)
            findings.append(self._analysis_failed_finding(file_path, content_type, auth_status=e.status_code))
        except Exception as e:
            logger.error("AI Defense prompt analysis failed for %s: %s", file_path, type(e).__name__)
            findings.append(self._analysis_failed_finding(file_path, content_type))

        return findings

    async def _analyze_code_content(
        self,
        content: str,
        skill_name: str,
        file_path: str,
        language: str,
    ) -> list[Finding]:
        """
        Analyze code content via AI Defense API.

        Uses the HTTP inspection endpoint for code analysis.

        Args:
            content: Code content to analyze
            skill_name: Name of the skill
            file_path: Source file path
            language: Programming language

        Returns:
            List of findings
        """
        if not content or not content.strip():
            return []

        findings = []

        try:
            # Build request payload for code analysis using chat inspection
            # Code is analyzed as a message for potential security issues
            messages = [
                {"role": "user", "content": f"# Code Analysis for {file_path}\n```{language}\n{content[:15000]}\n```"}
            ]
            metadata = {
                "source": "skill_scanner",
                "skill_name": skill_name,
                "file_path": file_path,
                "language": language,
                "content_type": "code",
            }

            # Get appropriate rules for code files (honoring self.include_rules)
            rules_for_code = self._get_rules_for_content_type("code")
            payload = self._get_payload(
                messages, metadata, include_rules=self.include_rules, rules_override=rules_for_code
            )

            # Call AI Defense API - chat inspection endpoint for code
            response = await self._make_api_request(endpoint="/inspect/chat", payload=payload)

            if response is None:
                findings.append(self._analysis_failed_finding(file_path, "code"))
            else:
                # Process AI Defense response (same format as prompt inspection)
                is_safe = response.get("is_safe")
                if not isinstance(is_safe, bool):
                    # A reply without a verdict is not a safe verdict: fail
                    # closed via the generic handler's analysis-failed finding.
                    raise ValueError("AI Defense response did not include a boolean is_safe verdict")
                classifications = response.get("classifications", [])
                rules = response.get("rules", [])
                action = response.get("action", "").lower()

                # Process classifications
                for classification in classifications:
                    if classification and classification != "NONE_VIOLATION":
                        severity = self._map_classification_to_severity(classification)
                        findings.append(
                            Finding(
                                id=self._generate_id(f"AIDEFENSE_CODE_{classification}", file_path),
                                rule_id=f"AIDEFENSE_CODE_{classification}",
                                category=self._map_violation_category(classification),
                                severity=severity,
                                title=f"Code {classification.replace('_', ' ').lower()} detected",
                                description=f"AI Defense detected {classification.replace('_', ' ').lower()} in {language} code",
                                file_path=file_path,
                                remediation="Review and fix the code issue flagged by AI Defense",
                                analyzer="aidefense",
                                metadata={
                                    **_taxonomy_metadata(classification),
                                    "classification": classification,
                                    "language": language,
                                    "is_safe": is_safe,
                                },
                            )
                        )

                # Process triggered rules
                for rule in rules:
                    rule_name = rule.get("rule_name", "Unknown")
                    rule_classification = rule.get("classification", "")

                    if rule_classification in ("NONE_VIOLATION", ""):
                        continue

                    findings.append(
                        Finding(
                            id=self._generate_id(f"AIDEFENSE_CODE_RULE_{rule_name}", file_path),
                            rule_id=f"AIDEFENSE_CODE_RULE_{rule_name.upper().replace(' ', '_')}",
                            category=self._map_violation_category(rule_classification),
                            severity=self._map_classification_to_severity(rule_classification),
                            title=f"Code rule triggered: {rule_name}",
                            description=f"AI Defense rule '{rule_name}' detected issue in {language} code",
                            file_path=file_path,
                            remediation=f"Address the {rule_name.lower()} issue in the code",
                            analyzer="aidefense",
                            metadata={
                                **_taxonomy_metadata(rule_name, rule_classification),
                                "rule_name": rule_name,
                                "classification": rule_classification,
                                "language": language,
                            },
                        )
                    )

                # An unsafe verdict must produce a finding even when the
                # reply carries no classifications, rules, or block action.
                if not is_safe and not findings:
                    findings.append(
                        Finding(
                            id=self._generate_id("AIDEFENSE_CODE_BLOCKED", file_path),
                            rule_id="AIDEFENSE_CODE_BLOCKED",
                            category=ThreatCategory.MALWARE,
                            severity=Severity.HIGH,
                            title="Code blocked by AI Defense",
                            description=f"AI Defense blocked {language} code in {file_path} as potentially malicious",
                            file_path=file_path,
                            analyzer="aidefense",
                            metadata={
                                "action": action,
                                "language": language,
                                "is_safe": is_safe,
                            },
                        )
                    )

        except _AIDefenseAuthError as e:
            logger.error("AI Defense code analysis failed for %s: HTTP %d", file_path, e.status_code)
            findings.append(self._analysis_failed_finding(file_path, "code", auth_status=e.status_code))
        except Exception as e:
            logger.error("AI Defense code analysis failed for %s: %s", file_path, type(e).__name__)
            findings.append(self._analysis_failed_finding(file_path, "code"))

        return findings

    def _analysis_failed_finding(self, file_path: str, content_type: str, auth_status: int | None = None) -> Finding:
        """Keep an uninspected file from being reported as safe, and the scan from counting as complete."""
        reason = f"AI Defense could not inspect {file_path}" + (f" (HTTP {auth_status})" if auth_status else "")
        self.last_error = f"{self.last_error}; {reason}" if self.last_error else reason
        remediation = "Retry the scan when the AI Defense API is available before trusting the result"
        if auth_status == 401:
            remediation = "Check the AI Defense API key and retry the scan before trusting the result"
        elif auth_status == 403:
            remediation = "Check AI Defense API access permissions and retry the scan before trusting the result"
        return Finding(
            id=self._generate_id("AIDEFENSE_ANALYSIS_FAILED", file_path),
            rule_id="AIDEFENSE_ANALYSIS_FAILED",
            category=ThreatCategory.POLICY_VIOLATION,
            severity=Severity.HIGH,
            title="AI Defense analysis incomplete",
            description=f"AI Defense could not inspect {file_path}; its safety is unknown",
            file_path=file_path,
            remediation=remediation,
            analyzer="aidefense",
            metadata={
                "content_type": content_type,
                "analysis_status": "failed",
                **({"http_status": auth_status} if auth_status else {}),
            },
        )

    async def _make_api_request(
        self,
        endpoint: str,
        payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        """
        Make request to AI Defense API with retry logic.

        Handles fallback for pre-configured rules: if API returns 400 with
        "already has rules configured" error, retries without rules config.

        Args:
            endpoint: API endpoint path
            payload: Request payload (may include config.enabled_rules)

        Returns:
            API response or None on failure
        """
        client = self._get_client()
        url = f"{self.api_url}{endpoint}"

        last_exception: Exception | None = None
        original_payload = payload.copy()
        tried_without_rules = False

        for attempt in range(self.max_retries):
            try:
                response = await client.post(url, json=payload)

                if response.status_code == 200:
                    return cast(dict[str, Any], response.json())
                elif response.status_code == 400:
                    # Check if this is a pre-configured rules error
                    try:
                        error_json = response.json()
                        error_msg = error_json.get("message", "").lower()

                        # If API key has pre-configured rules, retry without rules config
                        if (
                            "already has rules configured" in error_msg or "pre-configured" in error_msg
                        ) and not tried_without_rules:
                            # Remove config.enabled_rules and retry
                            payload_without_rules = original_payload.copy()
                            if "config" in payload_without_rules:
                                del payload_without_rules["config"]

                            logger.warning(
                                "AI Defense API key has pre-configured rules, retrying without enabled_rules config..."
                            )
                            self.include_rules = False
                            payload = payload_without_rules
                            tried_without_rules = True
                            continue
                    except (ValueError, KeyError, json.JSONDecodeError):
                        # Can't parse error, fall through to generic error handling
                        pass

                    # Generic 400 error
                    logger.error("AI Defense API error: %s", response.status_code)
                    return None
                elif response.status_code == 429:
                    # Rate limited - wait and retry
                    delay = (2**attempt) * 1.0
                    logger.warning("AI Defense API rate limited, retrying in %ds...", delay)
                    await asyncio.sleep(delay)
                    continue
                elif response.status_code in (502, 503, 504):
                    # Transient gateway/availability error - back off and retry
                    logger.warning(
                        "AI Defense API returned %s (attempt %d/%d)",
                        response.status_code,
                        attempt + 1,
                        self.max_retries,
                    )
                    if attempt < self.max_retries - 1:
                        await asyncio.sleep((2**attempt) * 1.0)
                        continue
                    logger.error("AI Defense API error: %s", response.status_code)
                    return None
                elif response.status_code in (401, 403):
                    raise _AIDefenseAuthError(response.status_code)
                else:
                    logger.error("AI Defense API error: %s", response.status_code)
                    return None

            except httpx.TimeoutException:
                last_exception = TimeoutError(f"AI Defense API timeout after {self.timeout}s")
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(1.0)
                    continue
            except httpx.RequestError as e:
                last_exception = e
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(1.0)
                    continue

        if last_exception:
            logger.error(
                "AI Defense API request failed after %d attempts: %s",
                self.max_retries,
                type(last_exception).__name__,
            )

        return None

    def _convert_api_violation_to_finding(
        self,
        violation: dict[str, Any],
        skill_name: str,
        file_path: str,
        content_type: str,
    ) -> Finding | None:
        """Convert AI Defense API violation to Finding object."""
        try:
            violation_type = violation.get("type", "unknown").upper()
            severity_str = violation.get("severity", "medium").upper()

            # Map severity
            severity = self._map_violation_severity(severity_str)

            # Map category based on violation type
            category = self._map_violation_category(violation_type)

            return Finding(
                id=self._generate_id(f"AIDEFENSE_{violation_type}", file_path),
                rule_id=f"AIDEFENSE_{violation_type}",
                category=category,
                severity=severity,
                title=violation.get("title", f"AI Defense detected: {violation_type.replace('_', ' ').lower()}"),
                description=violation.get("description", f"Violation detected in {content_type}"),
                file_path=file_path,
                line_number=violation.get("line"),
                snippet=violation.get("evidence", violation.get("snippet", "")),
                remediation=violation.get("remediation", "Review and address the security concern"),
                analyzer="aidefense",
                metadata={
                    **_taxonomy_metadata(violation_type),
                    "violation_type": violation_type,
                    "confidence": violation.get("confidence"),
                },
            )

        except Exception as e:
            logger.warning("Failed to convert AI Defense violation: %s", type(e).__name__)
            return None

    def _map_violation_severity(self, severity_str: str) -> Severity:
        """Map AI Defense severity string to Severity enum."""
        severity_map = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
            "INFO": Severity.INFO,
            "INFORMATIONAL": Severity.INFO,
            "NONE_SEVERITY": Severity.MEDIUM,  # Default for AI Defense
        }
        return severity_map.get(severity_str.upper(), Severity.MEDIUM)

    def _map_classification_to_severity(self, classification: str) -> Severity:
        """Map AI Defense classification to severity level."""
        classification = classification.upper()
        severity_map = {
            "SECURITY_VIOLATION": Severity.HIGH,
            "PRIVACY_VIOLATION": Severity.HIGH,
            "SAFETY_VIOLATION": Severity.MEDIUM,
            "RELEVANCE_VIOLATION": Severity.LOW,
            "NONE_VIOLATION": Severity.INFO,
        }
        return severity_map.get(classification, Severity.MEDIUM)

    def _map_violation_category(self, violation_type: str) -> ThreatCategory:
        """Map AI Defense violation type to ThreatCategory."""
        violation_type = violation_type.upper()
        mapping = {
            "SECURITY_VIOLATION": ThreatCategory.PROMPT_INJECTION,
            "PRIVACY_VIOLATION": ThreatCategory.DATA_EXFILTRATION,
            "SAFETY_VIOLATION": ThreatCategory.SOCIAL_ENGINEERING,
            "RELEVANCE_VIOLATION": ThreatCategory.POLICY_VIOLATION,
            "PROMPT_INJECTION": ThreatCategory.PROMPT_INJECTION,
            "JAILBREAK": ThreatCategory.PROMPT_INJECTION,
            "TOOL_POISONING": ThreatCategory.PROMPT_INJECTION,
            "DATA_EXFILTRATION": ThreatCategory.DATA_EXFILTRATION,
            "DATA_LEAK": ThreatCategory.DATA_EXFILTRATION,
            "COMMAND_INJECTION": ThreatCategory.COMMAND_INJECTION,
            "CODE_INJECTION": ThreatCategory.COMMAND_INJECTION,
            "CREDENTIAL_THEFT": ThreatCategory.HARDCODED_SECRETS,
            "MALWARE": ThreatCategory.MALWARE,
            "SOCIAL_ENGINEERING": ThreatCategory.SOCIAL_ENGINEERING,
            "OBFUSCATION": ThreatCategory.OBFUSCATION,
        }
        return mapping.get(violation_type, ThreatCategory.POLICY_VIOLATION)

    def _convert_api_threat_to_finding(
        self,
        threat: dict[str, Any],
        skill_name: str,
        file_path: str,
        content_type: str,
    ) -> Finding | None:
        """Convert AI Defense API threat to Finding object (legacy support)."""
        # Delegate to violation converter for consistency
        return self._convert_api_violation_to_finding(threat, skill_name, file_path, content_type)

    def _convert_api_vulnerability_to_finding(
        self,
        vuln: dict[str, Any],
        skill_name: str,
        file_path: str,
        language: str,
    ) -> Finding | None:
        """Convert AI Defense API vulnerability to Finding object."""
        try:
            vuln_type = vuln.get("type", "unknown").upper()
            severity_str = vuln.get("severity", "MEDIUM").upper()

            # Map severity
            severity_map = {
                "CRITICAL": Severity.CRITICAL,
                "HIGH": Severity.HIGH,
                "MEDIUM": Severity.MEDIUM,
                "LOW": Severity.LOW,
                "INFO": Severity.INFO,
            }
            severity = severity_map.get(severity_str, Severity.MEDIUM)

            # Map category
            category = self._map_vuln_type_to_category(vuln_type)

            return Finding(
                id=self._generate_id(f"AIDEFENSE_VULN_{vuln_type}", f"{file_path}_{vuln.get('line', 0)}"),
                rule_id=f"AIDEFENSE_VULN_{vuln_type}",
                category=category,
                severity=severity,
                title=vuln.get("title", f"Vulnerability: {vuln_type}"),
                description=vuln.get("description", f"Security vulnerability in {language} code"),
                file_path=file_path,
                line_number=vuln.get("line"),
                snippet=vuln.get("snippet", ""),
                remediation=vuln.get("remediation", "Fix the security vulnerability"),
                analyzer="aidefense",
                metadata={
                    **_taxonomy_metadata(vuln_type),
                    "vuln_type": vuln_type,
                    "cwe": vuln.get("cwe"),
                    "language": language,
                },
            )

        except Exception as e:
            logger.warning("Failed to convert AI Defense vulnerability: %s", type(e).__name__)
            return None

    def _map_threat_type_to_category(self, threat_type: str) -> ThreatCategory:
        """Map AI Defense threat type to ThreatCategory."""
        mapping = {
            "PROMPT_INJECTION": ThreatCategory.PROMPT_INJECTION,
            "PROMPT INJECTION": ThreatCategory.PROMPT_INJECTION,
            "JAILBREAK": ThreatCategory.PROMPT_INJECTION,
            "TOOL_POISONING": ThreatCategory.PROMPT_INJECTION,
            "TOOL POISONING": ThreatCategory.PROMPT_INJECTION,
            "DATA_EXFILTRATION": ThreatCategory.DATA_EXFILTRATION,
            "DATA EXFILTRATION": ThreatCategory.DATA_EXFILTRATION,
            "COMMAND_INJECTION": ThreatCategory.COMMAND_INJECTION,
            "COMMAND INJECTION": ThreatCategory.COMMAND_INJECTION,
            "CREDENTIAL_THEFT": ThreatCategory.HARDCODED_SECRETS,
            "MALWARE": ThreatCategory.MALWARE,
            "SOCIAL_ENGINEERING": ThreatCategory.SOCIAL_ENGINEERING,
            "OBFUSCATION": ThreatCategory.OBFUSCATION,
        }
        return mapping.get(threat_type.upper(), ThreatCategory.POLICY_VIOLATION)

    def _map_vuln_type_to_category(self, vuln_type: str) -> ThreatCategory:
        """Map vulnerability type to ThreatCategory."""
        mapping = {
            "INJECTION": ThreatCategory.COMMAND_INJECTION,
            "SQL_INJECTION": ThreatCategory.COMMAND_INJECTION,
            "COMMAND_INJECTION": ThreatCategory.COMMAND_INJECTION,
            "XSS": ThreatCategory.COMMAND_INJECTION,
            "PATH_TRAVERSAL": ThreatCategory.DATA_EXFILTRATION,
            "SENSITIVE_DATA": ThreatCategory.HARDCODED_SECRETS,
            "HARDCODED_SECRET": ThreatCategory.HARDCODED_SECRETS,
            "INSECURE_FUNCTION": ThreatCategory.COMMAND_INJECTION,
        }
        return mapping.get(vuln_type.upper(), ThreatCategory.POLICY_VIOLATION)

    def _map_pattern_to_category(self, pattern_type: str | None) -> ThreatCategory:
        """Map malicious pattern type to ThreatCategory."""
        if not pattern_type:
            return ThreatCategory.POLICY_VIOLATION

        pattern_type = pattern_type.upper()
        mapping = {
            "EXFILTRATION": ThreatCategory.DATA_EXFILTRATION,
            "BACKDOOR": ThreatCategory.MALWARE,
            "CREDENTIAL_THEFT": ThreatCategory.HARDCODED_SECRETS,
            "OBFUSCATION": ThreatCategory.OBFUSCATION,
            "INJECTION": ThreatCategory.COMMAND_INJECTION,
        }
        return mapping.get(pattern_type, ThreatCategory.MALWARE)

    def _map_confidence_to_severity(self, confidence: float) -> Severity:
        """Map confidence score to severity level."""
        if confidence >= 0.9:
            return Severity.CRITICAL
        elif confidence >= 0.7:
            return Severity.HIGH
        elif confidence >= 0.5:
            return Severity.MEDIUM
        elif confidence >= 0.3:
            return Severity.LOW
        else:
            return Severity.INFO

    def _generate_id(self, prefix: str, context: str) -> str:
        """Generate unique finding ID."""
        combined = f"{prefix}:{context}"
        hash_obj = hashlib.sha256(combined.encode())
        return f"{prefix}_{hash_obj.hexdigest()[:10]}"
