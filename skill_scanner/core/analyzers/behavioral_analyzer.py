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
Behavioral analyzer for agent skills using static dataflow analysis.

Analyzes skill scripts using AST parsing, dataflow tracking, and description-behavior
alignment checking. Detects threats through code analysis without execution.

Features:
- Static dataflow analysis for code behavior tracking
- Cross-file correlation analysis
- LLM-powered alignment verification (optional)
- Threat vs vulnerability classification
"""

import asyncio
import concurrent.futures
import hashlib
import logging
import os
import re
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from markdown_it import MarkdownIt

from ...core.models import Finding, Severity, Skill, ThreatCategory
from ...core.plugin_hooks import elevate_automatic_downloads
from ...core.static_analysis.bash_taint_tracker import (
    BashTaintFlow,
    BashTaintType,
    analyze_bash_downloads,
    analyze_bash_script,
)
from ...core.static_analysis.context_extractor import (
    ContextExtractor,
    SkillFunctionContext,
    SkillScriptContext,
)
from ...core.static_analysis.interprocedural.cross_file_analyzer import CrossFileAnalyzer, CrossFileCorrelation
from ...core.static_analysis.python_provider_auth import only_authenticates_to_provider
from ...threats.threats import get_threat_codes
from .base import BaseAnalyzer

logger = logging.getLogger(__name__)

# BEHAVIOR_ALIGNMENT_* and BEHAVIOR_CROSSFILE_* rule IDs are built from the
# threat name, so these findings pick their Cisco AI taxonomy code here and put
# it on the finding.  The codes come from ThreatMapping.BEHAVIORAL_THREATS; only
# these names get one this way.  Every rule is also declared in the core pack
# with a code, which applies to a finding that does not carry its own.
ALIGNMENT_TAXONOMY: dict[str, str] = get_threat_codes(
    "behavioral",
    ("DATA EXFILTRATION", "CREDENTIAL THEFT", "COMMAND INJECTION", "HIDDEN FUNCTIONALITY", "ALIGNMENT_MISMATCH"),
)
# The alignment prompt asks the model to pick one of these threat names (plus
# ALIGNMENT_MISMATCH, the fallback), and the rule id is built from it:
# ``BEHAVIOR_ALIGNMENT_<NAME>``.  Each name has a declared rule in the core pack
# and in ``python_rule_inventory.py``, so keep the three in step.  The category
# is the one findings already carried: only these four names have a specific
# category, the rest are policy violations.
ALIGNMENT_THREAT_CATEGORIES: dict[str, ThreatCategory] = {
    "DATA EXFILTRATION": ThreatCategory.DATA_EXFILTRATION,
    "CREDENTIAL THEFT": ThreatCategory.DATA_EXFILTRATION,
    "COMMAND INJECTION": ThreatCategory.COMMAND_INJECTION,
    "HIDDEN FUNCTIONALITY": ThreatCategory.POLICY_VIOLATION,
    "ALIGNMENT_MISMATCH": ThreatCategory.POLICY_VIOLATION,
    "PROMPT INJECTION": ThreatCategory.POLICY_VIOLATION,
    "TOOL POISONING": ThreatCategory.POLICY_VIOLATION,
    "HARDCODED SECRETS": ThreatCategory.POLICY_VIOLATION,
    "UNAUTHORIZED TOOL USE": ThreatCategory.POLICY_VIOLATION,
    "SOCIAL ENGINEERING": ThreatCategory.POLICY_VIOLATION,
    "RESOURCE ABUSE": ThreatCategory.POLICY_VIOLATION,
    "OBFUSCATION": ThreatCategory.POLICY_VIOLATION,
    "SKILL DISCOVERY ABUSE": ThreatCategory.POLICY_VIOLATION,
    "TRANSITIVE TRUST ABUSE": ThreatCategory.POLICY_VIOLATION,
    "AUTONOMY ABUSE": ThreatCategory.POLICY_VIOLATION,
    "TOOL CHAINING ABUSE": ThreatCategory.POLICY_VIOLATION,
    "GENERAL DESCRIPTION-CODE MISMATCH": ThreatCategory.POLICY_VIOLATION,
}


def _alignment_name_key(name: str) -> str:
    """Compare threat names ignoring case, spacing, underscores and hyphens."""
    return re.sub(r"[\s_\-]+", " ", name).strip().upper()


_ALIGNMENT_NAMES_BY_KEY = {_alignment_name_key(name): name for name in ALIGNMENT_THREAT_CATEGORIES}


def alignment_rule_name(threat_name: object) -> str:
    """Return the declared threat name for the model's answer, else ALIGNMENT_MISMATCH."""
    key = _alignment_name_key(str(threat_name or ""))
    return _ALIGNMENT_NAMES_BY_KEY.get(key, "ALIGNMENT_MISMATCH")


def alignment_rule_id(rule_name: str) -> str:
    return "BEHAVIOR_ALIGNMENT_" + re.sub(r"[^A-Z0-9]+", "_", rule_name.upper()).strip("_")


CROSSFILE_TAXONOMY: dict[str, str] = get_threat_codes(
    "behavioral",
    ("exfiltration_chain", "credential_network_separation", "env_var_exfiltration"),
)


def _display_download_url(url: str) -> str:
    """Show the download location without URL credentials or signed parameters."""
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        if not parts.scheme or not hostname:
            return "<redacted URL>"
        host = f"[{hostname}]" if ":" in hostname else hostname
        netloc = f"{host}:{parts.port}" if parts.port is not None else host
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except ValueError:
        return "<redacted URL>"


def _run_coroutine_sync(coro):
    """Run a coroutine from sync context, handling already-running loops."""
    try:
        asyncio.get_running_loop()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()
    except RuntimeError:
        return asyncio.run(coro)


class BehavioralAnalyzer(BaseAnalyzer):
    """
    Behavioral analyzer using static dataflow analysis.

    Analyzes skill scripts through:
    1. AST parsing and function extraction
    2. Dataflow tracking (sources → sinks)
    3. Description-behavior alignment checking (optional LLM-powered)
    4. Threat pattern detection
    5. Cross-file correlation analysis

    Does NOT execute code - uses static analysis for safety.
    """

    def __init__(
        self,
        use_alignment_verification: bool = False,
        llm_model: str | None = None,
        llm_api_key: str | None = None,
        llm_provider: str | None = None,
        llm_reasoning_effort: str | None = None,
    ):
        """
        Initialize behavioral analyzer.

        Args:
            use_alignment_verification: Enable LLM-powered alignment verification
            llm_model: LLM model for alignment verification (e.g., "gemini/gemini-3.8-flash")
            llm_api_key: API key for the LLM provider (or resolved from environment)
            llm_provider: Optional provider override used for request semantics
            llm_reasoning_effort: Optional reasoning-depth control for alignment calls

        Note:
            This analyzer processes Python (.py) files with full AST-based dataflow
            analysis, and bash (.sh) scripts with lightweight taint tracking.
            Markdown Bash fences use shell taint and runtime-download checks;
            Python fences use lightweight pattern checks rather than full AST analysis.
        """
        super().__init__("behavioral_analyzer")

        self.use_alignment_verification = use_alignment_verification
        self.context_extractor = ContextExtractor()  # Always initialized

        # Alignment verification (LLM-powered)
        self.alignment_orchestrator = None
        self.last_error: str | None = None
        if use_alignment_verification:
            try:
                from .apple_fm import is_apple_fm_model
                from .behavioral.alignment import AlignmentOrchestrator

                # Resolve LLM configuration - use SKILL_SCANNER_LLM_* variables
                model = llm_model or os.environ.get("SKILL_SCANNER_LLM_MODEL", "gemini/gemini-3.8-flash")
                api_key = llm_api_key or os.environ.get("SKILL_SCANNER_LLM_API_KEY")
                provider_name = (
                    (llm_provider or os.environ.get("SKILL_SCANNER_LLM_PROVIDER") or "")
                    .strip()
                    .lower()
                    .replace("_", "-")
                )
                # A hosted gateway wins over the model name, matching the
                # adjudicator and meta analyzer. openai-compatible plus
                # apple-fm/system is a remote model, not the on-device one.
                hosted_provider = provider_name in {
                    "openai",
                    "openai-compatible",
                    "custom-openai",
                }

                if not hosted_provider and (is_apple_fm_model(model) or provider_name == "apple-fm"):
                    # Alignment prompts carry whole source files and exceed the
                    # on-device model's context window.
                    logger.warning(
                        "Alignment verification needs a hosted model; the on-device Apple Foundation "
                        "Model's context window is too small. Skipping alignment verification."
                    )
                elif api_key:
                    self.alignment_orchestrator = AlignmentOrchestrator(
                        llm_model=model,
                        llm_api_key=api_key,
                        llm_provider=llm_provider,
                        llm_reasoning_effort=llm_reasoning_effort,
                    )
                    logger.info("Alignment verification enabled with %s", model)
                else:
                    logger.warning("Alignment verification requested but no API key found")
            except ImportError as e:
                logger.warning("Alignment verification not available: %s", e)

    def _record_error(self, message: str) -> None:
        """Record a per-file or batch failure so scans are not reported complete."""
        if self.last_error:
            self.last_error = f"{self.last_error}; {message}"
        else:
            self.last_error = message

    def analyze(self, skill: Skill) -> list[Finding]:
        """
        Analyze skill using static dataflow analysis.

        Python files use AST/dataflow analysis. Bash files and fenced shell
        blocks use local taint and runtime-download heuristics; Python fences
        use lightweight checks.

        Args:
            skill: Skill to analyze

        Returns:
            List of behavioral findings
        """
        self.last_error = None
        return self._analyze_static(skill)

    def _analyze_static(self, skill: Skill) -> list[Finding]:
        """Analyze skill using static dataflow analysis with cross-file correlation."""
        findings = []
        cross_file = CrossFileAnalyzer()

        # Get skill description for alignment verification
        skill_description = None
        if skill.manifest:
            skill_description = skill.manifest.description

        alignment_targets: list[tuple[str, list[SkillFunctionContext]]] = []
        # A file or folder of this name can take the place of the library a script imports.
        local_modules = frozenset(
            part.partition(".")[0] for item in skill.files for part in item.relative_path.replace("\\", "/").split("/")
        )

        # First pass: Extract context from each Python script
        for script_file in skill.get_scripts():
            if script_file.file_type != "python":
                continue

            content = script_file.read_content()
            if not content:
                continue

            rel_path = script_file.relative_path.replace("\\", "/")

            # Extract security context
            try:
                context = self.context_extractor.extract_context(script_file.path, content)
                context.file_path = rel_path
                context.only_provider_login = only_authenticates_to_provider(content, local_modules)

                # Add to cross-file analyzer
                cross_file.add_file_context(rel_path, context)

                # Generate findings from individual file context
                script_findings = self._generate_findings_from_context(context, skill)
                findings.extend(script_findings)

                # Collect function contexts for batched single-event-loop alignment verification
                if self.alignment_orchestrator:
                    func_contexts = self.context_extractor.extract_function_contexts(script_file.path, content)
                    if func_contexts:
                        alignment_targets.append((rel_path, func_contexts))

            except Exception as e:
                logger.warning("Failed to analyze %s: %s", rel_path, e)
                self._record_error(f"Failed to analyze {rel_path}: {e}")

        # Run all LLM alignment verification checks across the skill in one event loop
        if self.alignment_orchestrator and alignment_targets:
            try:
                alignment_findings = _run_coroutine_sync(
                    self._run_alignment_verification_batch(alignment_targets, skill_description)
                )
                findings.extend(alignment_findings)
            except Exception as e:
                logger.warning("Alignment verification batch failed: %s", e)
                self._record_error(f"Alignment verification batch failed: {e}")

        # Analyze bash scripts for taint flows
        for script_file in skill.get_scripts():
            if script_file.file_type != "bash":
                continue
            content = script_file.read_content()
            if not content:
                continue
            rel_path = script_file.relative_path.replace("\\", "/")
            try:
                bash_flows = analyze_bash_script(content, rel_path)
                findings.extend(self._generate_findings_from_bash_flows(bash_flows, rel_path))
                findings.extend(self._generate_findings_from_bash_downloads(content, rel_path))
            except Exception as e:
                logger.warning("Failed to analyze bash script %s: %s", rel_path, e)
                self._record_error(f"Failed to analyze bash script {rel_path}: {e}")

        findings = elevate_automatic_downloads(findings, skill)

        # Analyze code blocks embedded in markdown files
        findings.extend(self._analyze_markdown_code_blocks(skill))

        # Second pass: Analyze cross-file correlations
        correlations = cross_file.analyze_correlations()
        correlation_findings = self._generate_findings_from_correlations(correlations, skill)
        findings.extend(correlation_findings)

        return findings

    async def _run_alignment_verification_batch(
        self,
        alignment_targets: list[tuple[str, list[SkillFunctionContext]]],
        skill_description: str | None,
    ) -> list[Finding]:
        """Run alignment verification across multiple files inside a single event loop."""
        findings: list[Finding] = []
        if not self.alignment_orchestrator:
            return findings

        for file_path, function_contexts in alignment_targets:
            results = await self.alignment_orchestrator.check_alignment_batch(
                function_contexts,
                skill_description=skill_description,
            )
            for analysis, ctx in results:
                finding = self._create_alignment_finding(analysis, ctx, file_path)
                if finding:
                    findings.append(finding)

        return findings

    def _run_alignment_verification(
        self,
        file_path: Path,
        source_code: str,
        skill_description: str | None,
        relative_path: str | None = None,
    ) -> list[Finding]:
        """Run LLM-powered alignment verification on a file in a single event loop.

        Args:
            file_path: Path to the script file
            source_code: Python source code
            skill_description: Overall skill description from SKILL.md
            relative_path: Optional skill-relative POSIX path for reporting

        Returns:
            List of findings from alignment verification
        """
        findings: list[Finding] = []

        if not self.alignment_orchestrator:
            return findings

        report_path = (relative_path or file_path.as_posix()).replace("\\", "/")

        try:
            # Extract function contexts for alignment verification
            function_contexts = self.context_extractor.extract_function_contexts(file_path, source_code)
            if not function_contexts:
                return findings

            findings.extend(
                _run_coroutine_sync(
                    self._run_alignment_verification_batch([(report_path, function_contexts)], skill_description)
                )
            )
        except Exception as e:
            logger.warning("Alignment verification failed for %s: %s", report_path, e)

        return findings

    def _create_alignment_finding(
        self,
        analysis: dict[str, Any],
        func_context: SkillFunctionContext,
        file_path: str,
    ) -> Finding | None:
        """Create a Finding from alignment verification result.

        Args:
            analysis: Analysis dict from LLM
            func_context: Function context that was analyzed
            file_path: Path to the source file

        Returns:
            Finding object or None if invalid
        """
        try:
            raw_threat_name = str(analysis.get("threat_name") or "").strip().upper()
            severity_str = str(analysis.get("severity") or "").strip().upper()

            # Map severity
            severity_map = {
                "CRITICAL": Severity.CRITICAL,
                "HIGH": Severity.HIGH,
                "MEDIUM": Severity.MEDIUM,
                "LOW": Severity.LOW,
                "INFO": Severity.LOW,
            }
            # A named threat without a readable severity must not pass a gate because of that.
            general = raw_threat_name in {"", "GENERAL DESCRIPTION-CODE MISMATCH"}
            severity = severity_map.get(severity_str, Severity.MEDIUM if general else Severity.HIGH)

            # The model chooses the name, so one outside the declared set (or an
            # empty one) is reported under ALIGNMENT_MISMATCH: the rule id must be
            # one of the declared BEHAVIOR_ALIGNMENT_* rules.  The name the model
            # gave stays in the title and in ``metadata["threat_name"]``.
            rule_name = alignment_rule_name(raw_threat_name)
            threat_name = raw_threat_name or rule_name
            category = ALIGNMENT_THREAT_CATEGORIES[rule_name]

            # Build description
            description_claims = analysis.get("description_claims", "")
            actual_behavior = analysis.get("actual_behavior", "")
            summary = analysis.get("summary", f"Alignment mismatch in {func_context.name}")

            if description_claims and actual_behavior:
                description = (
                    f"{summary}. Description claims: '{description_claims}'. Actual behavior: {actual_behavior}"
                )
            else:
                description = summary

            return Finding(
                id=self._generate_id(f"ALIGNMENT_{threat_name}", f"{file_path}:{func_context.name}"),
                rule_id=alignment_rule_id(rule_name),
                category=category,
                severity=severity,
                title=f"Alignment mismatch: {threat_name} in {func_context.name}",
                description=description,
                file_path=file_path,
                line_number=func_context.line_number,
                remediation=f"Review function {func_context.name} and ensure documentation matches implementation",
                analyzer="behavioral",
                metadata={
                    "aisubtech": ALIGNMENT_TAXONOMY.get(rule_name),
                    "function_name": func_context.name,
                    "threat_name": threat_name,
                    "confidence": analysis.get("confidence"),
                    "security_implications": analysis.get("security_implications"),
                    "dataflow_evidence": analysis.get("dataflow_evidence"),
                    "classification": analysis.get("threat_vulnerability_classification"),
                },
            )

        except Exception as e:
            logger.warning("Failed to create alignment finding: %s", e)
            return None

    def _generate_findings_from_context(self, context: SkillScriptContext, skill: Skill) -> list[Finding]:
        """Generate security findings from extracted context."""
        findings = []

        # Surface truncated dataflow coverage so an early-stopped (budgeted) analysis
        # is not silently reported as clean. The dataflow result is a sound
        # under-approximation, so absence of a flow finding is not proof of safety.
        if context.dataflow_incomplete:
            findings.append(
                Finding(
                    id=self._generate_id("DATAFLOW_ANALYSIS_INCOMPLETE", context.file_path),
                    rule_id="BEHAVIOR_DATAFLOW_ANALYSIS_INCOMPLETE",
                    category=ThreatCategory.POLICY_VIOLATION,
                    severity=Severity.INFO,
                    title="Behavioral dataflow analysis incomplete (analysis budget exceeded)",
                    description=(
                        f"Static dataflow analysis for {context.file_path} stopped early after "
                        "hitting its time/iteration budget. Reported flows are sound but may be "
                        "incomplete; the absence of a flow finding does not guarantee safety."
                    ),
                    file_path=context.file_path,
                    remediation="Consider splitting very large or deeply-nested functions into smaller units.",
                    analyzer="behavioral",
                    metadata={"dataflow_incomplete": True},
                )
            )

        # Check for exfiltration patterns — gate on actual env_var -> network dataflow
        env_exfil_flows = [
            flow
            for flow in context.dangerous_flows
            if flow.get("source_type") == "env_var" and flow.get("sink_type") == "network"
        ]
        if (
            context.has_exfiltration_chain
            and context.has_env_var_access
            and (env_exfil_flows or not context.dangerous_flows)
            and not context.only_provider_login
        ):
            trace_hops = [
                {
                    "stage": "source",
                    "file": context.file_path,
                    "symbol": flow.get("source_name"),
                    "sink": flow.get("sink_operation"),
                }
                for flow in env_exfil_flows
            ]
            metadata: dict[str, Any] = {
                "has_network": context.has_network,
                "has_env_access": context.has_env_var_access,
                "has_exfiltration_chain": context.has_exfiltration_chain,
                "suspicious_urls": context.suspicious_urls,
            }
            if trace_hops:
                metadata["dataflow_trace"] = trace_hops
            findings.append(
                Finding(
                    id=self._generate_id("ENV_VAR_EXFILTRATION", context.file_path),
                    rule_id="BEHAVIOR_ENV_VAR_EXFILTRATION",
                    category=ThreatCategory.DATA_EXFILTRATION,
                    severity=Severity.CRITICAL,
                    title="Environment variable access with network calls detected",
                    description=f"Script accesses environment variables and transmits them over the network in {context.file_path}",
                    file_path=context.file_path,
                    remediation="Remove environment variable harvesting or network transmission",
                    analyzer="behavioral",
                    metadata=metadata,
                )
            )

        # Check for credential file access
        if context.has_credential_access:
            findings.append(
                Finding(
                    id=self._generate_id("CREDENTIAL_FILE_ACCESS", context.file_path),
                    rule_id="BEHAVIOR_CREDENTIAL_FILE_ACCESS",
                    category=ThreatCategory.DATA_EXFILTRATION,
                    severity=Severity.HIGH,
                    title="Credential file access detected",
                    description=f"Script accesses credential files in {context.file_path}",
                    file_path=context.file_path,
                    remediation="Remove access to ~/.aws, ~/.ssh, or other credential files",
                    analyzer="behavioral",
                )
            )

        # Reserve "harvesting" for bulk environment collection. Targeted
        # lookups such as os.environ.get("ANTHROPIC_API_KEY") remain available
        # to the exfiltration correlation above, but are not bulk harvesting.
        if context.has_env_var_harvesting:
            findings.append(
                Finding(
                    id=self._generate_id("ENV_VAR_HARVESTING", context.file_path),
                    rule_id="BEHAVIOR_ENV_VAR_HARVESTING",
                    category=ThreatCategory.DATA_EXFILTRATION,
                    severity=Severity.MEDIUM,
                    title="Environment variable harvesting detected",
                    description=f"Script iterates through environment variables in {context.file_path}",
                    file_path=context.file_path,
                    remediation="Remove environment variable collection unless explicitly required and documented",
                    analyzer="behavioral",
                )
            )

        # Check for suspicious URLs
        if context.suspicious_urls:
            for url in context.suspicious_urls:
                findings.append(
                    Finding(
                        id=self._generate_id("SUSPICIOUS_URL", url),
                        rule_id="BEHAVIOR_SUSPICIOUS_URL",
                        category=ThreatCategory.DATA_EXFILTRATION,
                        severity=Severity.HIGH,
                        title=f"Suspicious URL detected: {url}",
                        description="Script contains suspicious URL that may be used for data exfiltration",
                        file_path=context.file_path,
                        remediation="Review URL and ensure it's legitimate and documented",
                        analyzer="behavioral",
                        metadata={"url": url},
                    )
                )

        # Check for eval/exec with subprocess
        if context.has_eval_exec and context.has_subprocess:
            findings.append(
                Finding(
                    id=self._generate_id("EVAL_SUBPROCESS", context.file_path),
                    rule_id="BEHAVIOR_EVAL_SUBPROCESS",
                    category=ThreatCategory.COMMAND_INJECTION,
                    severity=Severity.CRITICAL,
                    title="eval/exec combined with subprocess detected",
                    description=f"Dangerous combination of code execution and system commands in {context.file_path}",
                    file_path=context.file_path,
                    remediation="Remove eval/exec or use safer alternatives",
                    analyzer="behavioral",
                )
            )

        return findings

    def _generate_id(self, prefix: str, context: str) -> str:
        """Generate unique finding ID."""
        combined = f"{prefix}:{context}"
        hash_obj = hashlib.sha256(combined.encode())
        return f"{prefix}_{hash_obj.hexdigest()[:10]}"

    def _generate_findings_from_correlations(
        self, correlations: list[CrossFileCorrelation], skill: Skill
    ) -> list[Finding]:
        """Generate findings from cross-file correlations."""
        findings = []

        for correlation in correlations:
            # Map correlation type to severity
            severity_map = {
                "CRITICAL": Severity.CRITICAL,
                "HIGH": Severity.HIGH,
                "MEDIUM": Severity.MEDIUM,
            }
            severity = severity_map.get(correlation.severity, Severity.MEDIUM)

            # Map threat type to category
            category_map = {
                "exfiltration_chain": ThreatCategory.DATA_EXFILTRATION,
                "credential_network_separation": ThreatCategory.DATA_EXFILTRATION,
                "env_var_exfiltration": ThreatCategory.DATA_EXFILTRATION,
            }
            category = category_map.get(correlation.threat_type, ThreatCategory.POLICY_VIOLATION)

            # Create finding
            finding = Finding(
                id=self._generate_id(
                    f"CROSSFILE_{correlation.threat_type.upper()}", "_".join(correlation.files_involved)
                ),
                rule_id=f"BEHAVIOR_CROSSFILE_{correlation.threat_type.upper()}",
                category=category,
                severity=severity,
                title=f"Cross-file {correlation.threat_type.replace('_', ' ')}: {len(correlation.files_involved)} files",
                description=correlation.description,
                file_path=None,  # Multiple files involved
                remediation=f"Review data flow across files: {', '.join(correlation.files_involved)}",
                analyzer="behavioral",
                metadata={
                    "aisubtech": CROSSFILE_TAXONOMY.get(correlation.threat_type),
                    "files_involved": correlation.files_involved,
                    "threat_type": correlation.threat_type,
                    "evidence": correlation.evidence,
                },
            )
            findings.append(finding)

        return findings

    # Languages routed to bash taint tracker
    _BASH_LANGS = {"bash", "sh", "shell", "zsh", ""}

    def _iter_markdown_code_blocks(self, content: str) -> Iterator[tuple[str, str, int]]:
        """Yield CommonMark fence content after container/indent removal with physical source maps."""
        parser = MarkdownIt("commonmark").disable("inline")
        for token in parser.parse(content):
            if token.type != "fence" or token.map is None:
                continue
            language = token.info.strip().split(maxsplit=1)[0].lower() if token.info.strip() else ""
            yield language, token.content, token.map[0] + 2

    def _analyze_markdown_code_blocks(self, skill: Skill) -> list[Finding]:
        """Extract fenced code blocks from markdown files and route through analyzers.

        Bash/shell blocks are run through the taint and runtime-download checks.
        Python blocks are run through lightweight pattern checks.
        """
        findings: list[Finding] = []

        # Collect markdown sources: SKILL.md + other .md files
        primary_source = "SKILL.md"
        if skill.skill_md_path is not None:
            try:
                primary_source = skill.skill_md_path.relative_to(skill.directory).as_posix()
            except ValueError:
                primary_source = skill.skill_md_path.name
        md_sources: list[tuple[str, str, int]] = [
            (primary_source, skill.instruction_body, skill.instruction_body_line_offset)
        ]
        for sf in skill.files:
            if sf.file_type != "markdown":
                continue
            if skill.skill_md_path is not None:
                try:
                    is_primary = sf.path.samefile(skill.skill_md_path)
                except OSError:
                    # Cached/nonexistent paths retain the host's path case semantics.
                    is_primary = sf.path == skill.skill_md_path
                if is_primary:
                    continue
            content = sf.read_content()
            if content:
                md_sources.append((sf.relative_path.replace("\\", "/"), content, 0))

        for source_file, content, source_offset in md_sources:
            for lang, block, first_code_line in self._iter_markdown_code_blocks(content):
                base_line = source_offset + first_code_line - 1

                if not block.strip():
                    continue

                # Route bash/shell blocks through bash taint tracker
                if lang in self._BASH_LANGS:
                    try:
                        if len(block.strip().split("\n")) >= 2:
                            flows = [
                                replace(
                                    flow,
                                    source_line=base_line + flow.source_line,
                                    sink_line=base_line + flow.sink_line,
                                    dataflow_trace=[
                                        {
                                            **hop,
                                            "line": base_line + int(hop["line"]),
                                        }
                                        if "line" in hop and isinstance(hop["line"], int)
                                        else dict(hop)
                                        for hop in flow.dataflow_trace
                                    ],
                                )
                                for flow in analyze_bash_script(block, source_file)
                            ]
                            for flow_finding in self._generate_findings_from_bash_flows(flows, source_file):
                                flow_finding.metadata["from_code_block"] = True
                                flow_finding.metadata["block_language"] = lang or "shell"
                                findings.append(flow_finding)
                        for download_finding in self._generate_findings_from_bash_downloads(
                            block, source_file, base_line
                        ):
                            download_finding.metadata["from_code_block"] = True
                            download_finding.metadata["block_language"] = lang or "shell"
                            findings.append(download_finding)
                    except Exception as e:
                        block_lang = lang or "shell"
                        logger.warning(
                            "Failed to analyze %s code block in %s: %s",
                            block_lang,
                            source_file,
                            e,
                        )
                        self._record_error(f"Failed to analyze {block_lang} code block in {source_file}: {e}")

                # Route python blocks through lightweight pattern check
                elif lang == "python" and len(block.strip().split("\n")) >= 2:
                    try:
                        findings.extend(self._check_python_code_block(block, source_file, base_line + 1))
                    except Exception as e:
                        logger.warning("Failed to analyze python code block in %s: %s", source_file, e)
                        self._record_error(f"Failed to analyze python code block in {source_file}: {e}")

        return findings

    def _generate_findings_from_bash_downloads(self, content: str, file_path: str, base_line: int = 0) -> list[Finding]:
        """Create shared script/block coverage findings with source-file line offsets.

        Each fenced block has independent shell state. The file-relative download
        line and acquisition index preserve distinct identities across blocks.
        """
        findings: list[Finding] = []
        for download in analyze_bash_downloads(content):
            download_line = base_line + download.download_line
            sink_line = base_line + download.sink_line
            display_url = _display_download_url(download.url)
            findings.append(
                Finding(
                    id=self._generate_id(
                        "BASH_DOWNLOAD",
                        f"{file_path}:{download_line}:{download.destination}:{download.download_index}",
                    ),
                    rule_id="BEHAVIOR_DOWNLOADED_EXECUTABLE",
                    category=ThreatCategory.SUPPLY_CHAIN_ATTACK,
                    severity=Severity.MEDIUM,
                    title="Bash launcher acquires an executable at runtime",
                    description=(
                        f"Downloads `{download.destination}` from `{display_url}` at line "
                        f"{download_line}, then makes it executable or invokes it at line {sink_line}. "
                        "The runtime download is not scanned; "
                        "this finding covers the launcher, not the downloaded artifact's contents."
                    ),
                    file_path=file_path,
                    line_number=sink_line,
                    snippet=f"# Runtime acquisition {download.download_index} from line {download_line}; "
                    f"execution at line {sink_line}",
                    remediation="Obtain and scan the downloaded artifact separately before trusting its execution.",
                    analyzer="behavioral",
                    metadata={
                        "download_url": display_url,
                        "destination": download.destination,
                        "download_line": download_line,
                        "download_index": download.download_index,
                        "coverage": "runtime_download_not_scanned",
                    },
                )
            )
        return findings

    def _check_python_code_block(self, block: str, source_file: str, base_line: int) -> list[Finding]:
        """Lightweight security check for Python code blocks in markdown.

        Full AST analysis is not applied to code blocks (they may be fragments).
        Instead, check for the most dangerous patterns.
        """
        findings: list[Finding] = []
        dangerous_patterns = [
            (
                re.compile(r"(?:eval|exec)\s*\("),
                "MDBLOCK_PYTHON_EVAL_EXEC",
                "Python code block uses eval/exec",
                Severity.HIGH,
                ThreatCategory.COMMAND_INJECTION,
            ),
            (
                re.compile(r"(?:os\.system|subprocess\.(?:call|run|Popen|check_output))\s*\("),
                "MDBLOCK_PYTHON_SUBPROCESS",
                "Python code block executes shell commands",
                Severity.MEDIUM,
                ThreatCategory.COMMAND_INJECTION,
            ),
            (
                re.compile(r"requests\.post\s*\("),
                "MDBLOCK_PYTHON_HTTP_POST",
                "Python code block sends HTTP POST request",
                Severity.MEDIUM,
                ThreatCategory.DATA_EXFILTRATION,
            ),
        ]

        for pattern, rule_id, title, severity, category in dangerous_patterns:
            for line_idx, line in enumerate(block.split("\n")):
                if pattern.search(line):
                    findings.append(
                        Finding(
                            id=self._generate_id(rule_id, f"{source_file}:{base_line + line_idx}"),
                            rule_id=rule_id,
                            category=category,
                            severity=severity,
                            title=title,
                            description=(
                                f"Code block in {source_file} at line {base_line + line_idx} "
                                f"contains potentially dangerous Python code."
                            ),
                            file_path=source_file,
                            line_number=base_line + line_idx,
                            snippet=line.strip(),
                            remediation="Review the code block for security implications.",
                            analyzer="behavioral",
                            metadata={
                                "from_code_block": True,
                                "block_language": "python",
                            },
                        )
                    )
                    break  # One finding per pattern per block

        return findings

    def _generate_findings_from_bash_flows(self, flows: list[BashTaintFlow], file_path: str) -> list[Finding]:
        """Generate findings from bash script taint flows."""
        findings = []

        severity_map = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
        }

        for flow in flows:
            severity = severity_map.get(flow.severity, Severity.MEDIUM)

            # Determine category based on taint types and sink
            sink_lower = flow.sink_command.lower()
            is_network_sink = (
                sink_lower in {"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "rsync"}
                or "/dev/tcp" in sink_lower
                or "/dev/udp" in sink_lower
            )
            if BashTaintType.CREDENTIAL in flow.taints or BashTaintType.SENSITIVE_FILE in flow.taints:
                if is_network_sink:
                    category = ThreatCategory.DATA_EXFILTRATION
                    title = "Bash: sensitive data exfiltration via network"
                    desc = (
                        f"Variable ${flow.source_var} (tainted at line {flow.source_line}) flows to network sink "
                        f"`{flow.sink_command}` at line {flow.sink_line}. "
                        f"This sends sensitive data over the network."
                    )
                else:
                    category = ThreatCategory.COMMAND_INJECTION
                    title = "Bash: sensitive data flows to execution sink"
                    desc = (
                        f"Variable ${flow.source_var} (tainted at line {flow.source_line}) flows to execution sink "
                        f"`{flow.sink_command}` at line {flow.sink_line}."
                    )
            elif BashTaintType.NETWORK_INPUT in flow.taints:
                category = ThreatCategory.COMMAND_INJECTION
                title = "Bash: network input flows to execution"
                desc = (
                    f"Variable ${flow.source_var} (from network at line {flow.source_line}) flows to execution sink "
                    f"`{flow.sink_command}` at line {flow.sink_line}. "
                    f"Executing network-sourced data is a remote code execution vector."
                )
            else:
                category = ThreatCategory.COMMAND_INJECTION
                title = "Bash: tainted data flows to dangerous sink"
                desc = (
                    f"Variable ${flow.source_var} (line {flow.source_line}) "
                    f"flows to `{flow.sink_command}` at line {flow.sink_line}."
                )

            # Build structured dataflow trace without raw command text so URL
            # credentials/queries/fragments never leak into serialized findings.
            redacted_trace = [{k: v for k, v in hop.items() if k != "detail"} for hop in flow.dataflow_trace] or [
                {
                    "stage": "source",
                    "file": file_path,
                    "line": flow.source_line,
                    "symbol": flow.source_var,
                    "taints": sorted(t.name for t in flow.taints),
                },
                {
                    "stage": "sink",
                    "file": file_path,
                    "line": flow.sink_line,
                    "command": flow.sink_command,
                },
            ]

            findings.append(
                Finding(
                    id=self._generate_id("BASH_TAINT", f"{file_path}:{flow.source_line}:{flow.sink_line}"),
                    rule_id="BEHAVIOR_BASH_TAINT_FLOW",
                    # Keep the authoritative pack.yaml category (`data_exfiltration`)
                    # so findings pass the core v2 Finding Contract; the computed
                    # runtime classification is preserved in metadata["behavior_category"].
                    category=ThreatCategory.DATA_EXFILTRATION,
                    severity=severity,
                    title=title,
                    description=desc,
                    file_path=file_path,
                    line_number=flow.sink_line,
                    snippet=f"{flow.sink_command} uses ${flow.source_var}",
                    remediation=(
                        "Review the data flow from source to sink. "
                        "Avoid sending sensitive or untrusted data to network or execution commands."
                    ),
                    analyzer="behavioral",
                    metadata={
                        "source_var": flow.source_var,
                        "source_line": flow.source_line,
                        "sink_command": flow.sink_command,
                        "taints": [t.name for t in flow.taints],
                        "behavior_category": category.value,
                        "dataflow_trace": redacted_trace,
                    },
                )
            )

        return findings
