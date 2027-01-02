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
Data models for agent skills and security findings.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    """Severity levels for security findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    SAFE = "SAFE"


class ThreatCategory(str, Enum):
    """Categories of security threats."""

    PROMPT_INJECTION = "prompt_injection"
    COMMAND_INJECTION = "command_injection"
    DATA_EXFILTRATION = "data_exfiltration"
    UNAUTHORIZED_TOOL_USE = "unauthorized_tool_use"
    OBFUSCATION = "obfuscation"
    HARDCODED_SECRETS = "hardcoded_secrets"
    SOCIAL_ENGINEERING = "social_engineering"
    RESOURCE_ABUSE = "resource_abuse"
    POLICY_VIOLATION = "policy_violation"
    MALWARE = "malware"
    HARMFUL_CONTENT = "harmful_content"
    # New threat categories
    SKILL_DISCOVERY_ABUSE = "skill_discovery_abuse"
    TRANSITIVE_TRUST_ABUSE = "transitive_trust_abuse"
    AUTONOMY_ABUSE = "autonomy_abuse"
    TOOL_CHAINING_ABUSE = "tool_chaining_abuse"
    UNICODE_STEGANOGRAPHY = "unicode_steganography"
    SUPPLY_CHAIN_ATTACK = "supply_chain_attack"


def _split_allowed_tools(value: str) -> list[str]:
    """Split comma- or space-separated tools without splitting scoped commands."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for char in value:
        if quote is not None:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")" and depth > 0:
            depth -= 1
        elif depth == 0 and (char == "," or char.isspace()):
            part = "".join(current).strip()
            if part:
                parts.append(part)
            current.clear()
            continue
        current.append(char)
    last = "".join(current).strip()
    if last:
        parts.append(last)
    return parts


@dataclass
class SkillManifest:
    """Parsed YAML frontmatter from SKILL.md.

    Supports Codex Skills and Cursor Agent Skills formats,
    which follow the Agent Skills specification. The format includes:
    - Required: name, description
    - Optional: license, compatibility, allowed-tools, metadata
    - Cursor Skills: disable-model-invocation (controls automatic invocation)
    - Codex Skills: metadata.short-description (optional user-facing description)
    """

    name: str
    description: str
    license: str | None = None
    compatibility: str | None = None
    allowed_tools: list[str] | str | None = None
    metadata: dict[str, Any] | None = None
    disable_model_invocation: bool = False

    def __post_init__(self):
        """Normalize allowed_tools to list."""
        if isinstance(self.allowed_tools, str):
            # Preserve scoped Bash patterns, including spaces and commas in
            # command arguments, while accepting both documented list forms.
            self.allowed_tools = _split_allowed_tools(self.allowed_tools)
        elif isinstance(self.allowed_tools, list):
            # Frontmatter is untrusted YAML: drop entries that are not tool
            # names rather than let a number or null abort the scan later.
            self.allowed_tools = [tool for tool in self.allowed_tools if isinstance(tool, str)]
        else:
            self.allowed_tools = []

    @property
    def short_description(self) -> str | None:
        """Get short-description from metadata (Codex Skills format)."""
        if self.metadata and isinstance(self.metadata, dict):
            return self.metadata.get("short-description")
        return None


@dataclass(frozen=True)
class FileIssue:
    """Something about a file that kept the scanner from judging it in the normal way."""

    kind: str  # 'source_encoding' or 'notebook'
    reason: str
    severity: Severity
    # True when content that could run was not analyzed, so the scan is incomplete.
    incomplete: bool = False


@dataclass
class SkillFile:
    """A file within a skill package."""

    path: Path
    relative_path: str
    file_type: str  # 'markdown', 'python', 'bash', 'binary', 'other'
    content: str | None = None
    size_bytes: int = 0
    # Extraction metadata (populated when file was extracted from an archive)
    extracted_from: str | None = None
    archive_depth: int = 0
    # Set on a file that is not on disk: another text of the file with this relative path,
    # such as the code cells of a notebook. ``path`` is then the path of that file, so
    # only ``content`` holds the text to analyze.
    derived_from: str | None = None
    issues: list[FileIssue] = field(default_factory=list)

    def read_content(self) -> str:
        """Read file content if not already loaded."""
        if self.content is None and self.path.exists():
            try:
                with open(self.path, encoding="utf-8") as f:
                    self.content = f.read()
            except (OSError, UnicodeDecodeError):
                self.content = ""  # Binary or unreadable file
        return self.content or ""

    @property
    def is_hidden(self) -> bool:
        """Check if this file is a hidden file (dotfile) or inside a hidden directory.

        Git keeps its hooks and config in ``.git``, so being there does not make a file hidden.
        """
        path = Path(self.relative_path)
        return path.name.startswith(".") or any(
            part.startswith(".") and part not in {".", ".git"} for part in path.parts[:-1]
        )

    @property
    def is_pycache(self) -> bool:
        """Check if this file is inside a __pycache__ directory."""
        return "__pycache__" in Path(self.relative_path).parts


@dataclass
class Skill:
    """Represents a complete Agent Skill package.

    Supports the Agent Skills specification format used by
    OpenAI Codex Skills and Cursor Agent Skills. The package structure includes:
    - SKILL.md (required): Manifest and instructions
    - scripts/ (optional): Executable code
    - references/ (optional): Documentation files
    - assets/ (optional): Templates and resources
    """

    directory: Path
    manifest: SkillManifest
    skill_md_path: Path
    instruction_body: str
    files: list[SkillFile] = field(default_factory=list)
    referenced_files: list[str] = field(default_factory=list)
    # Number of physical source lines stripped before ``instruction_body``.
    # Signature matches add this zero-based offset to their body-relative line
    # number so finding identities point back to the original SKILL.md.
    instruction_body_line_offset: int = 0
    # False only when the scanner recovered an inert body after the strict
    # manifest parser rejected missing/malformed metadata.  Analyzers may
    # still inspect package content, but must not infer capability declarations
    # from the synthesized manifest.
    manifest_complete: bool = True
    load_metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.manifest.name

    @property
    def description(self) -> str:
        return self.manifest.description

    def get_scripts(self) -> list[SkillFile]:
        """Get all script files (Python, Bash, JavaScript, TypeScript)."""
        return [f for f in self.files if f.file_type in ("python", "bash", "javascript", "typescript")]

    def get_markdown_files(self) -> list[SkillFile]:
        """Get all markdown files."""
        return [f for f in self.files if f.file_type == "markdown"]


@dataclass
class Finding:
    """A security issue discovered in a skill."""

    id: str  # Unique finding identifier (e.g., rule ID + line number)
    rule_id: str  # Rule that triggered this finding
    category: ThreatCategory
    severity: Severity
    title: str
    description: str
    file_path: str | None = None
    line_number: int | None = None
    snippet: str | None = None
    remediation: str | None = None
    analyzer: str | None = None  # Which analyzer produced this finding (e.g., "static", "llm", "behavioral")
    metadata: dict[str, Any] = field(default_factory=dict)
    # The findings this one stands for after duplicates were merged, as they were before
    # the merge and including this one. Empty for a finding that was never merged.
    # Reports carry the same list in ``metadata["merged_findings"]``.
    merged_findings: "list[Finding]" = field(default_factory=list, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        """Convert finding to dictionary."""
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "analyzer": self.analyzer,
            "metadata": self.metadata,
        }


@dataclass
class ScanResult:
    """Results from scanning a single skill."""

    skill_name: str
    skill_directory: str
    findings: list[Finding] = field(default_factory=list)
    # Findings removed by a scoped policy suppression.  Kept out of ``findings``
    # so verdicts, counters, and exit codes reflect the post-suppression set,
    # but retained here (and in SARIF) so the decision stays auditable.
    suppressed_findings: list[Finding] = field(default_factory=list)
    scan_duration_seconds: float = 0.0
    analyzers_used: list[str] = field(default_factory=list)
    analyzers_failed: list[dict[str, str]] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    analyzability_score: float | None = None
    analyzability_details: dict[str, Any] | None = None
    scan_metadata: dict[str, Any] | None = None
    llm_usage: dict[str, int] | None = None

    @property
    def is_safe(self) -> bool:
        """Check if skill passed all security checks."""
        return not any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in self.findings)

    @property
    def scan_complete(self) -> bool:
        """Return False when a requested analyzer failed and the scan is incomplete.

        This is reported separately from ``is_safe``, which only reflects findings.
        A ``skill_loader`` entry means the manifest was malformed or missing a
        field. The skill was still scanned, so that entry does not count. A skill
        that could not be loaded at all was not scanned, so it is never complete.
        """
        return not self.failed_analyzers

    @property
    def failed_analyzers(self) -> list[dict[str, str]]:
        """The failures that make the scan incomplete."""
        failed = [entry for entry in self.analyzers_failed if entry.get("analyzer") != "skill_loader"]
        loader = (self.scan_metadata or {}).get("loader")
        if not failed and isinstance(loader, dict) and loader.get("content_scanned") is False:
            # Loading stopped before any analyzer could run.
            return [{"analyzer": "skill_loader", "error": str(loader.get("strict_error_code") or "SKILL_LOAD_FAILED")}]
        return failed

    @property
    def reported_failures(self) -> list[dict[str, str]]:
        """Every failure to show in a report, including a skill that could not be loaded."""
        return self.analyzers_failed + [entry for entry in self.failed_analyzers if entry not in self.analyzers_failed]

    @property
    def status_tag(self) -> str:
        """Short status for text reports; an incomplete scan is never ``[OK]``."""
        if not self.is_safe:
            return "[FAIL]"
        return "[OK]" if self.scan_complete else "[INCOMPLETE]"

    @property
    def status_label(self) -> str:
        """Status line for text reports."""
        if self.scan_complete:
            detail = "SAFE" if self.is_safe else "ISSUES FOUND"
        else:
            detail = "ANALYZER FAILED" if self.is_safe else "ISSUES FOUND, ANALYZER FAILED"
        return f"{self.status_tag} {detail}"

    @property
    def max_severity(self) -> Severity:
        """Get the highest severity level found."""
        if not self.findings:
            return Severity.SAFE

        severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        for severity in severity_order:
            if any(f.severity == severity for f in self.findings):
                return severity
        return Severity.SAFE

    def get_findings_by_severity(self, severity: Severity) -> list[Finding]:
        """Get all findings of a specific severity."""
        return [f for f in self.findings if f.severity == severity]

    def get_findings_by_category(self, category: ThreatCategory) -> list[Finding]:
        """Get all findings of a specific category."""
        return [f for f in self.findings if f.category == category]

    def to_dict(self) -> dict[str, Any]:
        """Convert scan result to dictionary.

        Output format is compatible with mcp-scanner-plugin's SkillResultParser.
        See: https://github.com/cisco/mcp-scanner-plugin
        """
        result = {
            "skill_name": self.skill_name,
            "skill_path": self.skill_directory,
            "is_safe": self.is_safe,
            "scan_complete": self.scan_complete,
            "max_severity": self.max_severity.value,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "scan_duration_seconds": self.scan_duration_seconds,
            "duration_ms": int(self.scan_duration_seconds * 1000),  # Plugin expects duration_ms
            "analyzers_used": self.analyzers_used,
            "timestamp": self.timestamp.isoformat(),
            "scan_metadata": self.scan_metadata or {},
        }
        if self.reported_failures:
            result["analyzers_failed"] = self.reported_failures
        if self.llm_usage:
            result["llm_usage"] = self.llm_usage
        if self.suppressed_findings:
            result["suppressed_findings"] = [f.to_dict() for f in self.suppressed_findings]
        return result


@dataclass
class Report:
    """Aggregated report from scanning one or more skills."""

    scan_results: list[ScanResult] = field(default_factory=list)
    total_skills_scanned: int = 0
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    safe_count: int = 0
    skills_skipped: list[dict[str, str]] = field(default_factory=list)
    cross_skill_findings: list[Finding] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))

    def _increment_severity_counters(self, findings: list[Finding]) -> None:
        for finding in findings:
            if finding.severity == Severity.CRITICAL:
                self.critical_count += 1
            elif finding.severity == Severity.HIGH:
                self.high_count += 1
            elif finding.severity == Severity.MEDIUM:
                self.medium_count += 1
            elif finding.severity == Severity.LOW:
                self.low_count += 1
            elif finding.severity == Severity.INFO:
                self.info_count += 1

    def add_scan_result(self, result: ScanResult):
        """Add a scan result and update counters."""
        self.scan_results.append(result)
        self.total_skills_scanned += 1
        self.total_findings += len(result.findings)
        self._increment_severity_counters(result.findings)

        if result.is_safe:
            self.safe_count += 1

    def add_cross_skill_findings(self, findings: list[Finding]) -> None:
        """Add cross-skill findings without inflating skill counts."""
        self.cross_skill_findings.extend(findings)
        self.total_findings += len(findings)
        self._increment_severity_counters(findings)

    def to_dict(self) -> dict[str, Any]:
        """Convert report to dictionary."""
        result: dict[str, Any] = {
            "summary": {
                "total_skills_scanned": self.total_skills_scanned,
                "total_findings": self.total_findings,
                "safe_skills": self.safe_count,
                "findings_by_severity": {
                    "critical": self.critical_count,
                    "high": self.high_count,
                    "medium": self.medium_count,
                    "low": self.low_count,
                    "info": self.info_count,
                },
                "timestamp": self.timestamp.isoformat(),
            },
            "results": [r.to_dict() for r in self.scan_results],
        }
        if self.cross_skill_findings:
            result["cross_skill_findings"] = [f.to_dict() for f in self.cross_skill_findings]
        if self.skills_skipped:
            result["summary"]["skills_skipped"] = self.skills_skipped
        return result
