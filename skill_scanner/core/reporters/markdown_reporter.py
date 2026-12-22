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
Markdown format reporter for scan results.
"""

from __future__ import annotations

import re
from typing import Any

from ...core.models import Finding, Report, ScanResult, Severity


def parse_pipeline_steps(snippet: str) -> list[str]:
    """Split a pipeline snippet like ``cat /etc/shadow | base64 | curl …`` into steps."""
    if not snippet:
        return []
    for line in snippet.splitlines():
        line = line.strip().lstrip("$> ")
        if "|" in line:
            return [s.strip() for s in line.split("|") if s.strip()]
    return []


def extract_pipeline_flows(group: dict[str, Any], findings: list[Finding]) -> list[list[str]]:
    """Return a list of parsed pipe-chains for PIPELINE_TAINT_FLOW findings in a group."""
    chains: list[list[str]] = []
    for idx in group.get("finding_indices", []):
        if 0 <= idx < len(findings):
            f = findings[idx]
            steps = parse_pipeline_steps(f.snippet or "")
            if steps and len(steps) >= 2:
                chains.append(steps)
    return chains


def code_span(text: str) -> str:
    """Return *text* as a one-line code span, so none of it is parsed as Markdown."""
    text = re.sub(r"[\r\n]+", " ", text)
    if not text:
        return ""
    fence = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    # Markdown drops one space from each end when both ends have one, unless
    # the span is only spaces.
    pad = " " if "`" in text or (text[0] == text[-1] == " " and text.strip(" ")) else ""
    return f"{fence}{pad}{text}{pad}{fence}"


class MarkdownReporter:
    """Generates Markdown format reports."""

    def __init__(self, detailed: bool = True):
        """
        Initialize Markdown reporter.

        Args:
            detailed: If True, include full finding details
        """
        self.detailed = detailed

    def generate_report(self, data: ScanResult | Report) -> str:
        """
        Generate Markdown report.

        Args:
            data: ScanResult or Report object

        Returns:
            Markdown string
        """
        if isinstance(data, ScanResult):
            return self._generate_scan_result_report(data)
        else:
            return self._generate_multi_skill_report(data)

    def _generate_scan_result_report(self, result: ScanResult) -> str:
        """Generate report for a single skill scan."""
        lines = []

        # Header
        lines.append("# Agent Skill Security Scan Report")
        lines.append("")
        lines.append(f"**Skill:** {result.skill_name}")
        lines.append(f"**Directory:** {result.skill_directory}")
        lines.append(f"**Status:** {'[OK] SAFE' if result.is_safe else '[FAIL] ISSUES FOUND'}")
        lines.append(f"**Max Severity:** {result.max_severity.value}")
        lines.append(f"**Scan Duration:** {result.scan_duration_seconds:.2f}s")
        lines.append(f"**Timestamp:** {result.timestamp.isoformat()}")
        lines.append("")

        # Summary
        lines.append("## Summary")
        lines.append("")
        lines.append(f"- **Total Findings:** {len(result.findings)}")
        lines.append(f"- **Critical:** {len(result.get_findings_by_severity(Severity.CRITICAL))}")
        lines.append(f"- **High:** {len(result.get_findings_by_severity(Severity.HIGH))}")
        lines.append(f"- **Medium:** {len(result.get_findings_by_severity(Severity.MEDIUM))}")
        lines.append(f"- **Low:** {len(result.get_findings_by_severity(Severity.LOW))}")
        lines.append(f"- **Info:** {len(result.get_findings_by_severity(Severity.INFO))}")
        if result.suppressed_findings:
            lines.append(f"- **Suppressed by policy:** {len(result.suppressed_findings)}")
        lines.append("")

        # Findings
        if result.findings:
            lines.append("## Findings")
            lines.append("")

            # Group by severity
            for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
                findings = result.get_findings_by_severity(severity)
                if findings:
                    lines.append(f"### {severity.value} Severity")
                    lines.append("")

                    for finding in findings:
                        lines.extend(self._format_finding(finding))
                        lines.append("")
        else:
            lines.append("## [OK] No Issues Found")
            lines.append("")
            lines.append("This skill passed all security checks.")
            lines.append("")

        # Meta-analysis sections (correlations, recommendations, risk)
        meta = result.scan_metadata or {}
        lines.extend(self._format_risk_assessment(meta))
        lines.extend(self._format_correlations(meta, result.findings))
        lines.extend(self._format_recommendations(meta))

        # Analyzers used
        lines.append("## Analyzers")
        lines.append("")
        lines.append("The following analyzers were used:")
        lines.append("")
        for analyzer in result.analyzers_used:
            lines.append(f"- {analyzer}")
        lines.append("")

        return "\n".join(lines)

    def _generate_multi_skill_report(self, report: Report) -> str:
        """Generate report for multiple skills."""
        lines = []

        # Header
        lines.append("# Agent Skills Security Scan Report")
        lines.append("")
        lines.append(f"**Timestamp:** {report.timestamp.isoformat()}")
        lines.append("")

        # Summary
        lines.append("## Summary")
        lines.append("")
        lines.append(f"- **Total Skills Scanned:** {report.total_skills_scanned}")
        lines.append(f"- **Safe Skills:** {report.safe_count}")
        lines.append(f"- **Total Findings:** {report.total_findings}")
        lines.append("")
        lines.append("### Findings by Severity")
        lines.append("")
        lines.append(f"- **Critical:** {report.critical_count}")
        lines.append(f"- **High:** {report.high_count}")
        lines.append(f"- **Medium:** {report.medium_count}")
        lines.append(f"- **Low:** {report.low_count}")
        lines.append(f"- **Info:** {report.info_count}")
        total_suppressed = sum(len(r.suppressed_findings) for r in report.scan_results)
        if total_suppressed:
            lines.append(f"- **Suppressed by policy:** {total_suppressed}")
        if report.skills_skipped:
            lines.append(f"- **Skills Skipped:** {len(report.skills_skipped)}")
        lines.append("")

        # Individual skill results
        lines.append("## Skill Results")
        lines.append("")

        for result in report.scan_results:
            lines.append("\n---\n")
            status_icon = "[OK]" if result.is_safe else "[FAIL]"
            lines.append(f"### {status_icon} {result.skill_name}")
            lines.append("")
            lines.append(f"- **Max Severity:** {result.max_severity.value}")
            lines.append(f"- **Findings:** {len(result.findings)}")
            if result.suppressed_findings:
                lines.append(f"- **Suppressed by policy:** {len(result.suppressed_findings)}")
            lines.append(f"- **Directory:** {result.skill_directory}")
            lines.append("")

            if self.detailed and result.findings:
                for finding in result.findings:
                    lines.extend(self._format_finding(finding, indent=1))
                    lines.append("")

        if report.cross_skill_findings:
            lines.append("\n---\n")
            lines.append("### Cross-Skill Findings")
            lines.append("")
            lines.append(f"- **Findings:** {len(report.cross_skill_findings)}")
            lines.append("")
            if self.detailed:
                for finding in report.cross_skill_findings:
                    lines.extend(self._format_finding(finding, indent=1))
                    lines.append("")

        if report.skills_skipped:
            lines.append("\n---\n")
            lines.append("### Skipped Skills")
            lines.append("")
            for entry in report.skills_skipped:
                lines.append(f"- [SKIP] {code_span(entry['skill'])} - {code_span(entry['reason'])}")
            lines.append("")

        return "\n".join(lines)

    def _format_risk_assessment(self, meta: dict[str, Any]) -> list[str]:
        """Format overall risk assessment as a markdown section."""
        ra = meta.get("meta_risk_assessment")
        if not ra:
            return []
        lines: list[str] = []
        lines.append("## Risk Assessment")
        lines.append("")
        verdict = ra.get("skill_verdict", "UNKNOWN")
        risk = ra.get("risk_level", "UNKNOWN")
        lines.append(f"**Verdict:** {verdict} | **Risk Level:** {risk}")
        lines.append("")
        if ra.get("summary"):
            lines.append(f"> {ra['summary']}")
            lines.append("")
        if ra.get("verdict_reasoning"):
            lines.append(f"**Reasoning:** {ra['verdict_reasoning']}")
            lines.append("")
        return lines

    def _format_correlations(self, meta: dict[str, Any], findings: list[Finding]) -> list[str]:
        """Format correlation groups with pipeline flow diagrams."""
        correlations = meta.get("meta_correlations")
        if not correlations:
            return []
        lines: list[str] = []
        lines.append("## Attack Correlation Groups")
        lines.append("")
        for group in correlations:
            name = group.get("group_name", "Correlated Findings")
            severity = group.get("combined_severity", "UNKNOWN")
            indices = group.get("finding_indices", [])
            relationship = group.get("relationship", "")
            remediation = group.get("consolidated_remediation", "")

            lines.append(f"### {name} ({severity}, {len(indices)} findings)")
            lines.append("")
            if relationship:
                lines.append(f"> {relationship}")
                lines.append("")

            # Pipeline taint flows (ASCII arrows)
            chains = extract_pipeline_flows(group, findings)
            if chains:
                lines.append("**Pipeline taint flows:**")
                lines.append("```")
                for chain in chains:
                    lines.append("  " + "  -->  ".join(chain))
                lines.append("```")
                lines.append("")

            # Findings table for this group
            lines.append("| # | Severity | Rule | File | Analyzer |")
            lines.append("|---|----------|------|------|----------|")
            for idx in indices:
                if 0 <= idx < len(findings):
                    f = findings[idx]
                    loc = f.file_path or "?"
                    if f.line_number:
                        loc += f":{f.line_number}"
                    lines.append(f"| {idx} | {f.severity.value} | {f.rule_id} | {loc} | {f.analyzer} |")
            lines.append("")

            if remediation:
                lines.append(f"**Remediation:** {remediation}")
                lines.append("")
        return lines

    def _format_recommendations(self, meta: dict[str, Any]) -> list[str]:
        """Format meta-analysis recommendations."""
        recs = meta.get("meta_recommendations")
        if not recs:
            return []
        lines: list[str] = []
        lines.append("## Recommendations")
        lines.append("")
        for rec in recs:
            priority = rec.get("priority", "?")
            title = rec.get("title", "")
            effort = rec.get("effort", "")
            fix = rec.get("fix", "")
            affected = rec.get("affected_findings", [])
            lines.append(f"### {priority}. {title}")
            lines.append("")
            if effort:
                lines.append(f"**Effort:** {effort} | **Affected findings:** {len(affected)}")
                lines.append("")
            if fix:
                lines.append(f"{fix}")
                lines.append("")
        return lines

    def _format_finding(self, finding: Finding, indent: int = 0) -> list:
        """Format a single finding as markdown lines."""
        lines = []
        indent_str = "  " * indent

        # Severity prefix
        severity_prefix = {
            Severity.CRITICAL: "[CRITICAL]",
            Severity.HIGH: "[HIGH]",
            Severity.MEDIUM: "[MEDIUM]",
            Severity.LOW: "[LOW]",
            Severity.INFO: "[INFO]",
        }
        prefix = severity_prefix.get(finding.severity, "[INFO]")

        lines.append(f"{indent_str}#### {prefix} {finding.title}")
        lines.append(f"{indent_str}")
        lines.append(f"{indent_str}**Severity:** {finding.severity.value}")
        lines.append(f"{indent_str}**Category:** {finding.category.value}")
        lines.append(f"{indent_str}**Rule ID:** {finding.rule_id}")

        if finding.file_path:
            location = f"{finding.file_path}"
            if finding.line_number:
                location += f":{finding.line_number}"
            lines.append(f"{indent_str}**Location:** {location}")

        lines.append(f"{indent_str}")
        lines.append(f"{indent_str}**Description:** {finding.description}")

        if self.detailed:
            if finding.snippet:
                lines.append(f"{indent_str}")
                lines.append(f"{indent_str}**Code Snippet:**")
                snippet_lines = finding.snippet.splitlines()
                open_fence: str | None = None
                has_fence = False
                for line in snippet_lines:
                    formatted_line = f"{indent_str}{line}"
                    if open_fence:
                        closing = rf" {{0,3}}{re.escape(open_fence[0])}{{{len(open_fence)},}}[ \t]*"
                        if re.fullmatch(closing, formatted_line):
                            open_fence = None
                    else:
                        opening = re.fullmatch(r" {0,3}(`{3,}|~{3,})(.*)", formatted_line)
                        if opening and (opening[1][0] == "~" or "`" not in opening[2]):
                            open_fence = opening[1]
                            has_fence = True

                # Preserve fences that remain complete after report indentation,
                # but contain other snippets so they cannot consume the report.
                preformatted = has_fence and open_fence is None
                fence = ""
                if not preformatted:
                    longest_run = max((len(run) for run in re.findall(r"`+", finding.snippet)), default=0)
                    fence = "`" * max(3, longest_run + 1)
                    lines.append(f"{indent_str}{fence}")
                for line in snippet_lines:
                    lines.append(f"{indent_str}{line}")
                if not preformatted:
                    lines.append(f"{indent_str}{fence}")

            if finding.remediation:
                lines.append(f"{indent_str}")
                lines.append(f"{indent_str}**Remediation:** {finding.remediation}")

        return lines

    def save_report(self, data: ScanResult | Report, output_path: str):
        """
        Save Markdown report to file.

        Args:
            data: ScanResult or Report object
            output_path: Path to save file
        """
        report_md = self.generate_report(data)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report_md)
