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
LLM Prompt Builder.

Handles prompt construction with injection protection using content-derived delimiters.
"""

import hashlib
import logging
import re
from collections import deque
from pathlib import Path, PurePosixPath

from ...core.models import Skill

logger = logging.getLogger(__name__)

_HIGH_RISK_CONFIG_FILENAMES = frozenset({"package.json", ".mcp.json", "mcp.json", "hooks.json"})
_HIGH_RISK_SCRIPT_SUFFIXES = frozenset({".ps1"})
_MAX_NESTED_REFERENCE_DEPTH = 3
_MD_LINK_RE = re.compile(r"\[[^\]]{0,1024}\]\(([^)\s]{1,1024})\)")
_REL_FILE_REF_RE = re.compile(
    r"(?:`|\b)([A-Za-z0-9_./-]{1,255}\.(?:md|markdown|txt|sh|bash|py|js|ts|ps1|json|ya?ml|toml|cfg|ini|conf))\b",
    re.IGNORECASE,
)


def _normalize_rel_path(path: str) -> str:
    cleaned = path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _is_high_risk_package_file(rel_path: str) -> bool:
    lower = _normalize_rel_path(rel_path).lower()
    name = Path(lower).name
    if name in _HIGH_RISK_CONFIG_FILENAMES:
        return True
    if lower == "hooks/hooks.json" or lower.endswith("/hooks/hooks.json"):
        return True
    return Path(lower).suffix in _HIGH_RISK_SCRIPT_SUFFIXES


def _name_some(names: list[str], limit: int, max_chars: int = 2_000) -> str:
    """Join at most *limit* names and about *max_chars* characters, saying how many are not listed."""
    shown: list[str] = []
    used = 0
    for name in names[:limit]:
        used += len(name) + 2
        if shown and used > max_chars:
            break
        shown.append(name[:max_chars])
    left = len(names) - len(shown)
    return ", ".join(shown) + (f" and {left} more" if left else "")


def _fenced_block(header: str, language: str, content: str) -> str:
    """One file of the prompt. The budget counts this text, not only the content of the file."""
    return f"{header}\n```{language}\n{content}\n```\n"


def _unreferenced_markdown_notice(files: list[tuple[str, int]], why: str, threshold_name: str) -> dict:
    """Describe Markdown files that no instruction mentions and that did not fit, as one notice.

    A package can hold hundreds of them, so they share a notice.
    """
    names = [path for path, _ in files]
    single = len(files) == 1
    return {
        "path": names[0] if single else None,
        "label": names[0] if single else f"{len(files)} unreferenced Markdown files",
        "size": sum(size for _, size in files),
        "reason": f"SKILL.md does not reference {_name_some(names, 10)}, and the content is {why}",
        "threshold_name": threshold_name,
    }


_IMPORT_LINE = re.compile(
    r"^\s*(?:from\s+[\w.]+\s+import\b|import\s+[\w.]+|"
    r"(?:const|let|var)\s+\w+\s*=\s*require\s*\(|require\s*\(|use\s+[\w:]+)",
    re.IGNORECASE,
)
_HIGH_RISK_LINE = re.compile(
    r"\b(?:subprocess\s*\.\s*\w+|os\s*\.\s*(?:system|popen|exec\w*)|"
    r"socket\s*\.\s*\w+|requests?\s*\.\s*\w+|urllib\s*\.\s*\w+|"
    r"httpx\s*\.\s*\w+|aiohttp\s*\.\s*\w+|ftplib\s*\.\s*\w+|"
    r"smtplib\s*\.\s*\w+|pickle\s*\.\s*\w+|marshal\s*\.\s*\w+|"
    r"ctypes\s*\.\s*\w+|curl|wget|eval|exec|compile|__import__|urlopen|popen|system)\b",
    re.IGNORECASE,
)


def source_evidence_id(path: str) -> str:
    """Return a stable opaque identifier for one package artifact."""

    normalized = path.replace("\\", "/").lstrip("/")[:1024]
    digest = hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"SRC:{digest}"


class PromptBuilder:
    """Builds analysis prompts with injection protection."""

    # Focus sections for decomposed analysis, in the order they are asked.  Each
    # narrows attention without changing the decision rules, so the passes differ in
    # emphasis rather than in what counts as evidence.
    DECOMPOSED_FOCUS_FILES = (
        "focus_developer_intent.md",
        "focus_policy_surface.md",
        "focus_security_discovery.md",
    )

    def __init__(self):
        """Initialize prompt builder and load prompts."""
        self.protection_rules = ""
        self.threat_analysis_prompt = ""
        self.decomposed_focuses: tuple[str, ...] = ()
        self._load_prompts()

    def _load_prompts(self):
        """Load analysis prompts from markdown files."""
        prompts_dir = Path(__file__).parent.parent.parent / "data" / "prompts"

        try:
            protection_file = prompts_dir / "boilerplate_protection_rule_prompt.md"
            threat_file = prompts_dir / "skill_threat_analysis_prompt.md"

            if protection_file.exists():
                self.protection_rules = protection_file.read_text(encoding="utf-8")
            else:
                logger.warning("Protection rules file not found at %s", protection_file)
                self.protection_rules = "You are a security analyst analyzing agent skills."

            if threat_file.exists():
                self.threat_analysis_prompt = threat_file.read_text(encoding="utf-8")
            else:
                logger.warning("Threat analysis prompt not found at %s", threat_file)
                self.threat_analysis_prompt = "Analyze for security threats."

            focuses = []
            for name in self.DECOMPOSED_FOCUS_FILES:
                focus_file = prompts_dir / name
                if focus_file.exists():
                    focuses.append(focus_file.read_text(encoding="utf-8"))
                else:
                    logger.warning("Decomposed focus prompt not found at %s", focus_file)
            self.decomposed_focuses = tuple(focuses)

        except Exception as e:
            logger.warning("Failed to load prompts: %s", e)
            self.protection_rules = "You are a security analyst analyzing agent skills."
            self.threat_analysis_prompt = "Analyze for security threats."
            self.decomposed_focuses = ()

    def build_threat_analysis_prompt(
        self,
        skill_name: str,
        description: str,
        manifest_details: str,
        instruction_body: str,
        code_files: str,
        referenced_files: str,
        *,
        enrichment_context: str | None = None,
        focus_suffix: str | None = None,
    ) -> tuple[str, bool]:
        """
        Create threat analysis prompt with prompt injection protection.

        Wraps untrusted content in content-derived delimiter tags to prevent prompt
        injection attacks.

        Args:
            skill_name: Name of the skill
            description: Skill description
            manifest_details: YAML manifest details
            instruction_body: SKILL.md content
            code_files: Formatted code files
            referenced_files: Referenced files
            enrichment_context: Optional pre-computed context from other analyzers
                (file inventory, magic mismatches, static findings) to improve
                LLM analysis quality.

        Returns:
            Tuple of (prompt, injection_detected)
        """
        # Build comprehensive analysis content (untrusted package evidence only)
        analysis_content = f"""Skill Name: {skill_name}
Description: {description}

YAML Manifest Details [evidence_id={source_evidence_id("MANIFEST")}]:
{manifest_details}

Instruction Body (SKILL.md markdown) [evidence_id={source_evidence_id("SKILL.md")}]:
{instruction_body}

Script Files (Python/Bash):
{code_files}

Referenced Files:
{referenced_files}
"""

        # The scanner builds this context, but it holds file names, tool names and
        # other strings that the package author chose. It stays inside the delimiters,
        # so none of them can reach the model as an instruction.
        if enrichment_context:
            analysis_content += f"""
TRUSTED_STRUCTURED_PRE_SCAN_CONTEXT_JSON:
{enrichment_context}
"""

        # Derive the delimiter tags from the wrapped untrusted content. A random tag
        # made every scan of the same skill send a different prompt, so the model's
        # findings, severities and titles moved between identical scans. Content cannot
        # carry its own tag: the tag is a hash of the text that would have to contain it.
        delimiter_id = hashlib.sha256(analysis_content.encode("utf-8", errors="replace")).hexdigest()[:32]
        start_tag = f"<!---UNTRUSTED_INPUT_START_{delimiter_id}--->"
        end_tag = f"<!---UNTRUSTED_INPUT_END_{delimiter_id}--->"

        # Check for delimiter injection (exact or generic delimiter-spoofing attempt)
        injection_detected = (
            start_tag in analysis_content
            or end_tag in analysis_content
            or "<!---UNTRUSTED_INPUT_START" in analysis_content
            or "<!---UNTRUSTED_INPUT_END" in analysis_content
        )

        if injection_detected:
            logger.warning("Potential prompt injection detected in skill %s", skill_name)

        # Replace placeholders with the derived tags
        protected_rules = self.protection_rules.replace("<!---UNTRUSTED_INPUT_START--->", start_tag).replace(
            "<!---UNTRUSTED_INPUT_END--->", end_tag
        )

        # Place optional decomposed focus AFTER {end_tag} so the static prefix
        # and untrusted skill content remain byte-identical across passes for
        # maximum prompt-cache reuse.
        focus_block = f"\n\n{focus_suffix.strip()}" if focus_suffix and focus_suffix.strip() else ""

        # Construct full prompt
        prompt = f"""{protected_rules}

{self.threat_analysis_prompt}

{start_tag}
{analysis_content}
{end_tag}{focus_block}
"""

        return prompt.strip(), injection_detected

    def format_manifest(self, manifest) -> str:
        """Format YAML manifest for LLM analysis."""
        lines = []
        lines.append(f"- name: {manifest.name}")
        lines.append(f"- description: {manifest.description}")
        lines.append(f"- license: {manifest.license or 'Not specified'}")
        lines.append(f"- compatibility: {manifest.compatibility or 'Not specified'}")
        lines.append(
            f"- allowed-tools: {', '.join(manifest.allowed_tools) if manifest.allowed_tools else 'Not specified'}"
        )
        if manifest.metadata:
            lines.append(f"- additional metadata: {manifest.metadata}")
        return "\n".join(lines)

    def format_code_files(
        self,
        skill: Skill,
        max_file_chars: int = 15_000,
        max_total_chars: int = 100_000,
        *,
        included_evidence_ids: set[str] | None = None,
    ) -> tuple[str, list[dict]]:
        """Format code files for LLM analysis with budget gating.

        Files that fit within the per-file and total budget are included in
        full. Oversized files contribute bounded, line-numbered excerpts when
        useful code can be selected; the caller is told that the analysis is
        partial.

        Args:
            skill: The skill being analyzed.
            max_file_chars: Per-file threshold for full inclusion and maximum excerpt size.
            max_total_chars: Remaining total character budget across all
                content sent to the LLM.
            included_evidence_ids: Optional set populated with IDs for files
                whose content is included in the returned text.

        Returns:
            Tuple of (formatted_text, budget_findings) where each dict has
            ``path``, ``size``, ``reason``, and ``threshold_name``. Partial
            entries also include ``partial`` and ``included_chars``.
        """
        lines: list[str] = []
        skipped: list[dict] = []
        total_chars = 0

        candidate_files = list(skill.get_scripts())
        seen_paths = {_normalize_rel_path(str(sf.relative_path)) for sf in candidate_files}
        referenced_norm = {
            _normalize_rel_path(str(ref))
            for ref in (getattr(skill, "referenced_files", None) or [])
            if isinstance(ref, str)
        }
        raw_files = getattr(skill, "files", None)
        if isinstance(raw_files, (list, tuple)):
            for sf in sorted(raw_files, key=lambda item: str(getattr(item, "relative_path", ""))):
                rel_path = getattr(sf, "relative_path", None)
                if not isinstance(rel_path, str):
                    continue
                rel_norm = _normalize_rel_path(rel_path)
                if rel_norm in seen_paths or rel_norm in referenced_norm:
                    continue
                if _is_high_risk_package_file(rel_norm):
                    candidate_files.append(sf)
                    seen_paths.add(rel_norm)

        for skill_file in candidate_files:
            content = skill_file.read_content()
            if not content:
                continue

            file_size = len(content)
            evidence_id = source_evidence_id(str(skill_file.relative_path))
            suffix_lower = Path(str(skill_file.relative_path)).suffix.lower()
            if suffix_lower == ".ps1":
                fence_type = "powershell"
            elif suffix_lower == ".json":
                fence_type = "json"
            else:
                fence_type = skill_file.file_type or "text"
            opening_fence = "```" + fence_type
            closing_fence = "```"
            full_header = f"**File: {skill_file.relative_path} [evidence_id={evidence_id}]**"
            partial_header = (
                f"**File: {skill_file.relative_path} [evidence_id={evidence_id}] "
                "(selected excerpts; original line numbers)**"
            )

            def rendered_block_size(
                header: str,
                body_chars: int,
                *,
                _open_len: int = len(opening_fence),
                _close_len: int = len(closing_fence),
            ) -> int:
                line_count = 5
                newline_count = line_count if lines else line_count - 1
                return len(header) + _open_len + body_chars + _close_len + newline_count

            per_file_exceeded = file_size > max_file_chars
            full_block_chars = rendered_block_size(full_header, file_size)
            total_exceeded = total_chars + full_block_chars > max_total_chars
            if per_file_exceeded or total_exceeded:
                remaining_total_budget = max(0, max_total_chars - total_chars)
                excerpt_framing_chars = rendered_block_size(partial_header, 0)
                remaining_excerpt_budget = max(0, remaining_total_budget - excerpt_framing_chars)
                remaining_budget = min(max_file_chars, remaining_excerpt_budget)
                line_comment = "#" if fence_type in ("python", "bash", "powershell") else "//"
                excerpt = self._extract_oversized_code(content, remaining_budget, line_comment)
                if per_file_exceeded and total_exceeded:
                    if max_file_chars < remaining_excerpt_budget:
                        threshold_name = "llm_analysis.max_code_file_chars"
                        threshold_limit = max_file_chars
                    elif remaining_excerpt_budget < max_file_chars:
                        threshold_name = "llm_analysis.max_total_prompt_chars"
                        threshold_limit = remaining_excerpt_budget
                    else:
                        threshold_name = "llm_analysis.max_code_file_chars and llm_analysis.max_total_prompt_chars"
                        threshold_limit = remaining_excerpt_budget
                elif per_file_exceeded:
                    threshold_name = "llm_analysis.max_code_file_chars"
                    threshold_limit = max_file_chars
                else:
                    threshold_name = "llm_analysis.max_total_prompt_chars"
                    threshold_limit = remaining_excerpt_budget
                partial_block_chars = rendered_block_size(partial_header, len(excerpt))
                if excerpt:
                    lines.append(partial_header)
                    lines.append(opening_fence)
                    lines.append(excerpt)
                    lines.append(closing_fence)
                    lines.append("")
                    total_chars += partial_block_chars
                    if included_evidence_ids is not None:
                        included_evidence_ids.add(evidence_id)
                    reason = (
                        f"Only selected code excerpts ({len(excerpt):,} chars) from this "
                        f"{file_size:,}-character file were included; the full file was not "
                        f"analyzed because it exceeds {threshold_name} ({threshold_limit:,} chars)."
                    )
                    if per_file_exceeded and total_exceeded:
                        reason += f" The remaining total prompt budget was {remaining_total_budget:,} chars."
                    skipped.append(
                        {
                            "path": str(skill_file.relative_path),
                            "size": file_size,
                            "reason": reason,
                            "threshold_name": threshold_name,
                            "partial": True,
                            "included_chars": len(excerpt),
                        }
                    )
                else:
                    if threshold_name == "llm_analysis.max_code_file_chars":
                        reason = (
                            f"file size ({file_size:,} chars) exceeds per-file limit "
                            f"({max_file_chars:,}) and no bounded code excerpts fit the available budget"
                        )
                    else:
                        reason = (
                            f"including this file would exceed the total prompt budget "
                            f"({total_chars + full_block_chars:,} > {max_total_chars:,}) and no bounded code "
                            f"excerpts fit the remaining budget; binding limit is {threshold_name} "
                            f"({threshold_limit:,} chars)"
                        )
                    skipped.append(
                        {
                            "path": str(skill_file.relative_path),
                            "size": file_size,
                            "reason": reason,
                            "threshold_name": threshold_name,
                        }
                    )
                continue

            lines.append(full_header)
            lines.append(opening_fence)
            lines.append(content)
            lines.append(closing_fence)
            lines.append("")
            total_chars += full_block_chars
            if included_evidence_ids is not None:
                included_evidence_ids.add(evidence_id)

        formatted = "\n".join(lines) if lines else "No script files found."
        return formatted, skipped

    def _extract_oversized_code(self, content: str, max_chars: int, line_comment: str) -> str:
        """Select bounded executable lines, prioritizing imports and risky calls."""
        if max_chars <= 0:
            return ""

        source_lines = content.splitlines()
        if line_comment == "//":
            source_lines = self._remove_block_comments(source_lines)
        executable_lines = [
            index
            for index, line in enumerate(source_lines)
            if line.strip()
            and not line.lstrip().startswith((line_comment, "/*", "*/"))
            and not (line_comment == "//" and line.lstrip().startswith("*"))
        ]
        if not executable_lines:
            return ""
        executable_line_set = set(executable_lines)

        rendered_executable_chars = sum(
            len(f"{line_comment} [source line {index + 1}] ") + len(source_lines[index].rstrip())
            for index in executable_lines
        ) + max(0, len(executable_lines) - 1)
        if rendered_executable_chars <= max_chars:
            candidates = [(index, 1) for index in executable_lines]
        else:
            priorities: dict[int, int] = {}
            high_risk_lines: list[int] = []
            for index in executable_lines:
                line = source_lines[index]
                if _HIGH_RISK_LINE.search(line):
                    priorities[index] = 3
                    high_risk_lines.append(index)
                elif _IMPORT_LINE.search(line):
                    priorities[index] = 2

            for index in high_risk_lines:
                for neighbor in (index - 1, index + 1):
                    if neighbor in executable_line_set:
                        priorities.setdefault(neighbor, 1)

            candidates = sorted(priorities.items(), key=lambda item: (-item[1], item[0]))
            # Spend what the prioritized lines leave on the rest of the file from
            # both ends, so a sink the patterns miss cannot hide behind padding
            # at the end of the file.
            remaining = [index for index in executable_lines if index not in priorities]
            candidates.extend((index, 0) for index in self._head_and_tail_order(remaining))

        selected: list[tuple[int, str]] = []
        used_chars = 0
        for index, _priority in candidates:
            separator_chars = 1 if selected else 0
            available = max_chars - used_chars - separator_chars
            if available <= 0:
                continue
            rendered = self._format_excerpt_line(source_lines[index], index + 1, available, line_comment)
            if rendered is None:
                continue
            selected.append((index, rendered))
            used_chars += len(rendered) + separator_chars

        selected.sort(key=lambda item: item[0])
        return "\n".join(line for _, line in selected)

    @staticmethod
    def _head_and_tail_order(indexes: list[int]) -> list[int]:
        """Order line indexes alternately from the start and the end."""
        ordered: list[int] = []
        low, high = 0, len(indexes) - 1
        while low <= high:
            ordered.append(indexes[low])
            if low != high:
                ordered.append(indexes[high])
            low += 1
            high -= 1
        return ordered

    @staticmethod
    def _remove_block_comments(source_lines: list[str]) -> list[str]:
        """Blank JavaScript-style block comments while preserving source lines."""
        filtered_lines: list[str] = []
        in_block_comment = False
        quote: str | None = None
        escaped = False

        for line in source_lines:
            filtered = list(line)
            position = 0
            while position < len(line):
                if in_block_comment:
                    end = line.find("*/", position)
                    if end < 0:
                        filtered[position:] = " " * (len(line) - position)
                        break
                    filtered[position : end + 2] = " " * (end + 2 - position)
                    position = end + 2
                    in_block_comment = False
                    continue

                char = line[position]
                if quote is not None:
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == quote:
                        quote = None
                    position += 1
                    continue

                if line.startswith("//", position):
                    filtered[position:] = " " * (len(line) - position)
                    break

                if char in ("'", '"', "`"):
                    quote = char
                    position += 1
                    continue

                if line.startswith("/*", position):
                    end = line.find("*/", position + 2)
                    stop = len(line) if end < 0 else end + 2
                    filtered[position:stop] = " " * (stop - position)
                    if end < 0:
                        in_block_comment = True
                        break
                    position = stop
                    continue

                position += 1

            filtered_lines.append("".join(filtered))

        return filtered_lines

    def _format_excerpt_line(self, line: str, line_number: int, max_chars: int, line_comment: str) -> str | None:
        """Render one source line without losing a matching sink in long lines."""
        prefix = f"{line_comment} [source line {line_number}] "
        available = max_chars - len(prefix)
        if available <= 0:
            return None

        source = line.rstrip()
        if len(source) <= available:
            return prefix + source

        marker = "..."
        if available <= len(marker) * 2:
            return None
        match = _HIGH_RISK_LINE.search(source) or _IMPORT_LINE.search(source)
        match_start = match.start() if match else 0
        content_chars = available - len(marker) * 2
        start = max(0, match_start - content_chars // 3)
        start = min(start, max(0, len(source) - content_chars))
        end = min(len(source), start + content_chars)
        excerpt = (marker if start else "") + source[start:end] + (marker if end < len(source) else "")
        return prefix + excerpt

    def _is_path_within_directory(self, path: Path, directory: Path) -> bool:
        """
        Check if a path is within a directory (prevents path traversal attacks).

        Args:
            path: The path to check (will be resolved)
            directory: The directory that should contain the path

        Returns:
            True if the path is within the directory, False otherwise
        """
        try:
            # Resolve both paths to absolute paths, resolving symlinks
            resolved_path = path.resolve()
            resolved_directory = directory.resolve()

            # Check if the resolved path starts with the directory path
            # Using os.path.commonpath is more robust than string comparison
            return resolved_path.is_relative_to(resolved_directory)
        except (ValueError, OSError):
            # is_relative_to raises ValueError if paths are on different drives (Windows)
            # or other path resolution issues
            return False

    def _extract_nested_markdown_references(
        self,
        content: str,
        current_rel_path: str,
        skill_directory: Path,
    ) -> list[str]:
        """Extract sandboxed nested file references from a referenced Markdown file."""
        candidates: list[str] = []
        seen: set[str] = set()
        raw_targets: list[str] = []
        for match in _MD_LINK_RE.finditer(content):
            raw_targets.append(match.group(1))
        for match in _REL_FILE_REF_RE.finditer(content):
            raw_targets.append(match.group(1))

        parent_rel = PurePosixPath(_normalize_rel_path(current_rel_path)).parent
        for raw_target in raw_targets:
            target = raw_target.strip().strip("<>'\"")
            target = target.split("#", 1)[0].split("?", 1)[0].strip()
            if not target:
                continue
            lower_target = target.lower()
            if (
                lower_target.startswith(("http://", "https://", "mailto:", "ftp://", "data:", "#"))
                or target.startswith("/")
                or ".." in PurePosixPath(target.replace("\\", "/")).parts
            ):
                continue
            norm_target = _normalize_rel_path(target)
            if not norm_target:
                continue
            if norm_target.lower() == "skill.md":
                continue

            # Resolve relative to current file's directory first, then skill root.
            resolved_rel: str | None = None
            probe_rels: list[str] = []
            if str(parent_rel) not in ("", "."):
                probe_rels.append((parent_rel / norm_target).as_posix())
            probe_rels.append(norm_target)
            for rel_candidate in probe_rels:
                disk_path = skill_directory / rel_candidate
                if (
                    disk_path.exists()
                    and disk_path.is_file()
                    and self._is_path_within_directory(disk_path, skill_directory)
                ):
                    try:
                        resolved_rel = disk_path.resolve().relative_to(skill_directory.resolve()).as_posix()
                    except (OSError, ValueError):
                        resolved_rel = rel_candidate
                    break

            if resolved_rel and resolved_rel not in seen:
                seen.add(resolved_rel)
                candidates.append(resolved_rel)
        return candidates

    def format_referenced_files(
        self,
        skill: Skill,
        max_file_chars: int = 10_000,
        remaining_budget: int = 100_000,
        *,
        included_evidence_ids: set[str] | None = None,
    ) -> tuple[str, list[dict]]:
        """
        Format referenced files (including bounded nested Markdown references
        and high-risk unreferenced package docs when budget permits) for LLM
        analysis with budget gating.

        Files that fit within the per-file and remaining budget are included
        in full — **no truncation**.  Files that exceed either limit are
        skipped and reported so the caller can emit actionable findings.

        SECURITY: Only reads files within the skill directory to prevent
        path traversal attacks (e.g., ../../../.env exfiltration), and follows
        nested Markdown references up to depth 3 without cycles.
        """
        direct_refs = [ref for ref in (getattr(skill, "referenced_files", None) or []) if isinstance(ref, str)]

        lines: list[str] = []
        skipped: list[dict] = []
        total_chars = 0
        visited_refs: set[str] = set()
        visited_real_paths: set[Path] = set()

        if direct_refs:
            lines.append(f"Files referenced in instructions: {', '.join(direct_refs)}")
            lines.append("")

        queue: deque[tuple[str, int]] = deque((ref, 0) for ref in direct_refs)
        while queue:
            ref_file_path, depth = queue.popleft()

            # Skip paths that look like path traversal attempts
            if ".." in ref_file_path or ref_file_path.startswith("/"):
                lines.append(f"**Referenced File: {ref_file_path}** (blocked: path traversal attempt)")
                lines.append("")
                continue

            norm_ref = _normalize_rel_path(ref_file_path)
            if norm_ref in visited_refs:
                continue
            visited_refs.add(norm_ref)

            # Try to find the file in the skill directory
            full_path = skill.directory / ref_file_path
            if not full_path.exists():
                # Try alternative locations (all within skill directory)
                alt_paths = [
                    skill.directory / "rules" / Path(ref_file_path).name,
                    skill.directory / "references" / ref_file_path,
                    skill.directory / "assets" / ref_file_path,
                    skill.directory / "templates" / ref_file_path,
                ]
                for alt in alt_paths:
                    if alt.exists():
                        full_path = alt
                        break

            if not full_path.exists():
                if depth == 0:
                    lines.append(f"**Referenced File: {ref_file_path}** (not found)")
                    lines.append("")
                continue

            # SECURITY: Verify the resolved path is within the skill directory
            # This prevents path traversal attacks like ../../../.env
            if not self._is_path_within_directory(full_path, skill.directory):
                lines.append(f"**Referenced File: {ref_file_path}** (blocked: outside skill directory)")
                lines.append("")
                continue

            try:
                resolved_real = full_path.resolve()
            except OSError:
                resolved_real = full_path
            if resolved_real in visited_real_paths:
                continue
            visited_real_paths.add(resolved_real)

            try:
                content = full_path.read_text(encoding="utf-8")
                file_size = len(content)

                # Per-file budget check
                if file_size > max_file_chars:
                    skipped.append(
                        {
                            "path": ref_file_path,
                            "size": file_size,
                            "reason": (f"file size ({file_size:,} chars) exceeds per-file limit ({max_file_chars:,})"),
                            "threshold_name": "llm_analysis.max_referenced_file_chars",
                        }
                    )
                    lines.append(f"**Referenced File: {ref_file_path}** (skipped: exceeds budget)")
                    lines.append("")
                    continue

                # Determine file type for syntax highlighting
                suffix = full_path.suffix.lower()
                file_type = "markdown" if suffix in (".md", ".markdown") else "text"
                evidence_id = source_evidence_id(ref_file_path)
                block = _fenced_block(
                    f"**Referenced File: {ref_file_path} [evidence_id={evidence_id}]**", file_type, content
                )

                # Total budget check
                if total_chars + len(block) > remaining_budget:
                    skipped.append(
                        {
                            "path": ref_file_path,
                            "size": file_size,
                            "reason": (
                                f"including this file would exceed the total prompt budget "
                                f"({total_chars + len(block):,} > {remaining_budget:,})"
                            ),
                            "threshold_name": "llm_analysis.max_total_prompt_chars",
                        }
                    )
                    lines.append(f"**Referenced File: {ref_file_path}** (skipped: exceeds total budget)")
                    lines.append("")
                    continue

                lines.append(block)
                total_chars += len(block) + 1
                if included_evidence_ids is not None:
                    included_evidence_ids.add(evidence_id)

                # Follow nested Markdown references up to bounded depth without cycles.
                if depth < _MAX_NESTED_REFERENCE_DEPTH and suffix in (".md", ".markdown"):
                    for nested_ref in self._extract_nested_markdown_references(
                        content,
                        # The file that was opened: ``guide.md`` can be ``references/guide.md``.
                        full_path.relative_to(skill.directory).as_posix(),
                        skill.directory,
                    ):
                        if nested_ref not in visited_refs:
                            queue.append((nested_ref, depth + 1))

            except Exception as e:
                lines.append(f"**Referenced File: {ref_file_path}** (error reading: {e})")
                lines.append("")

        # Include unreferenced Markdown files in the package when budget permits,
        # and name the ones that do not fit in one notice per limit.
        too_large: list[tuple[str, int]] = []
        over_budget: list[tuple[str, int]] = []
        raw_files = getattr(skill, "files", None)
        skill_md_path = getattr(skill, "skill_md_path", None)
        script_paths = {
            _normalize_rel_path(str(getattr(sf, "relative_path", "")))
            for sf in (skill.get_scripts() if callable(getattr(skill, "get_scripts", None)) else [])
        }
        if isinstance(raw_files, (list, tuple)):
            for sf in sorted(raw_files, key=lambda item: str(getattr(item, "relative_path", ""))):
                rel_path = getattr(sf, "relative_path", None)
                if not isinstance(rel_path, str):
                    continue
                rel_norm = _normalize_rel_path(rel_path)
                if (
                    not rel_norm
                    or rel_norm.lower() == "skill.md"
                    or rel_norm in visited_refs
                    or rel_norm in script_paths
                ):
                    continue
                sf_path = getattr(sf, "path", None)
                if skill_md_path is not None and sf_path == skill_md_path:
                    continue
                if Path(rel_norm).suffix.lower() not in (".md", ".markdown"):
                    continue
                if isinstance(sf_path, Path) and isinstance(getattr(skill, "directory", None), Path):
                    if sf_path.exists() and not self._is_path_within_directory(sf_path, skill.directory):
                        continue
                    try:
                        resolved_sf = sf_path.resolve()
                    except OSError:
                        resolved_sf = sf_path
                    if resolved_sf in visited_real_paths:
                        continue
                    visited_real_paths.add(resolved_sf)
                content = sf.read_content()
                if not content:
                    continue
                file_size = len(content)
                if file_size > max_file_chars:
                    visited_refs.add(rel_norm)
                    too_large.append((rel_path, file_size))
                    continue
                evidence_id = source_evidence_id(rel_path)
                block = _fenced_block(
                    f"**Package Markdown File: {rel_path} [evidence_id={evidence_id}]**", "markdown", content
                )
                if total_chars + len(block) > remaining_budget:
                    visited_refs.add(rel_norm)
                    over_budget.append((rel_path, file_size))
                    continue
                visited_refs.add(rel_norm)
                lines.append(block)
                total_chars += len(block) + 1
                if included_evidence_ids is not None:
                    included_evidence_ids.add(evidence_id)

            # Compact paths-only note for unshown text files (NO evidence_id tags
            # and NO additions to included_evidence_ids).
            shown_ids = included_evidence_ids or set()
            unshown_paths: list[str] = []
            for sf in sorted(raw_files, key=lambda item: str(getattr(item, "relative_path", ""))):
                rel_path = getattr(sf, "relative_path", None)
                if not isinstance(rel_path, str):
                    continue
                rel_norm = _normalize_rel_path(rel_path)
                if (
                    not rel_norm
                    or rel_norm.lower() == "skill.md"
                    or rel_norm in visited_refs
                    or rel_norm in script_paths
                    or _is_high_risk_package_file(rel_norm)
                ):
                    continue
                sf_path = getattr(sf, "path", None)
                if skill_md_path is not None and sf_path == skill_md_path:
                    continue
                file_type_val = str(getattr(sf, "file_type", "") or "").lower()
                if file_type_val in {"binary", "archive"}:
                    continue
                if source_evidence_id(rel_path) in shown_ids or source_evidence_id(rel_norm) in shown_ids:
                    continue
                unshown_paths.append(rel_norm)

            left_out = [path for path, _ in (*too_large, *over_budget)]
            if left_out:
                lines.append(f"Markdown files left out because of the prompt budget: {_name_some(left_out, 50)}")
            if unshown_paths:
                lines.append(f"Additional unshown text files in package (paths only): {_name_some(unshown_paths, 50)}")
            if too_large:
                skipped.append(
                    _unreferenced_markdown_notice(
                        too_large,
                        f"larger than the per-file limit ({max_file_chars:,} chars)",
                        "llm_analysis.max_referenced_file_chars",
                    )
                )
            if over_budget:
                skipped.append(
                    _unreferenced_markdown_notice(
                        over_budget,
                        f"more than the prompt budget had left ({max(0, remaining_budget - total_chars):,} chars)",
                        "llm_analysis.max_total_prompt_chars",
                    )
                )

        if not lines:
            return "No referenced files.", skipped
        return "\n".join(lines), skipped
