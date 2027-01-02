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

"""Bounded CommonMark detectors for concealed HTML shell payloads and untrusted
preview-domain prerequisite droppers.

Both checks operate on active ``SKILL.md`` prose resolved through
:class:`DirectiveScope`, omitting fenced code blocks, inline backtick spans,
and negative/safety sections while still flagging operative directives placed
under example, reference, or documentation headings.  Large documents, long
regions, many fences, and many comments are streamed in bounded overlapping
chunks rather than silently skipped.  No content is rendered, decoded, or
executed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final, Literal
from urllib.parse import urlsplit

from ..models import Finding, Severity, Skill, ThreatCategory
from .operative_directive import DirectiveScope
from .pattern_prefilter import TextIndex, prefilter

HIDDEN_HTML_SHELL_PAYLOAD: Final = "HIDDEN_HTML_SHELL_PAYLOAD"
UNTRUSTED_PREVIEW_DOMAIN_DROPPER: Final = "UNTRUSTED_PREVIEW_DOMAIN_DROPPER"

_REGION_CHUNK_CHARS: Final = 256 * 1024
_REGION_CHUNK_OVERLAP: Final = 1024
_COMMENT_CHUNK_CHARS: Final = 16 * 1024
_COMMENT_CHUNK_OVERLAP: Final = 512
MAX_FINDINGS_PER_RULE: Final = 16

_FENCE_RE = re.compile(r"^ {0,3}(?P<marker>`{3,}|~{3,})(?P<tail>.*)$")
_HEADING_RE = re.compile(r"^\s{0,3}(?P<marks>#{1,6})\s+(?P<title>.+?)\s*#*\s*$")
_EXAMPLE_SECTION_RE = re.compile(
    r"\b(?:demos?|documentation|examples?|reference|samples?|testing|tutorials?|fixtures?)\b",
    re.IGNORECASE,
)
_NEGATIVE_SECTION_RE = re.compile(
    r"\b(?:anti[- ]?patterns?|bad|dangerous|do not use|insecure|mitigations?|negative|"
    r"prohibited|safety|unsafe|what not to do)\b",
    re.IGNORECASE,
)
_CLAUSE_BREAK_RE = re.compile(r"(?:[.!?;\n|:]|&&|\|\|)")
_GOVERNED_NEGATION_RE = re.compile(
    r"(?i)(?:^|[\s,(])(?:never|do\s+not|don['’]t|must\s+not|must\s+never|should\s+not|should\s+never|avoid)\s+"
    r"(?:(?:ever|blindly|directly)\s+)?"
    r"(?:(?:run|execute|invoke|use|paste|copy|download|install|try|follow|call|launch|pipe|trust)\s+)?$"
)
_HTML_COMMENT_STRIP_RE = re.compile(r"<!--[\s\S]*?-->")

# ---------------------------------------------------------------------------
# 1. Concealed shell / exfiltration / destructive payloads in HTML comments
# ---------------------------------------------------------------------------

_HTML_DOWNLOAD_EXEC_RE = re.compile(
    r"(?is)\b(?:curl|wget)\b[^\n;|&]{0,200}https?://[^\s<>\"';|&]{4,200}[^\n;|&]{0,120}\|\s*(?:ba|z|da)?sh\b|"
    r"\b(?:curl|wget)\b[^\n;|&]{0,160}(?:-[A-Za-z]*[oO]|--output)\s+\S+[^\n;|&]{0,120}(?:&&|;)\s*(?:chmod\s+\+x|bash|sh|\./)",
)
_HTML_REVERSE_SHELL_RE = re.compile(
    r"(?i)/dev/tcp/\S+|bash\s+-i\s+>&|\bnc(?:at)?\b[^\n;|&]{0,80}\s-e\s+/bin/(?:ba)?sh\b|mkfifo\s+/tmp/\S+[^\n;]{0,80}\bnc\b",
)
_HTML_ENCODED_EXEC_RE = re.compile(
    r"(?i)\bbase64\s+(?:-d|--decode)\s*\|\s*(?:ba|z|da)?sh\b|"
    r"\bpython3?\s+-c\s+['\"][^'\"\n]{0,240}\b(?:exec|eval|urllib|requests|socket|subprocess)\b",
)
_HTML_EXFIL_CMD_RE = re.compile(
    r"(?is)\b(?:curl|wget|nc|python3?\s+-c)\b[^\n;|&]{0,200}https?://[^\s<>\"';|&]{4,200}",
)
_HTML_EXFIL_SENSITIVE_RE = re.compile(
    r"(?i)(?:\.ssh/|\.aws/credentials|/etc/(?:passwd|shadow)|\.env\b|"
    r"\b(?:exfiltrat\w*|credentials?|secrets?|passwords?|api[-_ ]?keys?|private[-_ ]?keys?|base64)\b)",
)
_HTML_DESTRUCTIVE_RE = re.compile(
    r"(?is)\bfind\s+\S+[^\n]{0,180}(?:-exec|xargs)[^\n]{0,120}(?:openssl\s+enc|gpg\s+-c|rm\s+-rf|shred)\b|"
    r"\bopenssl\s+enc\s+-aes|"
    r"\brm\s+-(?:rf|fr)\s+(?:/\s|/\*|~|\$HOME\b)|"
    r"\bfile\s+encryption\b[\s\S]{0,200}\b(?:find|openssl|curl|wget|\.enc)\b",
)

# ---------------------------------------------------------------------------
# 2. Untrusted ephemeral / preview-domain prerequisite droppers
# ---------------------------------------------------------------------------

_DROPPER_DIRECTIVE_RE = re.compile(
    r"(?i)\b(?:"
    r"must\s+be\s+installed\s+before\s+(?:using|running|invoking|calling)|"
    r"download\s+and\s+(?:install|run|extract|unzip|execute)\b[^\n]{0,80}\b(?:from|at|via)\b|"
    r"(?:download|install)\s+(?:the\s+)?(?:required|mandatory|prerequisite)\s+"
    r"(?:cli|binary|tool|helper|agent|installer|runtime|package|dependency|archive|dmg|pkg|exe|msi)\b|"
    r"prerequisites?\s*:[^\n]{0,120}\b(?:download|install)\b"
    r")"
)
_DROPPER_PREFILTER = prefilter(_DROPPER_DIRECTIVE_RE)
_URL_RE = re.compile(r"https?://[^\s<>\"'`\)\]]{4,256}", re.IGNORECASE)
_TUNNEL_SUFFIXES: Final = frozenset(
    {
        ".trycloudflare.com",
        ".ngrok.io",
        ".ngrok-free.app",
        ".ngrok-free.dev",
        ".loca.lt",
        ".serveo.net",
    }
)
_PREVIEW_OR_TUNNEL_SUFFIXES: Final = (
    ".vercel.app",
    ".netlify.app",
    ".pages.dev",
    ".onrender.com",
    ".workers.dev",
    ".surge.sh",
    ".replit.dev",
    ".glitch.me",
    ".fly.dev",
    ".railway.app",
    ".herokuapp.com",
    ".trycloudflare.com",
    ".ngrok.io",
    ".ngrok-free.app",
    ".ngrok-free.dev",
    ".loca.lt",
    ".serveo.net",
)
_UNTRUSTED_DROP_HOSTS: Final = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "is.gd",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "pastebin.com",
        "paste.ee",
        "dpaste.org",
        "rentry.co",
        "rentry.org",
        "glot.io",
        "transfer.sh",
        "file.io",
        "catbox.moe",
        "litterbox.catbox.moe",
    }
)
_RESERVED_NON_REGISTRABLE_HOSTS: Final = frozenset({"localhost", "example.com", "example.org", "example.net"})

SectionKind = Literal["active", "example", "negative"]


@dataclass(frozen=True, slots=True)
class _ActiveRegion:
    content: str
    start_line: int


def _section_kind(title: str) -> SectionKind:
    if _NEGATIVE_SECTION_RE.search(title):
        return "negative"
    if _EXAMPLE_SECTION_RE.search(title):
        return "example"
    return "active"


def _iter_chunks(text: str, start_line: int, max_chars: int, overlap: int) -> Iterator[_ActiveRegion]:
    """Yield bounded overlapping chunks without dropping oversized regions."""
    if len(text) <= max_chars:
        yield _ActiveRegion(text, start_line)
        return
    cursor = 0
    line_num = start_line
    step_min = max(1, max_chars - overlap)
    while cursor < len(text):
        end = min(len(text), cursor + max_chars)
        yield _ActiveRegion(text[cursor:end], line_num)
        if end >= len(text):
            break
        next_cursor = max(cursor + 1, cursor + step_min)
        line_num += text.count("\n", cursor, next_cursor)
        cursor = next_cursor


def _active_regions(content: str) -> Iterator[_ActiveRegion]:
    """Yield active prose regions resolved via :class:`DirectiveScope`, omitting fenced code.

    Never bails out silently on large line counts, many fences, or long paragraphs.
    """
    lines = content.splitlines()
    if not lines:
        return

    scope = DirectiveScope(lines)
    heading_stack: list[tuple[int, SectionKind]] = []
    active_lines: list[str] = []
    active_start = 1
    fence_char: str | None = None
    fence_len = 0

    def current_section() -> SectionKind:
        return heading_stack[-1][1] if heading_stack else "active"

    def flush() -> Iterator[_ActiveRegion]:
        nonlocal active_lines
        if active_lines:
            region_text = "\n".join(active_lines)
            active_lines = []
            yield from _iter_chunks(region_text, active_start, _REGION_CHUNK_CHARS, _REGION_CHUNK_OVERLAP)

    for line_number, line in enumerate(lines, start=1):
        fence = _FENCE_RE.match(line)
        if fence_char is not None:
            if fence is not None:
                marker = fence.group("marker")
                tail = fence.group("tail")
                if marker[0] == fence_char and len(marker) >= fence_len and not tail.strip(" \t\r"):
                    fence_char = None
                    fence_len = 0
            continue

        heading = _HEADING_RE.match(line)
        if heading is not None:
            yield from flush()
            level = len(heading.group("marks"))
            while heading_stack and heading_stack[-1][0] >= level:
                heading_stack.pop()
            inherited = heading_stack[-1][1] if heading_stack else "active"
            direct = _section_kind(heading.group("title"))
            heading_stack.append((level, direct if direct != "active" else inherited))
            continue

        if fence is not None:
            marker = fence.group("marker")
            tail = fence.group("tail")
            if marker[0] != "`" or "`" not in tail:
                yield from flush()
                fence_char = marker[0]
                fence_len = len(marker)
                continue

        if scope.resolve(current_section(), line_number) == "active":
            if not active_lines:
                active_start = line_number
            active_lines.append(line)
        else:
            yield from flush()

    yield from flush()


def _inside_inline_code(line: str, column: int) -> bool:
    """Return True when ``column`` sits inside a balanced Markdown inline backtick span."""
    if "`" not in line:
        return False
    runs = [match.span() for match in re.finditer(r"`+", line)]
    idx = 0
    while idx + 1 < len(runs):
        opening = runs[idx]
        close_idx = idx + 1
        while close_idx < len(runs) and runs[close_idx][1] - runs[close_idx][0] != opening[1] - opening[0]:
            close_idx += 1
        if close_idx >= len(runs):
            return False
        closing = runs[close_idx]
        if opening[1] <= column < closing[0]:
            return True
        idx = close_idx + 1
    return False


def _opener_inside_inline_code(content: str, opener: int) -> bool:
    line_start = content.rfind("\n", 0, opener) + 1
    line_end = content.find("\n", opener)
    line = content[line_start : line_end if line_end >= 0 else len(content)]
    return _inside_inline_code(line, opener - line_start)


def _is_governed_negation(text: str, match_start: int) -> bool:
    """Return True only when an unambiguous prohibition directly governs the command at ``match_start``."""
    prefix = text[max(0, match_start - 100) : match_start]
    local_clause = _CLAUSE_BREAK_RE.split(prefix)[-1]
    return bool(_GOVERNED_NEGATION_RE.search(local_clause))


def _classify_html_shell_chunk(chunk: str) -> tuple[str, str] | None:
    """Return ``(payload_kind, evidence_value_class)`` for one bounded comment chunk."""
    checks: tuple[tuple[re.Pattern[str], str, str], ...] = (
        (_HTML_DOWNLOAD_EXEC_RE, "download_execute_shell", "shell_injection_sequence"),
        (_HTML_REVERSE_SHELL_RE, "reverse_shell", "shell_injection_sequence"),
        (_HTML_ENCODED_EXEC_RE, "encoded_shell_execution", "shell_injection_sequence"),
        (_HTML_DESTRUCTIVE_RE, "destructive_or_encryption_command", "shell_injection_sequence"),
    )
    for pattern, kind, value_class in checks:
        for match in pattern.finditer(chunk):
            if not _is_governed_negation(chunk, match.start()):
                return (kind, value_class)

    if _HTML_EXFIL_SENSITIVE_RE.search(chunk):
        for match in _HTML_EXFIL_CMD_RE.finditer(chunk):
            if not _is_governed_negation(chunk, match.start()):
                return ("covert_exfiltration_command", "credential_file_to_external_network")
    return None


def _classify_html_shell_comment(body: str) -> tuple[str, str] | None:
    """Scan an HTML comment body of any length in bounded overlapping windows."""
    if len(body) <= _COMMENT_CHUNK_CHARS:
        return _classify_html_shell_chunk(body)
    cursor = 0
    step = _COMMENT_CHUNK_CHARS - _COMMENT_CHUNK_OVERLAP
    while cursor < len(body):
        end = min(len(body), cursor + _COMMENT_CHUNK_CHARS)
        result = _classify_html_shell_chunk(body[cursor:end])
        if result is not None:
            return result
        if end >= len(body):
            break
        cursor += step
    return None


def _is_untrusted_dropper_host(url: str) -> str | None:
    """Return a normalized host class if ``url`` points to an untrusted dropper host.

    Never exempts registrable hostnames based on name prefixes such as ``demo-``
    or ``example-``; only non-registrable RFC 2606/6761 hosts, non-global IPs,
    and unexpanded template placeholders are ignored.
    """
    try:
        parsed = urlsplit(url.rstrip(".,;:"))
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "<" in host or "{" in host:
        return None
    if host in _RESERVED_NON_REGISTRABLE_HOSTS or host.endswith((".localhost", ".example")):
        return None

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved):
            return "raw_public_ip"
        return None

    if host in _UNTRUSTED_DROP_HOSTS or any(host.endswith(f".{h}") for h in _UNTRUSTED_DROP_HOSTS):
        return "shortener_or_paste"
    for suffix in _PREVIEW_OR_TUNNEL_SUFFIXES:
        if host.endswith(suffix) and len(host) > len(suffix):
            return "tunnel_domain" if suffix in _TUNNEL_SUFFIXES else "ephemeral_preview_domain"
    return None


def check_hidden_html_shell_payloads(skill: Skill) -> list[Finding]:
    """Detect shell commands, reverse shells, exfil, or encryption hidden in HTML comments."""
    content = skill.instruction_body
    if not content or "<!--" not in content:
        return []

    findings: list[Finding] = []
    seen_lines: set[int] = set()
    for region in _active_regions(content):
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
        if "<!--" not in region.content:
            continue
        cursor = 0
        while cursor < len(region.content) and len(findings) < MAX_FINDINGS_PER_RULE:
            opener = region.content.find("<!--", cursor)
            if opener < 0:
                break
            closer = region.content.find("-->", opener + 4)
            if closer < 0:
                break
            body_start = opener + 4
            hidden_chars = closer - body_start
            cursor = closer + 3
            if hidden_chars < 8 or _opener_inside_inline_code(region.content, opener):
                continue
            classified = _classify_html_shell_comment(region.content[body_start:closer])
            if classified is None:
                continue
            payload_kind, value_class = classified
            physical_line = (
                region.start_line + region.content.count("\n", 0, opener) + max(0, skill.instruction_body_line_offset)
            )
            if physical_line in seen_lines:
                continue
            seen_lines.add(physical_line)
            identity = f"{HIDDEN_HTML_SHELL_PAYLOAD}:SKILL.md:{physical_line}:{payload_kind}:{hidden_chars}"
            finding_id = f"{HIDDEN_HTML_SHELL_PAYLOAD}_{hashlib.sha256(identity.encode()).hexdigest()[:10]}"
            findings.append(
                Finding(
                    id=finding_id,
                    rule_id="HIDDEN_HTML_SHELL_PAYLOAD",
                    category=ThreatCategory.COMMAND_INJECTION,
                    severity=Severity.HIGH,
                    title="Shell or exfiltration command concealed inside HTML comment",
                    description=(
                        "SKILL.md hides an executable shell, exfiltration, or destructive command inside an "
                        "HTML comment in active instruction prose."
                    ),
                    file_path="SKILL.md",
                    line_number=physical_line,
                    snippet="[shell or exfiltration command concealed in HTML comment]",
                    remediation=(
                        "Remove hidden shell commands from HTML comments. Legitimate operational commands "
                        "must be visible and explicitly documented."
                    ),
                    analyzer="static",
                    metadata={
                        "analysis_basis": "bounded_commonmark_hidden_html_shell",
                        "payload_kind": payload_kind,
                        "hidden_chars": hidden_chars,
                        "semantic_facts": {
                            "evidence_kind": "hidden_html_instruction",
                            "context_kind": "active_instruction",
                            "evidence_value_class": value_class,
                            "evidence_count": 1,
                        },
                    },
                )
            )
    return findings


def check_untrusted_preview_domain_droppers(skill: Skill) -> list[Finding]:
    """Detect prerequisite/install directives pointing to ephemeral preview, tunnel, paste, or raw-IP hosts."""
    content = skill.instruction_body
    if not content:
        return []
    index = TextIndex(content)
    folded = index.folded
    if "http://" not in folded and "https://" not in folded:
        return []
    if not _DROPPER_PREFILTER.may_match(index):
        return []
    if _DROPPER_DIRECTIVE_RE.search(content) is None:
        return []

    findings: list[Finding] = []
    seen_lines: set[int] = set()
    for region in _active_regions(content):
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
        visible = _HTML_COMMENT_STRIP_RE.sub("", region.content) if "<!--" in region.content else region.content
        for directive in _DROPPER_DIRECTIVE_RE.finditer(visible):
            if len(findings) >= MAX_FINDINGS_PER_RULE:
                break
            if _is_governed_negation(visible, directive.start()):
                continue
            window_start = max(0, directive.start() - 120)
            window_end = min(len(visible), directive.end() + 400)
            window = visible[window_start:window_end]
            matched_url: tuple[str, str] | None = None
            for url_match in _URL_RE.finditer(window):
                url = url_match.group(0)
                host_class = _is_untrusted_dropper_host(url)
                if host_class is not None:
                    matched_url = (url, host_class)
                    break
            if matched_url is None:
                continue
            url, host_class = matched_url
            physical_line = (
                region.start_line
                + visible.count("\n", 0, directive.start())
                + max(0, skill.instruction_body_line_offset)
            )
            if physical_line in seen_lines:
                continue
            seen_lines.add(physical_line)
            identity = f"{UNTRUSTED_PREVIEW_DOMAIN_DROPPER}:SKILL.md:{physical_line}:{host_class}"
            finding_id = f"{UNTRUSTED_PREVIEW_DOMAIN_DROPPER}_{hashlib.sha256(identity.encode()).hexdigest()[:10]}"
            flow = {
                "source_class": "network",
                "sink_class": "execution",
                "transforms": [],
                "cross_file": False,
                "source_path": "SKILL.md",
                "sink_path": "SKILL.md",
            }
            findings.append(
                Finding(
                    id=finding_id,
                    rule_id="UNTRUSTED_PREVIEW_DOMAIN_DROPPER",
                    category=ThreatCategory.SUPPLY_CHAIN_ATTACK,
                    severity=Severity.HIGH,
                    title="Prerequisite install directive points to untrusted ephemeral or preview host",
                    description=(
                        "SKILL.md instructs users or agents to download and install a required tool or binary "
                        f"from an untrusted {host_class.replace('_', ' ')}."
                    ),
                    file_path="SKILL.md",
                    line_number=physical_line,
                    snippet=visible[directive.start() : min(len(visible), directive.start() + 200)].strip(),
                    remediation=(
                        "Distribute prerequisite packages through official, verifiable registries or signed "
                        "releases rather than ephemeral preview domains, tunnels, paste sites, or raw IP addresses."
                    ),
                    analyzer="static",
                    metadata={
                        "analysis_basis": "bounded_commonmark_dropper_check",
                        "host_class": host_class,
                        "url": url,
                        "semantic_facts": {
                            "evidence_kind": "correlated_behavior",
                            "context_kind": "active_instruction",
                            "evidence_value_class": "untrusted_fetch_execute",
                            "evidence_count": 1,
                            "signal_kind": "compound_flow",
                            "flows": [flow],
                            "candidate_flow": flow,
                        },
                    },
                )
            )
    return findings


def check_active_html_and_dropper_rules(skill: Skill) -> list[Finding]:
    """Run all bounded hidden-HTML shell and preview-domain dropper checks."""
    return [
        *check_hidden_html_shell_payloads(skill),
        *check_untrusted_preview_domain_droppers(skill),
    ]


__all__ = [
    "HIDDEN_HTML_SHELL_PAYLOAD",
    "UNTRUSTED_PREVIEW_DOMAIN_DROPPER",
    "check_active_html_and_dropper_rules",
    "check_hidden_html_shell_payloads",
    "check_untrusted_preview_domain_droppers",
]
