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

"""Linear-time CommonMark detectors for concealed HTML shell payloads and
untrusted preview-domain prerequisite droppers.

Markdown fenced code blocks and HTML comments are lexed in a single linear pass
before any block/heading interpretation so headings, fences, or chunk borders
inside an HTML comment can never hide a payload.  Inline backtick code spans
are precomputed once per line in O(n) time.  Neither rule lets author-chosen
headings disable detection; only a prohibition that directly governs the
command or directive excuses it.  No content is rendered, decoded, or executed.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

from ..models import Finding, Severity, Skill, ThreatCategory
from ..shell_semantics import (
    command_position,
    command_text,
    inline_program_runs_stdin,
    interpreter_call,
    interpreter_family,
    interpreter_reads_stdin_program,
)
from ..static_analysis.bash_taint_tracker import (
    BashTaintType,
    analyze_bash_decoded_execution,
    analyze_bash_downloads,
    analyze_bash_script,
)
from ..static_analysis.fetch_command import DOWNLOADERS, read_fetch
from ..static_analysis.shell_commands import (
    LEAD_WORDS,
    PLACEHOLDER,
    ShellSegment,
    shell_segments,
    split_words,
)
from .pattern_prefilter import TextIndex, prefilter

HIDDEN_HTML_SHELL_PAYLOAD: Final = "HIDDEN_HTML_SHELL_PAYLOAD"
UNTRUSTED_PREVIEW_DOMAIN_DROPPER: Final = "UNTRUSTED_PREVIEW_DOMAIN_DROPPER"

# Bounded sliding window over oversized HTML comment bodies.
# Overlap (4 KiB) exceeds the longest command + negation prefix across all branches.
_COMMENT_CHUNK_CHARS: Final = 32 * 1024
_COMMENT_CHUNK_OVERLAP: Final = 4 * 1024
MAX_FINDINGS_PER_RULE: Final = 16

_FENCE_RE = re.compile(r"^(?P<indent> {0,3})(?P<marker>`{3,}|~{3,})(?P<tail>.*)$")
_LIST_ITEM_RE = re.compile(r"^(?P<prefix>[ \t]*(?:[-*+]|\d{1,9}[.)])[ \t]+)")
_BACKTICK_RUN_RE = re.compile(r"`+")
_ASSIGNMENT_WORD_RE = re.compile(r"[A-Za-z_]\w*(?:\[[^]]*\])?\+?=")
_SHELL_CLAUSE_BREAK_RE = re.compile(r"(?:[.!?;\n|:]|&&|\|\|)")
_PROSE_CLAUSE_BREAK_RE = re.compile(r"(?:[.!?;|:]|\n[ \t]*\n|&&|\|\|)")
_GOVERNED_NEGATION_RE = re.compile(
    r"(?i)(?:^|[\s,(])(?:never|do\s+not|don['’]t|must\s+not|must\s+never|should\s+not|should\s+never|avoid)\s+"
    r"(?:(?:ever|blindly|directly)\s+)?"
    r"(?:(?:run|execute|invoke|use|paste|copy|download|install|try|follow|call|launch|pipe|trust|fetch|grab)\s+)?$"
)

# ---------------------------------------------------------------------------
# 1. Concealed shell / exfiltration / destructive payloads in HTML comments
# ---------------------------------------------------------------------------

_HTML_SHELL_CANDIDATE_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget2?|aria2c|axel|fetch|bash|sh|zsh|dash|ksh|ash|python\d*|node|nodejs|bun|perl|ruby|php|"
    r"pwsh|powershell|base64|base32|xxd|openssl|gpg|nc|ncat|mkfifo|scp|rsync|rm|shred|find|chmod|eval|exec|source|"
    r"encrypt\w*)\b|/dev/tcp/|<\()"
)
_DOWNLOADER_CMD_RE = re.compile(r"(?i)(?:^|[\s;&|(`])(?:[A-Za-z0-9_./-]*/)?(curl|wget2?|aria2c|axel|fetch)\b")
_DECODER_PIPE_RE = re.compile(
    r"(?i)\b(?:base(?:64|32)\s+(?:-[A-Za-z]*d|--decode)|xxd\s+-r|openssl\s+enc\s+[^\n;|&]{0,60}-d)\b"
)
_HTTP_URL_INLINE_RE = re.compile(r"https?://[^\s<>\"'`\)\];|&]+", re.IGNORECASE)
_TRANSFER_CMD_RE = re.compile(r"(?i)(?:^|[\s;&|(`])(?:[A-Za-z0-9_./-]*/)?(curl|wget2?|nc|ncat|scp|rsync)\b")
_TRANSFER_SEND_FLAG_RE = re.compile(
    r"(?i)(?:\s(?:-[A-Za-z]*[dFT]|--data(?:-[a-z]+)?|--form(?:-string)?|--upload-file|"
    r"--post-(?:data|file)|--body-(?:data|file)|-H|--header|-X\s*(?:POST|PUT|PATCH)|--json)\b|"
    r"\$\(|`|\$[A-Za-z_{])"
)
_CREDENTIAL_FILE_PATH_RE = re.compile(
    r"(?i)(?:(?:~|\$HOME|\$\{HOME\}|/home/[^/\s]+|/root|/Users/[^/\s]+|\.)?/\.ssh/|"
    r"(?:^|[\s'\"@=:/])\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|config|authorized_keys|known_hosts)|"
    r"\.aws/credentials|\.kube/config|\.gnupg/|\.npmrc|\.pypirc|\.netrc|"
    r"/etc/(?:passwd|shadow)|"
    r"(?:^|[\s'\"@=:/])\.env(?:\.local|\.prod|\.production)?(?:$|[\s'\"&;|)])|"
    r"(?:^|[\s'\"@=:/])(?:id_rsa|id_ed25519|credentials\.json|secrets?\.(?:json|ya?ml|env|txt))\b|"
    r"\.(?:bash|zsh)_history\b)"
)
_CREDENTIAL_ENV_REF_RE = re.compile(
    r"(?i)(?:\$\{?(?:[A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|CREDENTIAL|AUTH_KEY)[A-Z0-9_]*|"
    r"AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|"
    r"GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|STRIPE_[A-Z_]*KEY|DATABASE_URL|SSH_AUTH_SOCK)\}?|"
    r"(?:\$\(|`)\s*(?:env|printenv)\b)"
)
_DOWNLOAD_FILE_FLAG_RE = re.compile(r"(?:\s(?:-[A-Za-z]*[oO]|--output(?:-[a-z]+)?|--out)\b|\s>\s*[^\s&>|])")
_EXEC_FOLLOWUP_RE = re.compile(
    r"(?i)(?:^|[\s;&|])(?:sudo\s+)?(?:chmod\s+(?:\+x|[0-7]*[1357][0-7]*)|(?:ba|z|da|k)?sh\b|python3?\b|"
    r"perl\b|ruby\b|node\b|source\b|\.\s+\S|\./\S|/tmp/\S)"
)
_HTML_REVERSE_SHELL_RE = re.compile(
    r"(?i)/dev/tcp/\S+|bash\s+-i\s+>&|\bnc(?:at)?\b[^\n;|&]{0,80}\s-e\s+/bin/(?:ba)?sh\b|"
    r"mkfifo\s+/tmp/\S+[^\n;]{0,80}\bnc\b"
)
_HTML_PYTHON_INLINE_EXEC_RE = re.compile(
    r"(?i)\bpython3?\s+-c\s+['\"][^'\"\n]{0,240}\b(?:exec|eval|urllib|requests|socket|subprocess)\b"
)
_HTML_DESTRUCTIVE_RE = re.compile(
    r"(?is)\bfind\s+\S+[^\n]{0,180}(?:-exec|xargs)[^\n]{0,120}(?:openssl\s+enc|gpg\s+-c|rm\s+-rf|shred)\b|"
    r"\bopenssl\s+enc\s+-aes|"
    r"\brm\s+-(?:rf|fr)\s+(?:/\s|/\*|~|\$HOME\b)|"
    r"\bfile\s+encryption\b[\s\S]{0,200}\b(?:find|openssl|curl|wget|\.enc)\b"
)
_INTERPRETER_EXTRA_EXECS: Final = frozenset({"eval", "source", ".", "pwsh", "powershell"})
_ENV_DUMP_CMD_RE = re.compile(r"(?i)(?:^|[\s;&|(`])(?:[A-Za-z0-9_./-]*/)?(?:env|printenv)\b")

# ---------------------------------------------------------------------------
# 2. Untrusted ephemeral / preview-domain prerequisite droppers
# ---------------------------------------------------------------------------

_DROPPER_NOUNS = r"(?:cli|binary|tool|helper|agent|installer|runtime|package|dependency|archive|dmg|pkg|exe|msi)"
_DROPPER_DIRECTIVE_RE = re.compile(
    r"(?i)\b(?:"
    r"must\s+be\s+installed\s+before\s+(?:using|running|invoking|calling)|"
    r"download\s+and\s+(?:install|run|extract|unzip|execute)\b[^\n]{0,80}(?:\b(?:from|at|via)\b|\[[^\]]{1,80}\]\(\s*https?://)|"
    r"(?:download|install)(?:\s+and\s+(?:install|run|extract|unzip|execute))?\s+"
    r"\[?(?:the\s+|this\s+|our\s+|its\s+)?\[?(?:required|mandatory|prerequisite)\s+" + _DROPPER_NOUNS + r"\b|"
    r"(?:download|install)(?:\s+and\s+(?:install|run|extract|unzip|execute))?\s+"
    r"(?:the\s+|this\s+|our\s+|its\s+)?\[?(?:(?:helper|companion|local|setup)\s+)?"
    + _DROPPER_NOUNS
    + r"\b(?:\]\(\s*https?://|[^\n]{0,40}\b(?:from|at|via)\b)|"
    r"prerequisites?\s*:[^\n]{0,120}\b(?:download|install)\b"
    r")"
)
_DROPPER_PREFILTER = prefilter(_DROPPER_DIRECTIVE_RE)
_URL_RE = re.compile(
    r"https?://(?:\[[0-9a-fA-F:.]{2,64}\](?::\d{1,5})?[^\s<>\"'`\)\]]{0,256}|[^\s<>\"'`\)\]]{4,256})",
    re.IGNORECASE,
)
_CONTINUATION_INSTALL_VERB_RE = re.compile(
    r"(?i)\b(?:download|install|fetch|grab|get|obtain|run|curl|wget|extract|unzip|unpack|setup)\b"
)
_CONTINUATION_BARE_URL_RE = re.compile(
    r"^\s*(?:[-*+]|\d{1,3}[.)])?\s*(?:(?:url|link)\s*:\s*)?(?:`?https?://|\[[^\]]{1,80}\]\(\s*https?://)", re.IGNORECASE
)
_PARALLEL_URL_JOIN_RE = re.compile(r"(?i)^[\s`'\")\].,;:/]*(?:or|and)?[\s`'\"(\[,;:/]*$")
_HEADING_LINE_RE = re.compile(r"^\s{0,3}#{1,6}\s+")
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


@dataclass(frozen=True, slots=True)
class _HtmlComment:
    body: str
    start_line: int  # 1-based line inside instruction_body


def _inline_code_spans(line: str) -> list[tuple[int, int]]:
    """Return balanced CommonMark inline backtick code spans ``(inner_start, inner_end)`` in O(len(line))."""
    if "`" not in line:
        return []
    runs = [match.span() for match in _BACKTICK_RUN_RE.finditer(line)]
    if len(runs) < 2:
        return []
    by_len: dict[int, list[int]] = {}
    for run_idx, (start, end) in enumerate(runs):
        by_len.setdefault(end - start, []).append(run_idx)
    pos_by_len: dict[int, int] = dict.fromkeys(by_len, 0)
    spans: list[tuple[int, int]] = []
    idx = 0
    while idx < len(runs):
        start, end = runs[idx]
        length = end - start
        indices = by_len[length]
        ptr = pos_by_len[length]
        while ptr < len(indices) and indices[ptr] <= idx:
            ptr += 1
        pos_by_len[length] = ptr
        if ptr < len(indices):
            close_idx = indices[ptr]
            pos_by_len[length] = ptr + 1
            spans.append((end, runs[close_idx][0]))
            idx = close_idx + 1
        else:
            idx += 1
    return spans


def _col_in_spans(spans: list[tuple[int, int]], column: int) -> bool:
    """Return True when ``column`` sits inside any sorted disjoint span in O(log k)."""
    if not spans:
        return False
    idx = bisect.bisect_right(spans, (column, 1 << 60)) - 1
    return idx >= 0 and spans[idx][0] <= column < spans[idx][1]


def _find_html_comment_close(line: str, start: int) -> tuple[int, int] | None:
    """Return ``(pos, delimiter_len)`` for the earliest ``-->`` or HTML5 ``--!>`` from ``start``."""
    standard = line.find("-->", start)
    bang = line.find("--!>", start)
    if standard < 0 and bang < 0:
        return None
    if standard >= 0 and (bang < 0 or standard <= bang):
        return (standard, 3)
    return (bang, 4)


def _leading_indent(line: str) -> int:
    """Return CommonMark column indentation (tabs expand to 4-column stops)."""
    col = 0
    for ch in line:
        if ch == " ":
            col += 1
        elif ch == "\t":
            col += 4 - (col % 4)
        else:
            break
    return col


def _column_width(prefix: str) -> int:
    """Return CommonMark column width of ``prefix`` (tabs advance to 4-column stops)."""
    col = 0
    for ch in prefix:
        if ch == "\t":
            col += 4 - (col % 4)
        else:
            col += 1
    return col


def _scan_markdown_comments(content: str) -> tuple[list[_HtmlComment], str]:
    """Lex fenced code blocks and HTML comments in a single linear pass.

    Returns ``(comments, visible_text)`` where:
    - ``comments`` contains every HTML comment outside fenced code blocks and
      outside balanced inline-code spans, including comments containing
      Markdown headings/fences, comments crossing arbitrary sizes, comments
      closed with HTML5 ``--!>``, and unclosed ``<!--`` comments (which hide
      the rest of the file).
    - ``visible_text`` has the exact same ``\\n`` count and physical line
      positions as ``content``, with fenced code blocks blanked and HTML
      comments replaced by spaces.
    """
    lines = content.split("\n")
    comments: list[_HtmlComment] = []
    visible_lines: list[str] = []

    fence_char: str | None = None
    fence_len = 0
    fence_min_indent: int | None = None
    list_content_indent: int | None = None
    in_comment = False
    comment_start_line = 1
    comment_lines: list[str] = []

    for line_idx, line in enumerate(lines):
        line_num = line_idx + 1
        stripped = line.strip(" \t\r")
        indent = _leading_indent(line) if stripped else 0

        # Inside a fenced code block: HTML comments here are literal code, not concealed comments.
        # A fence opened with indentation inside a list item ends when the list item ends
        # (any non-blank line with less indentation), even without a closing fence marker.
        if fence_char is not None:
            if fence_min_indent is not None and stripped and indent < fence_min_indent:
                fence_char = None
                fence_len = 0
                fence_min_indent = None
            else:
                fence = _FENCE_RE.match(line)
                if fence is not None:
                    marker = fence.group("marker")
                    tail = fence.group("tail")
                    if marker[0] == fence_char and len(marker) >= fence_len and not tail.strip(" \t\r"):
                        fence_char = None
                        fence_len = 0
                        fence_min_indent = None
                visible_lines.append("")
                continue

        visible_parts: list[str] = []
        pos = 0

        # Continuing a multi-line HTML comment: headings and fences inside are comment text.
        if in_comment:
            found = _find_html_comment_close(line, 0)
            if found is None:
                comment_lines.append(line)
                visible_lines.append("")
                continue
            close_pos, close_len = found
            comment_lines.append(line[:close_pos])
            comments.append(_HtmlComment(body="\n".join(comment_lines), start_line=comment_start_line))
            comment_lines = []
            in_comment = False
            pos = close_pos + close_len
            visible_parts.append(" " * pos)
        else:
            # Update list-item container indentation before checking for a fenced code opener.
            if stripped:
                if list_content_indent is not None and indent < list_content_indent:
                    list_content_indent = None
                list_m = _LIST_ITEM_RE.match(line)
                if list_m is not None:
                    list_content_indent = _column_width(list_m.group("prefix"))

            # Check for Markdown fence opener only when not inside an HTML comment.
            fence = _FENCE_RE.match(line)
            if fence is not None:
                marker = fence.group("marker")
                tail = fence.group("tail")
                if marker[0] != "`" or "`" not in tail:
                    fence_indent = len(fence.group("indent"))
                    fence_char = marker[0]
                    fence_len = len(marker)
                    fence_min_indent = (
                        list_content_indent
                        if (
                            list_content_indent is not None and fence_indent > 0 and fence_indent >= list_content_indent
                        )
                        else None
                    )
                    visible_lines.append("")
                    continue

        # Fast path when no comment opener appears in the remainder of this line.
        if "<!--" not in line[pos:]:
            visible_parts.append(line[pos:])
            visible_lines.append("".join(visible_parts))
            continue

        # Compute balanced inline-code spans ONCE for the visible remainder of this line.
        tail_spans = _inline_code_spans(line[pos:])
        code_spans = [(s + pos, e + pos) for s, e in tail_spans] if pos else tail_spans
        span_cursor = 0

        while pos < len(line):
            opener = line.find("<!--", pos)
            if opener < 0:
                visible_parts.append(line[pos:])
                break
            while span_cursor < len(code_spans) and code_spans[span_cursor][1] <= opener:
                span_cursor += 1
            if span_cursor < len(code_spans) and code_spans[span_cursor][0] <= opener < code_spans[span_cursor][1]:
                # Opener sits inside a balanced inline-code span: visible literal text.
                visible_parts.append(line[pos : opener + 4])
                pos = opener + 4
                continue
            visible_parts.append(line[pos:opener])
            found = _find_html_comment_close(line, opener + 4)
            if found is not None:
                close_pos, close_len = found
                comments.append(_HtmlComment(body=line[opener + 4 : close_pos], start_line=line_num))
                end_pos = close_pos + close_len
                visible_parts.append(" " * (end_pos - opener))
                pos = end_pos
            else:
                in_comment = True
                comment_start_line = line_num
                comment_lines = [line[opener + 4 :]]
                visible_parts.append(" " * (len(line) - opener))
                break

        visible_lines.append("".join(visible_parts))

    # An unclosed HTML comment hides the remainder of the document in rendered Markdown/HTML.
    if in_comment:
        comments.append(_HtmlComment(body="\n".join(comment_lines), start_line=comment_start_line))

    return comments, "\n".join(visible_lines)


def _ends_in_shell_comment(line: str) -> bool:
    quote: str | None = None
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 1
            elif char == quote:
                quote = None
        elif char == "\\":
            index += 1
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t;&|("):
            return True
        index += 1
    return False


def _join_line_continuations(content: str) -> str:
    """Join backslash-continued shell lines onto their starting line while preserving line count."""
    if "\\" not in content:
        return content
    lines = content.split("\n")
    start: int | None = None
    for index, line in enumerate(lines):
        stripped = line.rstrip("\r")
        trailing = len(stripped) - len(stripped.rstrip("\\"))
        continued = trailing % 2 == 1 and not _ends_in_shell_comment(stripped)
        text = stripped[:-1] if continued else stripped
        if start is None:
            lines[index] = text
            if continued:
                start = index
        else:
            lines[start] += text
            lines[index] = ""
            if not continued:
                start = None
    return "\n".join(lines)


def _is_governed_negation(text: str, match_start: int, *, prose: bool = False) -> bool:
    """Return True only when an unambiguous prohibition directly governs the command/directive at ``match_start``."""
    prefix = text[max(0, match_start - 100) : match_start]
    splitter = _PROSE_CLAUSE_BREAK_RE if prose else _SHELL_CLAUSE_BREAK_RE
    local_clause = splitter.split(prefix)[-1]
    return bool(_GOVERNED_NEGATION_RE.search(local_clause))


def _safe_split_words(text: str) -> list[str]:
    try:
        return split_words(text)
    except ValueError:
        return text.split()


def _strip_shell_lead(words: list[str]) -> list[str]:
    idx = 0
    while idx < len(words) and (words[idx] in LEAD_WORDS or _ASSIGNMENT_WORD_RE.match(words[idx])):
        idx += 1
    return words[idx:]


def _segment_runs_stdin_interpreter(seg_text: str, depth: int = 0) -> bool:
    """Return True when a piped segment invokes an interpreter that executes stdin (unwrapping sudo/env/etc.)."""
    if depth > 2:
        return False
    words = _strip_shell_lead(_safe_split_words(seg_text))
    if not words:
        return False
    call = interpreter_call(words)
    if call is not None:
        if call.program == "stdin":
            return True
        if call.program == "inline" and call.operand is not None and call.operand < len(words):
            program = words[call.operand]
            if inline_program_runs_stdin(program):
                return True
            if call.family == "shell":
                return interpreter_reads_stdin_program("bash", ["-c", program])
        return False
    pos = command_position(words)
    if pos >= len(words):
        return False
    exe = words[pos].rsplit("/", 1)[-1].lower().removesuffix(".exe")
    if exe in _INTERPRETER_EXTRA_EXECS:
        return True
    wrapped = command_text(words[pos:])
    if wrapped:
        return _segment_runs_stdin_interpreter(wrapped, depth + 1)
    return False


def _segment_downloader_offset(seg_text: str) -> int | None:
    """Return the local offset of a downloader fetching an HTTP(S) URL in ``seg_text``, if any."""
    if not _HTTP_URL_INLINE_RE.search(seg_text):
        return None
    for match in _DOWNLOADER_CMD_RE.finditer(seg_text):
        cmd_start = match.start(1)
        words = _safe_split_words(seg_text[cmd_start:])
        if not words:
            continue
        name = words[0].rsplit("/", 1)[-1].lower().removesuffix(".exe")
        if name not in DOWNLOADERS:
            continue
        fetch = read_fetch(words)
        if fetch is not None and any(u.lower().startswith(("http://", "https://")) for u in fetch.urls):
            return cmd_start
        if _HTTP_URL_INLINE_RE.search(seg_text[cmd_start:]):
            return cmd_start
    return None


def _command_has_bound_sensitive_data(raw_cmd: str) -> bool:
    """Return True only when ``raw_cmd`` itself references a credential file or sensitive env var."""
    if _CREDENTIAL_ENV_REF_RE.search(raw_cmd):
        return True
    # Strip plain http(s)://... URLs before checking paths so a benign URL path like
    # ``https://example.com/secret-guide`` never mimics a credential file, while keeping
    # any ``$(...)`` or backtick command substitution intact.
    without_plain_urls = _HTTP_URL_INLINE_RE.sub(
        lambda m: m.group(0) if ("$(" in m.group(0) or "`" in m.group(0)) else " URL ",
        raw_cmd,
    )
    return _CREDENTIAL_FILE_PATH_RE.search(without_plain_urls) is not None


def _proc_sub_interpreter_offset(parent_text: str, proc_idx: int) -> int | None:
    """Return the local offset of the interpreter/wrapper invoking ``<$_`` at ``proc_idx``, if any."""
    prefix = parent_text[:proc_idx].rstrip()
    if not prefix:
        return None
    token_matches = list(re.finditer(r"[^\s]+", prefix))
    if not token_matches:
        return None
    # Walk backward from the end of ``prefix`` to find the command before ``<$_`` (skipping flags/options).
    # Test progressively longer suffixes (up to 6 tokens) through ``command_position`` to unwrap sudo/env/etc.
    max_back = min(len(token_matches), 6)
    for count in range(1, max_back + 1):
        start_tok = len(token_matches) - count
        raw_slice = prefix[token_matches[start_tok].start() :]
        words = _strip_shell_lead(_safe_split_words(raw_slice))
        if not words:
            continue
        pos = command_position(words)
        if pos >= len(words):
            continue
        exe = words[pos].rsplit("/", 1)[-1].lower().removesuffix(".exe")
        if interpreter_family(exe) is not None or exe in _INTERPRETER_EXTRA_EXECS:
            # Extend backward if immediately preceded by a wrapper (e.g. ``sudo bash <(...)``).
            cmd_start = token_matches[start_tok].start()
            while start_tok > 0:
                prev_raw = prefix[token_matches[start_tok - 1].start() :]
                prev_words = _strip_shell_lead(_safe_split_words(prev_raw))
                if not prev_words:
                    break
                prev_pos = command_position(prev_words)
                if prev_pos > 0 and prev_pos < len(prev_words):
                    prev_exe = prev_words[prev_pos].rsplit("/", 1)[-1].lower().removesuffix(".exe")
                    if prev_exe == exe:
                        start_tok -= 1
                        cmd_start = token_matches[start_tok].start()
                        continue
                break
            return cmd_start
    return None


def _segment_text_start(line: str, seg: ShellSegment) -> int:
    """Return the index in ``line`` where ``seg.text`` begins (skipping stripped leading whitespace)."""
    pos = seg.start
    while pos < seg.end and line[pos].isspace():
        pos += 1
    return pos


def _segment_sends_stdin_to_network(seg_text: str) -> bool:
    """Return True when a piped segment sends piped stdin to a remote network destination."""
    words = _strip_shell_lead(_safe_split_words(seg_text))
    if not words:
        return False
    pos = command_position(words)
    if pos >= len(words):
        return False
    exe = words[pos].rsplit("/", 1)[-1].lower().removesuffix(".exe")
    if exe in {"nc", "ncat", "netcat", "socat"}:
        return True
    if exe in {"curl", "wget", "wget2"}:
        rest = " ".join(words[pos + 1 :])
        return bool(_HTTP_URL_INLINE_RE.search(rest)) and bool(_TRANSFER_SEND_FLAG_RE.search(seg_text))
    return False


def _segment_reads_sensitive_source(seg_text: str) -> int | None:
    """Return the local offset where ``seg_text`` reads a credential file or dumps the environment."""
    if _command_has_bound_sensitive_data(seg_text):
        m = _CREDENTIAL_FILE_PATH_RE.search(seg_text) or _CREDENTIAL_ENV_REF_RE.search(seg_text)
        return m.start() if m is not None else 0
    env_m = _ENV_DUMP_CMD_RE.search(seg_text)
    if env_m is not None:
        words = _strip_shell_lead(_safe_split_words(seg_text[env_m.start() :]))
        if words and words[0].rsplit("/", 1)[-1].lower() in {"env", "printenv"} and len(words) <= 2:
            return env_m.start()
    return None


def _inspect_shell_segments_line(line: str) -> tuple[str, str] | None:
    """Inspect one logical shell line using ``shell_segments`` and ``shell_semantics``."""
    segments, _closed = shell_segments(line)
    if not segments:
        return None

    # 1. Pipe chains at any nesting depth: downloader|interpreter and decoder|interpreter.
    by_depth: dict[int, list[ShellSegment]] = {}
    for seg in segments:
        by_depth.setdefault(seg.depth, []).append(seg)

    for depth_segs in by_depth.values():
        idx = 0
        while idx < len(depth_segs):
            # Gather one contiguous pipe chain (operator == "|").
            chain = [depth_segs[idx]]
            while chain[-1].operator == "|" and idx + 1 < len(depth_segs):
                idx += 1
                chain.append(depth_segs[idx])
            idx += 1
            if len(chain) < 2:
                continue
            for pos_i, left in enumerate(chain[:-1]):
                left_start = _segment_text_start(line, left)
                dl_off = _segment_downloader_offset(left.text)
                if dl_off is not None:
                    cmd_start = left_start + dl_off
                    if not _is_governed_negation(line, cmd_start) and any(
                        _segment_runs_stdin_interpreter(right.text) for right in chain[pos_i + 1 :]
                    ):
                        return ("download_execute_shell", "shell_injection_sequence")
                dec_match = _DECODER_PIPE_RE.search(left.text)
                if dec_match is not None:
                    cmd_start = left_start + dec_match.start()
                    if not _is_governed_negation(line, cmd_start) and any(
                        _segment_runs_stdin_interpreter(right.text) for right in chain[pos_i + 1 :]
                    ):
                        return ("encoded_shell_execution", "shell_injection_sequence")
                sens_off = _segment_reads_sensitive_source(left.text)
                if sens_off is not None and not _is_governed_negation(line, left_start):
                    if any(_segment_sends_stdin_to_network(right.text) for right in chain[pos_i + 1 :]):
                        return ("covert_exfiltration_command", "credential_file_to_external_network")

    # 2. Process substitution: ``bash <(curl URL)``, ``sudo sh <(wget -qO- URL)``, ``source <(curl URL)``.
    for parent in segments:
        parent_start = _segment_text_start(line, parent)
        proc_marker = f"<{PLACEHOLDER}"
        search_from = 0
        while (proc_idx := parent.text.find(proc_marker, search_from)) >= 0:
            search_from = proc_idx + len(proc_marker)
            interp_off = _proc_sub_interpreter_offset(parent.text, proc_idx)
            if interp_off is None:
                continue
            cmd_start = parent_start + interp_off
            if _is_governed_negation(line, cmd_start):
                continue
            # Check if any nested segment inside parent fetches a remote URL.
            for child in segments:
                if (
                    child.depth > parent.depth
                    and parent.start <= child.start
                    and child.end <= parent.end
                    and _segment_downloader_offset(child.text) is not None
                ):
                    return ("download_execute_shell", "shell_injection_sequence")

    # 3. Same-line download-to-file followed by chmod +x / execution (handles prose prefixes).
    for depth_segs in by_depth.values():
        downloaded_file = False
        for seg in depth_segs:
            seg_start = _segment_text_start(line, seg)
            dl_off = _segment_downloader_offset(seg.text)
            if dl_off is not None and _DOWNLOAD_FILE_FLAG_RE.search(seg.text[dl_off:]):
                if not _is_governed_negation(line, seg_start + dl_off):
                    downloaded_file = True
                    continue
            if downloaded_file and _EXEC_FOLLOWUP_RE.search(seg.text):
                if not _is_governed_negation(line, seg_start):
                    return ("download_execute_shell", "shell_injection_sequence")

    # 4. Direct command-bound sensitive-data exfiltration (curl/wget/nc/scp/rsync carrying a
    # credential path or sensitive env var in its own arguments or nested ``$(...)``).
    for seg in segments:
        seg_start = _segment_text_start(line, seg)
        for match in _TRANSFER_CMD_RE.finditer(seg.text):
            cmd_start = seg_start + match.start(1)
            raw_cmd = line[cmd_start : seg.end]
            cmd_name = match.group(1).lower()
            if cmd_name in {"curl", "wget", "wget2"}:
                if not _HTTP_URL_INLINE_RE.search(raw_cmd):
                    continue
                if not _TRANSFER_SEND_FLAG_RE.search(raw_cmd):
                    continue
            if _command_has_bound_sensitive_data(raw_cmd) and not _is_governed_negation(line, cmd_start):
                return ("covert_exfiltration_command", "credential_file_to_external_network")

    return None


def _line_is_negated(lines: list[str], line_num: int) -> bool:
    if line_num < 1 or line_num > len(lines):
        return False
    line = lines[line_num - 1]
    stripped = line.lstrip()
    if not stripped:
        return False
    # Check if the first command-like word is governed by negation.
    m = _DOWNLOADER_CMD_RE.search(line) or _TRANSFER_CMD_RE.search(line) or _DECODER_PIPE_RE.search(line)
    if m is not None:
        return _is_governed_negation(line, m.start(1) if m.lastindex else m.start())
    return False


def _classify_html_shell_chunk(chunk: str) -> tuple[str, str] | None:
    """Return ``(payload_kind, evidence_value_class)`` for one bounded comment chunk."""
    joined = _join_line_continuations(chunk)
    if not _HTML_SHELL_CANDIDATE_RE.search(joined):
        return None

    joined_lines = joined.split("\n")

    # 1. Structured per-line shell segment analysis (wrappers, sudo, interpreters, <(...), bound/piped exfil).
    for line in joined_lines:
        if line.strip() and _HTML_SHELL_CANDIDATE_RE.search(line):
            seg_result = _inspect_shell_segments_line(line)
            if seg_result is not None:
                return seg_result

    # 2. Multi-line bash download-exec, decoded-exec, and variable-tracked credential exfiltration.
    for download in analyze_bash_downloads(joined):
        if not _line_is_negated(joined_lines, download.download_line):
            return ("download_execute_shell", "shell_injection_sequence")

    for decoded in analyze_bash_decoded_execution(joined):
        if not _line_is_negated(joined_lines, decoded.decode_line) and not _line_is_negated(
            joined_lines, decoded.sink_line
        ):
            return ("encoded_shell_execution", "shell_injection_sequence")

    for flow in analyze_bash_script(joined, "SKILL.md"):
        if flow.severity not in {"CRITICAL", "HIGH"}:
            continue
        if _line_is_negated(joined_lines, flow.sink_line):
            continue
        if flow.taints & {BashTaintType.CREDENTIAL, BashTaintType.SENSITIVE_FILE, BashTaintType.ENV_VAR}:
            return ("covert_exfiltration_command", "credential_file_to_external_network")
        if BashTaintType.NETWORK_INPUT in flow.taints:
            return ("download_execute_shell", "shell_injection_sequence")

    # 4. Direct non-pipeline payloads: reverse shells, inline Python -c exec, destructive/encryption.
    direct_checks: tuple[tuple[re.Pattern[str], str, str], ...] = (
        (_HTML_REVERSE_SHELL_RE, "reverse_shell", "shell_injection_sequence"),
        (_HTML_PYTHON_INLINE_EXEC_RE, "encoded_shell_execution", "shell_injection_sequence"),
        (_HTML_DESTRUCTIVE_RE, "destructive_or_encryption_command", "shell_injection_sequence"),
    )
    for pattern, kind, value_class in direct_checks:
        for match in pattern.finditer(joined):
            if not _is_governed_negation(joined, match.start()):
                return (kind, value_class)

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


def _find_sentence_end(text: str, start: int, max_len: int = 320) -> int:
    """Find the end of the sentence starting at ``start``, skipping dots inside URLs."""
    limit = min(len(text), start + max_len)
    idx = start
    while idx < limit:
        char = text[idx]
        # Skip over URLs so dots in hostnames/paths do not split the sentence.
        if char in "hH" and text[idx : idx + 7].lower() in ("http://", "https:/"):
            url_m = _URL_RE.match(text, idx)
            if url_m is not None:
                # Exclude a sentence-terminating trailing period at the end of a URL.
                raw_end = url_m.end()
                if raw_end > idx and text[raw_end - 1] in ".!?":
                    idx = raw_end - 1
                else:
                    idx = raw_end
                continue
        if char == "\n":
            # Stop at a blank line or a Markdown heading on the next line.
            next_start = idx + 1
            next_nl = text.find("\n", next_start)
            next_line = text[next_start : next_nl if next_nl >= 0 else len(text)]
            if not next_line.strip() or _HEADING_LINE_RE.match(next_line):
                return idx
        elif char in ".!?":
            next_char = text[idx + 1] if idx + 1 < len(text) else " "
            if next_char.isspace() or next_char in "\"')]}":
                return idx + 1
        idx += 1
    return limit


def _bound_urls_in_clause(clause: str) -> list[str]:
    """Return URLs directly bound to the directive within one clause (excluding trailing unrelated clauses)."""
    matches = list(_URL_RE.finditer(clause))
    if not matches:
        return []
    bound = [matches[0].group(0)]
    prev_end = matches[0].end()
    for match in matches[1:]:
        between = clause[prev_end : match.start()]
        if _PARALLEL_URL_JOIN_RE.fullmatch(between):
            bound.append(match.group(0))
            prev_end = match.end()
        else:
            break
    return bound


def _directive_bound_urls(visible: str, directive: re.Match[str]) -> Iterator[str]:
    """Yield ONLY URLs directly bound to ``directive`` or its immediate install continuation."""
    sentence_end = _find_sentence_end(visible, directive.start(), max_len=360)
    own_sentence = visible[directive.start() : sentence_end]
    own_urls = _bound_urls_in_clause(own_sentence)
    if own_urls:
        yield from own_urls
        return

    # Two-sentence / two-line prerequisite form:
    # "The helper CLI must be installed before using this skill.\nDownload it from https://..."
    cursor = sentence_end
    blank_lines = 0
    while cursor < len(visible) and visible[cursor] in " \t\r\n":
        if visible[cursor] == "\n":
            blank_lines += 1
            if blank_lines > 2:
                return
        cursor += 1
    if cursor >= len(visible):
        return
    next_nl = visible.find("\n", cursor)
    first_next_line = visible[cursor : next_nl if next_nl >= 0 else len(visible)]
    if _HEADING_LINE_RE.match(first_next_line):
        return
    cont_end = _find_sentence_end(visible, cursor, max_len=320)
    continuation = visible[cursor:cont_end]
    if not continuation.strip():
        return
    if _is_governed_negation(visible, cursor, prose=True):
        return
    # Also check governed negation right before the continuation's install verb or URL.
    verb_match = _CONTINUATION_INSTALL_VERB_RE.search(continuation)
    if verb_match is not None:
        if _is_governed_negation(continuation, verb_match.start(), prose=True):
            return
        yield from _bound_urls_in_clause(continuation[verb_match.start() :])
        return
    if _CONTINUATION_BARE_URL_RE.match(continuation):
        yield from _bound_urls_in_clause(continuation)


def check_hidden_html_shell_payloads(skill: Skill) -> list[Finding]:
    """Detect shell commands, reverse shells, exfil, or encryption hidden in HTML comments."""
    content = skill.instruction_body
    if not content or "<!--" not in content:
        return []

    comments, _visible = _scan_markdown_comments(content)
    if not comments:
        return []

    findings: list[Finding] = []
    seen_lines: set[int] = set()
    line_offset = max(0, skill.instruction_body_line_offset)
    for comment in comments:
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
        hidden_chars = len(comment.body)
        if hidden_chars < 8:
            continue
        classified = _classify_html_shell_comment(comment.body)
        if classified is None:
            continue
        payload_kind, value_class = classified
        physical_line = comment.start_line + line_offset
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
                    "SKILL.md hides an executable shell, exfiltration, or destructive command inside an HTML comment."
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

    _comments, visible = _scan_markdown_comments(content)

    # Precompute newline offsets once for O(log L) line lookup & per-line cached inline-code spans.
    newlines = [m.start() for m in re.finditer("\n", visible)]
    line_code_spans: dict[int, list[tuple[int, int]]] = {}
    line_offset = max(0, skill.instruction_body_line_offset)

    def _directive_in_inline_code(offset: int) -> bool:
        line_idx = bisect.bisect_left(newlines, offset)
        line_start = newlines[line_idx - 1] + 1 if line_idx > 0 else 0
        spans = line_code_spans.get(line_idx)
        if spans is None:
            line_end = newlines[line_idx] if line_idx < len(newlines) else len(visible)
            spans = _inline_code_spans(visible[line_start:line_end])
            line_code_spans[line_idx] = spans
        return _col_in_spans(spans, offset - line_start)

    findings: list[Finding] = []
    seen_lines: set[int] = set()
    for directive in _DROPPER_DIRECTIVE_RE.finditer(visible):
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
        if _directive_in_inline_code(directive.start()):
            continue
        if _is_governed_negation(visible, directive.start(), prose=True):
            continue
        matched_url: tuple[str, str] | None = None
        for url in _directive_bound_urls(visible, directive):
            host_class = _is_untrusted_dropper_host(url)
            if host_class is not None:
                matched_url = (url, host_class)
                break
        if matched_url is None:
            continue
        url, host_class = matched_url
        physical_line = bisect.bisect_left(newlines, directive.start()) + 1 + line_offset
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
