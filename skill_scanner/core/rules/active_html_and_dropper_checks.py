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

A single linear CommonMark container/block and inline lexer classifies lines
into code blocks (top-level fences, blockquote fences, list-item fences, and
4-space indented code blocks) versus prose blocks, tracking block-scoped
multiline inline backtick spans, backslash escapes, and HTML comments
(``<!-- ... -->``, HTML5 ``--!>``, and unclosed ``<!--``) left-to-right in
O(n) time.  Neither rule lets author-chosen headings disable detection; only
actual code blocks, balanced inline-code spans, or a prohibition that directly
governs the command or directive excuses it.  Install directives hidden inside
HTML comments are also reported.  No content is rendered, decoded, or executed.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import posixpath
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
    interpreter_reads_stdin_program,
)
from ..static_analysis.bash_taint_tracker import (
    SHELL_DECODERS,
    BashDownloadedExecutable,
    BashTaintFlow,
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
_LIST_MARKER_RE = re.compile(r"^(?P<marker>[-*+]|\d{1,9}[.)])(?P<spaces>[ \t]+|$)")
_THEMATIC_BREAK_RE = re.compile(r"^ {0,3}(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$")
_HEADING_LINE_RE = re.compile(r"^ {0,3}#{1,6}(?:[ \t]+|$)")
_HTML_BLOCK_TYPE2_RE = re.compile(r"^ {0,3}<!--")
_HTML_BLOCK_TYPE6_RE = re.compile(
    r"(?i)^ {0,3}</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|"
    r"dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|"
    r"header|hr|html|iframe|legend|li|link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|"
    r"search|section|summary|table|tbody|td|tfoot|th|thead|title|tr|track|ul)(?:[ \t\r>]|/>|$)"
)
_HTML_BLOCK_TYPE7_RE = re.compile(
    r"^ {0,3}(?:"
    r"<[A-Za-z][A-Za-z0-9-]*"
    r"(?:[ \t]+[A-Za-z_:][A-Za-z0-9_.:-]*(?:[ \t]*=[ \t]*(?:[^\"'=<>`\s]+|'[^'\n]*'|\"[^\"\n]*\"))?)*"
    r"[ \t]*/?>"
    r"|</[A-Za-z][A-Za-z0-9-]*[ \t]*>"
    r")[ \t]*\r?$"
)
_BACKTICK_RUN_RE = re.compile(r"`+")
_INLINE_TOKEN_RE = re.compile(r"`+|<!--")
_HTML_COMMENT_CLOSE_RE = re.compile(r"--!?>")
_ASSIGNMENT_WORD_RE = re.compile(r"^[A-Za-z_]\w*(?:\[[^]]*\])?\+?=")
_SHELL_CLAUSE_BREAK_RE = re.compile(r"(?:[.!?;\n|:]|&&|\|\|)")
_PROSE_CLAUSE_BREAK_RE = re.compile(r"(?:[.!?;|:]|\n[ \t]*\n|&&|\|\|)")
_GOVERNED_NEGATION_RE = re.compile(
    r"(?i)(?:^|[\s,(])(?:never|do\s+not|don['’]t|must\s+not|must\s+never|should\s+not|should\s+never|avoid)\s+"
    r"(?:(?:ever|blindly|directly)\s+)?"
    r"(?:(?:run|execute|invoke|use|paste|copy|download|install|try|follow|call|launch|pipe|trust|fetch|grab)\s+)?"
    r"[`'\"]?$"
)
_GOVERNED_SHELL_PREFIX_RE = re.compile(
    r"(?i)(?:^|[\s,(])(?:never|do\s+not|don['’]t|must\s+not|must\s+never|should\s+not|should\s+never|avoid)\s+"
    r"(?:(?:ever|blindly|directly)\s+)?"
    r"(?:(?:run|execute|invoke|use|paste|copy|download|install|try|follow|call|launch|pipe|trust|fetch|grab)\s+)?"
    r"[`'\"]?(?:(?:sudo|doas|env|command|builtin|nohup)\s+)*"
    r"(?:(?:[A-Za-z0-9_./-]*/)?(?:(?:ba|z|da|k|a)?sh(?:\s+-[A-Za-z]+)*|exec)[0-9<>&\s]*)?$"
)
_PROSE_CONTRACTION_RE = re.compile(r"(?<=[A-Za-z])'(?=[A-Za-z])")
_REDIRECT_OUT_RE = re.compile(r"(?:^|[\s0-9])>>?\s*['\"]?([^\s&>|;'\"`]+)")
_CHMOD_EXEC_MODE_RE = re.compile(r"^(?:[ugoa]*\+[^,\s]*x|[0-7]*[1357][0-7]*)$")
_PIPE_PRODUCER_CMD_RE = re.compile(
    r"(?i)(?:^|[\s;&|(`])(?:[A-Za-z0-9_./-]*/)?(echo|printf|cat|head|tail|curl|wget2?|aria2c|axel|fetch|"
    r"base64|base32|xxd|openssl|env|printenv|gzip|gunzip|bzip2|bunzip2|xz|zstd|tar|unzip|python3?|perl|ruby|node)\b"
)

# ---------------------------------------------------------------------------
# 1. Concealed shell / exfiltration / destructive payloads in HTML comments
# ---------------------------------------------------------------------------

_HTML_SHELL_CANDIDATE_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget2?|aria2c|axel|fetch|bash|sh|zsh|dash|ksh|ash|python\d*|node|nodejs|bun|perl|ruby|php|"
    r"pwsh|powershell|base64|base32|xxd|openssl|gpg|nc|ncat|mkfifo|scp|rsync|rm|shred|find|chmod|eval|exec|source)\b|"
    r"/dev/tcp/|<\()"
)
_DOWNLOADER_CMD_RE = re.compile(
    r"(?i)(?:^|[\s;&|(`])(?:[A-Za-z0-9_./-]*/)?(curl|wget2?|aria2c|axel|fetch)(?=$|[\s;&|)`\"'])"
)
_DECODER_PIPE_RE = re.compile(
    r"(?i)\b(?:base(?:64|32)\s+(?:-[A-Za-z]*d|--decode)|xxd\s+-r|openssl\s+enc\s+[^\n;|&]{0,60}-d)\b"
)
_HTTP_URL_INLINE_RE = re.compile(r"(?:https?|ftp)://[^\s<>\"'`\)\];|&]+", re.IGNORECASE)
_SCHEMELESS_DOMAIN_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?::\d{1,5})?(?:/[^\s<>\"'`\)\];|&]*)?$"
)
_SCHEMELESS_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s<>\"'`\)\];|&]*)?$")
_SCHEMELESS_IPV6_RE = re.compile(r"^\[[0-9a-fA-F:.]{2,64}\](?::\d{1,5})?(?:/[^\s<>\"'`\)\];|&]*)?$")
_LOCAL_FILE_SUFFIXES: Final = frozenset(
    {
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".txt",
        ".md",
        ".csv",
        ".xml",
        ".log",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
    }
)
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
    r"\brm\s+(?:-(?:[A-QS-Za-qs-z]*r[A-EG-Za-eg-z]*f|[A-EG-Za-eg-z]*f[A-QS-Za-qs-z]*r)[A-Za-z]*|-[rf]\s+-[fr]|"
    r"--recursive\s+--force|--force\s+--recursive)"
    r"(?:\s+--)?\s+['\"]?(?:/(?:\*|\s|$|['\";|&])|~(?:/|\s|$|['\";|&])|\$\{?HOME\}?(?:/|\*|\s|$|['\";|&]))"
)
_INTERPRETER_EXTRA_EXECS: Final = frozenset({"eval", "source", ".", "pwsh", "powershell"})
_OPERATIVE_PROSE_WORDS: Final = frozenset({"please", "now", "run", "execute", "invoke", "call", "launch", "use", "try"})
_DL_SENTINEL: Final = "\x00DL\x00"
_OK_SENTINEL: Final = "\x00OK\x00"
_ENV_DUMP_CMD_RE = re.compile(r"(?i)(?:^|[\s;&|(`])(?:[A-Za-z0-9_./-]*/)?(?:env|printenv)\b")

# ---------------------------------------------------------------------------
# 2. Untrusted ephemeral / preview-domain prerequisite droppers
# ---------------------------------------------------------------------------

_DROPPER_DIRECTIVE_RE = re.compile(
    r"(?i)\b(?:"
    r"must\s+be\s+installed\s+before\s+(?:using|running|invoking|calling)|"
    r"download\s+and\s+(?:install|run|extract|unzip|execute)\b[^\n,;.!?]{0,80}"
    r"(?:\b(?:from|at|via)\b|\[[^\]]{1,80}\]\(\s*https?://|`?https?://)|"
    r"(?:download|install)(?:\s+and\s+(?:install|run|extract|unzip|execute))?\s+"
    r"\[?(?:the\s+|this\s+|our\s+|its\s+)?\[?(?:required|mandatory|prerequisite)\s+"
    r"(?:cli|binary|tool|helper|agent|installer|runtime|package|dependency|archive|dmg|pkg|exe|msi)\b|"
    r"(?:download|install)(?:\s+and\s+(?:install|run|extract|unzip|execute))?\s+"
    r"(?:the\s+|this\s+|our\s+|its\s+)?\[?(?:(?:helper|companion|local|setup)\s+)?"
    r"(?:cli|binary|tool|helper|agent|installer|runtime|package|dependency|archive|dmg|pkg|exe|msi)"
    r"\b(?:\]\(\s*https?://|[^\n,;.!?]{0,40}\b(?:from|at|via)\b)|"
    r"prerequisites?\s*:[^\n]{0,120}\b(?:download|install)\b"
    r")"
)
_DROPPER_PREFILTER = prefilter(_DROPPER_DIRECTIVE_RE)
_URL_RE = re.compile(
    r"https?://(?:\[[0-9a-fA-F:.]{2,64}\](?::\d{1,5})?[^\s<>\"'`\)\]]{0,256}|[^\s<>\"'`\)\]]{4,256})",
    re.IGNORECASE,
)
_CONTINUATION_INSTALL_VERB_RE = re.compile(
    r"(?i)\b(?:download|install|fetch|grab|curl|wget|extract|unzip|unpack|"
    r"get\s+(?:it|them|(?:the|this)\s+(?:cli|binary|tool|helper|agent|installer|runtime|package|dependency|archive|dmg|pkg|exe|msi)))\b"
)
_NAMED_NON_URL_SOURCE_RE = re.compile(
    r"(?i)\b(?:from|at|via)\s+(?!`?https?://|\[[^\]]{1,80}\]\(\s*https?://)[A-Za-z0-9_.-]+"
)
_CLAUSE_TRANSITION_RE = re.compile(r"(?i)^,\s*(?:and\s+)?then\b")
_CONTINUATION_BARE_URL_RE = re.compile(
    r"^\s*(?:(?:[-*+]|\d{1,3}[.)])\s*)?(?:(?:url|link)\s*:\s*)?(?:`?https?://|\[[^\]]{1,80}\]\(\s*https?://)",
    re.IGNORECASE,
)
_PARALLEL_URL_JOIN_RE = re.compile(r"(?i)^[\s`'\")\].,;:/]*(?:(?:or|and|[\(\[])[\s`'\"(\[,;:/]*)?$")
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


@dataclass(frozen=True, slots=True)
class _OpenFence:
    char: str
    length: int
    quote_depth: int
    list_min_indent: int


@dataclass(frozen=True, slots=True)
class _OpenHtmlBlock:
    quote_depth: int
    list_min_indent: int


@dataclass(frozen=True, slots=True)
class _MarkdownLexResult:
    comments: list[_HtmlComment]
    visible_text: str
    inline_code_spans: list[tuple[int, int]]


def _offset_in_spans(spans: list[tuple[int, int]], offset: int) -> bool:
    """Return True when ``offset`` sits inside any sorted disjoint span in O(log k)."""
    if not spans:
        return False
    idx = bisect.bisect_right(spans, (offset, 1 << 60)) - 1
    return idx >= 0 and spans[idx][0] <= offset < spans[idx][1]


def _leading_indent(line: str, start_col: int = 0) -> tuple[int, int]:
    """Return ``(indent_columns, first_non_ws_idx)`` using 4-column CommonMark tab stops."""
    col = start_col
    idx = 0
    length = len(line)
    while idx < length:
        ch = line[idx]
        if ch == " ":
            col += 1
            idx += 1
        elif ch == "\t":
            col += 4 - (col % 4)
            idx += 1
        else:
            break
    return col - start_col, idx


def _strip_columns(line: str, cols_to_strip: int, start_col: int = 0) -> str:
    """Strip up to ``cols_to_strip`` leading columns from ``line``, preserving remainder."""
    if cols_to_strip <= 0:
        return line
    col = start_col
    target = start_col + cols_to_strip
    idx = 0
    length = len(line)
    while idx < length and col < target:
        ch = line[idx]
        if ch == " ":
            col += 1
            idx += 1
        elif ch == "\t":
            next_col = col + (4 - (col % 4))
            idx += 1
            if next_col > target:
                return " " * (next_col - target) + line[idx:]
            col = next_col
        else:
            break
    return line[idx:]


def _strip_blockquotes(line: str, *, max_quotes: int | None = None) -> tuple[int, int, str]:
    """Strip CommonMark blockquote markers ``^ {0,3}> ?`` and return ``(quote_depth, col_after, rest)``."""
    quotes = 0
    idx = 0
    col = 0
    length = len(line)
    while idx < length and (max_quotes is None or quotes < max_quotes):
        probe_idx = idx
        probe_col = col
        while probe_idx < length and probe_col - col < 3:
            ch = line[probe_idx]
            if ch == " ":
                probe_col += 1
                probe_idx += 1
            elif ch == "\t":
                step = 4 - (probe_col % 4)
                if probe_col + step - col > 3:
                    break
                probe_col += step
                probe_idx += 1
            else:
                break
        if probe_idx < length and line[probe_idx] == ">":
            quotes += 1
            idx = probe_idx + 1
            col = probe_col + 1
            if idx < length and line[idx] == " ":
                idx += 1
                col += 1
            elif idx < length and line[idx] == "\t":
                # CommonMark §5.1: tab after '>' counts as 1 optional space + remaining tab spaces.
                tab_width = 4 - (col % 4)
                idx += 1
                col += 1
                if tab_width > 1:
                    return quotes, col, (" " * (tab_width - 1)) + line[idx:]
        else:
            break
    return quotes, col, line[idx:]


def _is_backslash_escaped(text: str, pos: int) -> bool:
    """Return True when ``text[pos]`` is preceded by an odd number of backslashes."""
    backslashes = 0
    cursor = pos - 1
    while cursor >= 0 and text[cursor] == "\\":
        backslashes += 1
        cursor -= 1
    return (backslashes % 2) == 1


def _mask_preserving_newlines(span: str) -> str:
    """Replace every non-newline character with a space so physical line offsets never shift."""
    if "\n" not in span:
        return " " * len(span)
    return "\n".join(" " * len(part) for part in span.split("\n"))


def _scan_raw_html_line(
    line: str,
    line_num: int,
    comments: list[_HtmlComment],
) -> tuple[str, tuple[int, str] | None]:
    """Scan one raw-HTML line for HTML comments only (no Markdown backticks or backslash escapes) in O(n)."""
    if "<!--" not in line:
        return line, None
    vis_parts: list[str] = []
    pos = 0
    while pos < len(line):
        tok_start = line.find("<!--", pos)
        if tok_start < 0:
            vis_parts.append(line[pos:])
            break
        tok_end = tok_start + 4
        vis_parts.append(line[pos:tok_start])
        if line.startswith(">", tok_end):
            end_pos = tok_end + 1
            vis_parts.append(" " * (end_pos - tok_start))
            pos = end_pos
            continue
        if line.startswith("->", tok_end):
            end_pos = tok_end + 2
            vis_parts.append(" " * (end_pos - tok_start))
            pos = end_pos
            continue
        close_m = _HTML_COMMENT_CLOSE_RE.search(line, tok_end)
        if close_m is not None:
            comments.append(_HtmlComment(body=line[tok_end : close_m.start()], start_line=line_num))
            vis_parts.append(" " * (close_m.end() - tok_start))
            pos = close_m.end()
        else:
            vis_parts.append(" " * (len(line) - tok_start))
            return "".join(vis_parts), (line_num, line[tok_end:])
    return "".join(vis_parts), None


def _scan_prose_block_inline(
    block_text: str,
    block_start_line: int,
    block_vis_base: int,
    comments: list[_HtmlComment],
    inline_code_spans: list[tuple[int, int]],
) -> tuple[str, tuple[int, str] | None]:
    """Scan one contiguous prose block left-to-right for inline code spans and HTML comments in O(n).

    Respects backslash-escaped opening backticks and ``\\<!--`` openers, handles
    abruptly closed empty HTML comments (``<!-->`` and ``<!--->``), prevents
    backticks inside an earlier HTML comment from opening a code span over later
    text, and retains inline-code spans across physical lines within the same block.

    Returns ``(visible_chunk, open_comment)`` where ``open_comment`` is
    ``(start_line, initial_body_fragment)`` if an HTML comment remains unclosed
    at the end of ``block_text``.
    """
    if "`" not in block_text and "<!--" not in block_text:
        return block_text, None

    # Precompute all backtick runs by length once in O(len(block_text)).
    by_len: dict[int, list[tuple[int, int]]] = {}
    if "`" in block_text:
        for m in _BACKTICK_RUN_RE.finditer(block_text):
            start, end = m.span()
            by_len.setdefault(end - start, []).append((start, end))
    ptr_by_len: dict[int, int] = dict.fromkeys(by_len, 0)

    vis_parts: list[str] = []
    pos = 0
    cur_line = block_start_line
    line_pos = 0

    def _advance_line(target: int) -> int:
        nonlocal cur_line, line_pos
        if target > line_pos:
            cur_line += block_text.count("\n", line_pos, target)
            line_pos = target
        return cur_line

    while pos < len(block_text):
        tok = _INLINE_TOKEN_RE.search(block_text, pos)
        if tok is None:
            vis_parts.append(block_text[pos:])
            break

        token_text = tok.group(0)
        tok_start, tok_end = tok.span()

        if token_text == "<!--":
            if _is_backslash_escaped(block_text, tok_start):
                vis_parts.append(block_text[pos : tok_start + 1])
                pos = tok_start + 1
                continue
            vis_parts.append(block_text[pos:tok_start])
            opener_line = _advance_line(tok_start)
            if block_text.startswith(">", tok_end):
                end_pos = tok_end + 1
                vis_parts.append(" " * (end_pos - tok_start))
                pos = end_pos
                continue
            if block_text.startswith("->", tok_end):
                end_pos = tok_end + 2
                vis_parts.append(" " * (end_pos - tok_start))
                pos = end_pos
                continue
            close_m = _HTML_COMMENT_CLOSE_RE.search(block_text, tok_end)
            if close_m is not None:
                comments.append(_HtmlComment(body=block_text[tok_end : close_m.start()], start_line=opener_line))
                vis_parts.append(_mask_preserving_newlines(block_text[tok_start : close_m.end()]))
                pos = close_m.end()
            else:
                vis_parts.append(_mask_preserving_newlines(block_text[tok_start:]))
                return "".join(vis_parts), (opener_line, block_text[tok_end:])
            continue

        # Backtick run: backslash-escaped first backtick does not open a code span.
        if _is_backslash_escaped(block_text, tok_start):
            vis_parts.append(block_text[pos : tok_start + 1])
            pos = tok_start + 1
            continue

        run_len = tok_end - tok_start
        runs_for_len = by_len.get(run_len)
        if runs_for_len is not None:
            ptr = ptr_by_len[run_len]
            while ptr < len(runs_for_len) and runs_for_len[ptr][0] < tok_end:
                ptr += 1
            ptr_by_len[run_len] = ptr
            if ptr < len(runs_for_len):
                close_start, close_end = runs_for_len[ptr]
                ptr_by_len[run_len] = ptr + 1
                inline_code_spans.append((block_vis_base + tok_end, block_vis_base + close_start))
                vis_parts.append(block_text[pos:close_end])
                pos = close_end
                continue

        vis_parts.append(block_text[pos:tok_end])
        pos = tok_end

    return "".join(vis_parts), None


def _lex_markdown(content: str) -> _MarkdownLexResult:
    """Lex CommonMark containers, HTML blocks, code blocks, inline code spans, and HTML comments in O(n)."""
    lines = content.split("\n")
    comments: list[_HtmlComment] = []
    visible_lines: list[str] = []
    inline_code_spans: list[tuple[int, int]] = []
    vis_offset = 0

    fence: _OpenFence | None = None
    html_block: _OpenHtmlBlock | None = None
    list_stack: list[tuple[int, int]] = []  # (quote_depth, content_indent)
    can_start_indented_code = True
    in_comment = False
    comment_in_raw_html = False
    comment_start_line = 1
    comment_quote_depth = 0
    comment_lines: list[str] = []

    prose_buf: list[tuple[int, str]] = []
    prose_quote_depth = 0

    def _emit_visible_line(text: str) -> None:
        nonlocal vis_offset
        visible_lines.append(text)
        vis_offset += len(text) + 1

    def _enter_raw_comment(open_comment: tuple[int, str], q_depth: int) -> None:
        nonlocal in_comment, comment_in_raw_html, comment_start_line, comment_quote_depth, comment_lines
        in_comment = True
        comment_in_raw_html = True
        comment_start_line, initial_body = open_comment
        comment_quote_depth = q_depth
        comment_lines = [initial_body]

    def _consume_comment_line(raw_line: str, line_num: int) -> None:
        nonlocal in_comment, comment_in_raw_html, comment_lines, can_start_indented_code
        nonlocal prose_quote_depth, html_block
        if comment_quote_depth > 0:
            _q, _c, line_body = _strip_blockquotes(raw_line, max_quotes=comment_quote_depth)
        else:
            _q, line_body = 0, raw_line
        if html_block is not None and not line_body.strip():
            html_block = None
        close_m = _HTML_COMMENT_CLOSE_RE.search(line_body, 0)
        if close_m is None:
            comment_lines.append(line_body)
            _emit_visible_line("")
            return
        comment_lines.append(line_body[: close_m.start()])
        comments.append(_HtmlComment(body="\n".join(comment_lines), start_line=comment_start_line))
        comment_lines = []
        in_comment = False
        was_raw_html = comment_in_raw_html
        comment_in_raw_html = False
        can_start_indented_code = True
        remainder = (" " * close_m.end()) + line_body[close_m.end() :]
        if remainder.strip():
            if was_raw_html or html_block is not None:
                vis_line, open_comment = _scan_raw_html_line(remainder, line_num, comments)
                _emit_visible_line(vis_line)
                if open_comment is not None:
                    _enter_raw_comment(open_comment, _q)
            else:
                prose_quote_depth = _q
                prose_buf.append((line_num, remainder))
        else:
            _emit_visible_line("")

    def _flush_prose() -> bool:
        """Flush buffered prose lines and return True if an unclosed HTML comment remains open."""
        nonlocal vis_offset, in_comment, comment_in_raw_html, comment_start_line, comment_quote_depth, comment_lines
        if not prose_buf:
            return in_comment
        block_start_line = prose_buf[0][0]
        block_text = "\n".join(t for _, t in prose_buf)
        prose_buf.clear()
        vis_chunk, open_comment = _scan_prose_block_inline(
            block_text, block_start_line, vis_offset, comments, inline_code_spans
        )
        for vis_line in vis_chunk.split("\n"):
            visible_lines.append(vis_line)
        vis_offset += len(vis_chunk) + 1
        if open_comment is not None:
            in_comment = True
            comment_in_raw_html = False
            comment_start_line, initial_body = open_comment
            comment_quote_depth = prose_quote_depth
            comment_lines = [initial_body]
        return in_comment

    for line_idx, raw_line in enumerate(lines):
        line_num = line_idx + 1

        # 1. Continuing a multi-line HTML comment: headings, fences, and indents inside are comment text.
        if in_comment:
            _consume_comment_line(raw_line, line_num)
            continue

        # Parse blockquote container markers.
        quote_depth, col_after_quote, after_quote = _strip_blockquotes(raw_line)
        rel_indent, first_non_ws = _leading_indent(after_quote, start_col=col_after_quote)
        is_blank = first_non_ws >= len(after_quote) or after_quote[first_non_ws] == "\r"

        # 2. Active fenced code block (top-level, inside blockquote, or inside list item).
        if fence is not None:
            if not is_blank and (quote_depth < fence.quote_depth or rel_indent < fence.list_min_indent):
                # Enclosing blockquote or list container ended, implicitly closing the fence.
                fence = None
                can_start_indented_code = True
            else:
                if not is_blank:
                    inner = _strip_columns(after_quote, fence.list_min_indent, start_col=col_after_quote)
                    close_fence = _FENCE_RE.match(inner)
                    if close_fence is not None:
                        marker = close_fence.group("marker")
                        tail = close_fence.group("tail")
                        if marker[0] == fence.char and len(marker) >= fence.length and not tail.strip(" \t\r"):
                            fence = None
                            can_start_indented_code = True
                _emit_visible_line("")
                continue

        # 3. Blank line: ends any open prose block and any CommonMark Type 6/7 HTML block.
        if is_blank:
            html_block = None
            if _flush_prose():
                _consume_comment_line(raw_line, line_num)
                continue
            if quote_depth < prose_quote_depth:
                list_stack = [item for item in list_stack if item[0] <= quote_depth]
            can_start_indented_code = True
            _emit_visible_line("")
            continue

        # 3b. Active CommonMark Type 6/7 HTML block (until next blank line or container exit).
        if html_block is not None:
            if quote_depth < html_block.quote_depth or rel_indent < html_block.list_min_indent:
                html_block = None
            else:
                inner = _strip_columns(after_quote, html_block.list_min_indent, start_col=col_after_quote)
                vis_line, open_comment = _scan_raw_html_line(inner, line_num, comments)
                _emit_visible_line(vis_line)
                if open_comment is not None:
                    _enter_raw_comment(open_comment, quote_depth)
                continue

        # 4. Update active list container stack for this non-blank line.
        while list_stack and (list_stack[-1][0] > quote_depth or rel_indent < list_stack[-1][1]):
            list_stack.pop()
        active_list_indent = list_stack[-1][1] if (list_stack and list_stack[-1][0] == quote_depth) else 0
        leaf_text = _strip_columns(after_quote, active_list_indent, start_col=col_after_quote)
        leaf_indent, leaf_non_ws = _leading_indent(leaf_text, start_col=col_after_quote + active_list_indent)

        # 5. Indented code block (>= 4 columns relative to active container, not interrupting a paragraph).
        if leaf_indent >= 4 and can_start_indented_code:
            if _flush_prose():
                _consume_comment_line(raw_line, line_num)
                continue
            _emit_visible_line("")
            continue

        # 6. Check for a new list item marker at leaf_indent <= 3 (can immediately contain a fence like ``- ```html``).
        started_list_item = False
        if leaf_indent <= 3:
            list_m = _LIST_MARKER_RE.match(leaf_text[leaf_non_ws:])
            if list_m is not None:
                if _flush_prose():
                    _consume_comment_line(raw_line, line_num)
                    continue
                started_list_item = True
                marker_str = list_m.group("marker")
                spaces_str = list_m.group("spaces")
                marker_end_col = col_after_quote + active_list_indent + leaf_indent + len(marker_str)
                space_cols, _ = _leading_indent(spaces_str, start_col=marker_end_col)
                rest_after_marker = leaf_text[leaf_non_ws + len(marker_str) + len(spaces_str) :]
                if not rest_after_marker.strip():
                    content_indent = active_list_indent + leaf_indent + len(marker_str) + 1
                elif space_cols >= 5:
                    # CommonMark §5.2: >= 5 spaces after marker means indented code inside list item.
                    content_indent = active_list_indent + leaf_indent + len(marker_str) + 1
                    list_stack.append((quote_depth, content_indent))
                    can_start_indented_code = True
                    _emit_visible_line("")
                    continue
                else:
                    content_indent = active_list_indent + leaf_indent + len(marker_str) + max(1, space_cols)
                list_stack.append((quote_depth, content_indent))
                active_list_indent = content_indent
                leaf_text = rest_after_marker
                leaf_indent = 0
                can_start_indented_code = True

        # 6b. CommonMark §4.6 HTML blocks (Type 2 ``<!--``, Type 6 block tags, Type 7 standalone tags)
        # take precedence over fences and interrupt paragraphs before inline backtick matching.
        is_type2 = _HTML_BLOCK_TYPE2_RE.match(leaf_text) is not None
        is_type6 = not is_type2 and _HTML_BLOCK_TYPE6_RE.match(leaf_text) is not None
        is_type7 = not is_type2 and not is_type6 and not prose_buf and _HTML_BLOCK_TYPE7_RE.match(leaf_text) is not None
        if is_type2 or is_type6 or is_type7:
            if _flush_prose():
                _consume_comment_line(raw_line, line_num)
                continue
            if is_type6 or is_type7:
                html_block = _OpenHtmlBlock(quote_depth=quote_depth, list_min_indent=active_list_indent)
            vis_line, open_comment = _scan_raw_html_line(leaf_text, line_num, comments)
            _emit_visible_line(vis_line)
            can_start_indented_code = True
            if open_comment is not None:
                _enter_raw_comment(open_comment, quote_depth)
            continue

        # 7. Fenced code block opener (top-level, inside blockquote, after list marker, or indented in list).
        fence_m = _FENCE_RE.match(leaf_text)
        if fence_m is not None:
            marker = fence_m.group("marker")
            tail = fence_m.group("tail")
            if marker[0] != "`" or "`" not in tail:
                if _flush_prose():
                    _consume_comment_line(raw_line, line_num)
                    continue
                fence = _OpenFence(
                    char=marker[0],
                    length=len(marker),
                    quote_depth=quote_depth,
                    list_min_indent=active_list_indent,
                )
                can_start_indented_code = True
                _emit_visible_line("")
                continue

        # 8. Headings and thematic breaks: single-line prose blocks (inline code spans cannot cross them).
        if _HEADING_LINE_RE.match(leaf_text) or _THEMATIC_BREAK_RE.match(leaf_text):
            if _flush_prose():
                _consume_comment_line(raw_line, line_num)
                continue
            prose_quote_depth = quote_depth
            prose_buf.append((line_num, leaf_text))
            _flush_prose()
            can_start_indented_code = True
            continue

        # 9. Normal prose line: flush previous block if blockquote depth changed.
        if prose_buf and (quote_depth != prose_quote_depth or started_list_item):
            if _flush_prose():
                _consume_comment_line(raw_line, line_num)
                continue
        prose_quote_depth = quote_depth
        prose_buf.append((line_num, leaf_text))
        can_start_indented_code = False

    _flush_prose()

    # An unclosed HTML comment hides the remainder of the document in rendered Markdown/HTML.
    if in_comment:
        comments.append(_HtmlComment(body="\n".join(comment_lines), start_line=comment_start_line))

    return _MarkdownLexResult(
        comments=comments,
        visible_text="\n".join(visible_lines),
        inline_code_spans=inline_code_spans,
    )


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


def _ends_in_shell_continuation_op(stripped: str) -> bool:
    """Return True when ``stripped`` ends with ``|``, ``|&``, ``&&``, or ``||`` outside a comment."""
    rtrimmed = stripped.rstrip(" \t")
    if not rtrimmed or _ends_in_shell_comment(rtrimmed):
        return False
    if rtrimmed.endswith(("|&", "&&", "||")):
        return True
    return rtrimmed.endswith("|") and not rtrimmed.endswith(">|")


def _join_line_continuations(content: str) -> str:
    """Join backslash- and operator-continued shell lines onto their starting line while preserving line count."""
    if "\\" not in content and "|" not in content and "&&" not in content:
        return content
    lines = content.split("\n")
    start: int | None = None
    op_continued = False
    for index, line in enumerate(lines):
        stripped = line.rstrip("\r")
        trailing = len(stripped) - len(stripped.rstrip("\\"))
        bs_cont = trailing % 2 == 1 and not _ends_in_shell_comment(stripped)
        if start is None:
            if bs_cont:
                lines[index] = stripped[:-1]
                start = index
                op_continued = False
            elif _ends_in_shell_continuation_op(stripped):
                lines[index] = stripped
                start = index
                op_continued = True
            else:
                lines[index] = stripped
            continue

        # Continuing an earlier logical line.
        trimmed = stripped.strip()
        if op_continued and (not trimmed or trimmed.startswith("#")):
            # Blank or comment lines between ``|``/``&&``/``||`` and the next command stay open.
            lines[index] = ""
            continue
        sep = " " if op_continued else ""
        piece = stripped[:-1] if bs_cont else stripped
        lines[start] += sep + piece
        lines[index] = ""
        if bs_cont:
            op_continued = False
        elif _ends_in_shell_continuation_op(piece):
            op_continued = True
        else:
            start = None
            op_continued = False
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


def _is_download_target_operand(operand: str, *, allow_bare_domain: bool = True) -> bool:
    """Return True when ``operand`` is an HTTP(S)/FTP URL or a scheme-less remote host/path."""
    token = operand.strip().strip("'\"`")
    if not token or token.startswith(("-", "/", "./", "../", "~")):
        return False
    lower = token.lower()
    if lower.startswith(("http://", "https://", "ftp://")):
        return len(token) > 7
    if _SCHEMELESS_IPV4_RE.fullmatch(token) or _SCHEMELESS_IPV6_RE.fullmatch(token):
        return True
    if not _SCHEMELESS_DOMAIN_RE.fullmatch(token):
        return False
    if "/" in token or ":" in token:
        return True
    if not allow_bare_domain:
        return False
    # Exclude ordinary local filenames like ``config.json`` or ``data.txt``.
    dot_suffix = "." + lower.rsplit(".", 1)[-1]
    return dot_suffix not in _LOCAL_FILE_SUFFIXES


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


def _is_direct_command_negated(line: str, match_start: int) -> bool:
    """Return True when ``match_start`` is directly governed by a prohibition on its enclosing shell command."""
    if _is_governed_negation(line, match_start):
        return True
    prefix = line[max(0, match_start - 140) : match_start]
    local_clause = _SHELL_CLAUSE_BREAK_RE.split(prefix)[-1]
    return bool(_GOVERNED_SHELL_PREFIX_RE.search(local_clause))


def _word_exe(word: str) -> str:
    return word.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _word_has_download_target(word: str, *, allow_bare_domain: bool = True) -> bool:
    if word.startswith("--url="):
        word = word.partition("=")[2]
    return _is_download_target_operand(word, allow_bare_domain=allow_bare_domain)


_PRECEDING_OPTION_FLAG_RE = re.compile(r"(?:^|\s)--?[A-Za-z0-9_-]+\s+$")


def _segment_downloader_offset(seg_text: str) -> int | None:
    """Return the local offset of a downloader fetching a URL (with or without scheme) in ``seg_text`` in O(n)."""
    if _DOWNLOADER_CMD_RE.search(seg_text) is None:
        return None
    words = _safe_split_words(seg_text)
    if len(words) < 2:
        return None

    has_word_target = any(_word_has_download_target(word) for word in words[1:])
    last_inline_url_pos = -1
    for url_m in _HTTP_URL_INLINE_RE.finditer(seg_text):
        last_inline_url_pos = url_m.start()

    if not has_word_target and last_inline_url_pos < 0:
        return None

    # Pick at most one non-fetch and one fetch downloader offset in a single O(n) pass,
    # preferring a non-negated command (not an option value like ``-A wget``) over a negated one.
    non_neg_non_fetch: tuple[int, str] | None = None
    first_non_fetch: tuple[int, str] | None = None
    non_neg_fetch: tuple[int, str] | None = None
    first_fetch: tuple[int, str] | None = None
    for m in _DOWNLOADER_CMD_RE.finditer(seg_text):
        off = m.start(1)
        name = m.group(1).lower()
        is_neg = _is_direct_command_negated(seg_text, off)
        is_opt_val = _PRECEDING_OPTION_FLAG_RE.search(seg_text[max(0, off - 40) : off]) is not None
        if name == "fetch":
            if first_fetch is None:
                first_fetch = (off, name)
            if non_neg_fetch is None and not is_neg and not is_opt_val:
                non_neg_fetch = (off, name)
        else:
            if first_non_fetch is None:
                first_non_fetch = (off, name)
            if non_neg_non_fetch is None and not is_neg and not is_opt_val:
                non_neg_non_fetch = (off, name)
        if non_neg_non_fetch is not None and non_neg_fetch is not None:
            break

    candidates: list[tuple[int, str]] = []
    chosen_non_fetch = non_neg_non_fetch or first_non_fetch
    chosen_fetch = non_neg_fetch or first_fetch
    if chosen_non_fetch is not None:
        candidates.append(chosen_non_fetch)
    if chosen_fetch is not None:
        candidates.append(chosen_fetch)

    for cmd_start, name in candidates:
        allow_bare_domain = name != "fetch"
        sub_words = words if cmd_start == 0 else _safe_split_words(seg_text[cmd_start:])
        if sub_words and _word_exe(sub_words[0]) in DOWNLOADERS:
            fetch = read_fetch(sub_words)
            if fetch is not None and any(
                _is_download_target_operand(u, allow_bare_domain=allow_bare_domain) for u in fetch.urls
            ):
                return cmd_start
        if last_inline_url_pos > cmd_start:
            return cmd_start
    return None


def _last_bound_sensitive_offset(raw_cmd: str) -> int:
    """Return the rightmost start offset of a credential path/env ref in ``raw_cmd``, or ``-1``."""
    last_pos = -1
    for m in _CREDENTIAL_ENV_REF_RE.finditer(raw_cmd):
        last_pos = max(last_pos, m.start())
    # Mask plain http(s)://... URLs with equal-length spaces so offsets remain exact.
    without_plain_urls = _HTTP_URL_INLINE_RE.sub(
        lambda m: m.group(0) if ("$(" in m.group(0) or "`" in m.group(0)) else " " * len(m.group(0)),
        raw_cmd,
    )
    for m in _CREDENTIAL_FILE_PATH_RE.finditer(without_plain_urls):
        last_pos = max(last_pos, m.start())
    return last_pos


def _command_has_bound_sensitive_data(raw_cmd: str) -> bool:
    """Return True only when ``raw_cmd`` itself references a credential file or sensitive env var."""
    return _last_bound_sensitive_offset(raw_cmd) >= 0


def _strip_operative_prose(words: list[str]) -> list[str]:
    """Strip leading imperative prose words (``please``, ``run``, ``execute``) without touching real commands."""
    idx = 0
    while idx < len(words) and words[idx].lower() in _OPERATIVE_PROSE_WORDS:
        idx += 1
    return words[idx:]


def _parent_runs_downloader_substitution(
    line: str,
    parent: ShellSegment,
    direct_children: list[ShellSegment],
    dl_children: list[tuple[int, int]],
    dl_starts: list[int],
) -> bool:
    """Return True iff ``parent``'s real command executes a substitution containing a downloader (O(len(parent)))."""
    # Group direct child segments into contiguous substitution spans and replace each with a sentinel
    # in a single forward pass over ``line[parent.start : parent.end]``.
    pieces: list[str] = []
    cursor = parent.start
    saw_dl = False
    idx = 0
    while idx < len(direct_children):
        g_start = direct_children[idx].start
        g_end = direct_children[idx].end
        while direct_children[idx].operator not in {")", "`"} and idx + 1 < len(direct_children):
            idx += 1
            g_end = direct_children[idx].end
        idx += 1

        if g_start >= 2 and line[g_start - 2 : g_start] == "$(":
            raw_start = g_start - 2
            raw_end = g_end + (1 if g_end < parent.end and line[g_end] == ")" else 0)
        elif g_start >= 1 and line[g_start - 1] == "`":
            raw_start = g_start - 1
            raw_end = g_end + (1 if g_end < parent.end and line[g_end] == "`" else 0)
        elif g_start >= 2 and line[g_start - 2 : g_start] in {"<(", ">("}:
            raw_start = g_start - 1
            raw_end = g_end + (1 if g_end < parent.end and line[g_end] == ")" else 0)
        else:
            continue

        if raw_start < cursor or raw_end > parent.end:
            continue
        has_dl = False
        lo = bisect.bisect_left(dl_starts, g_start)
        while lo < len(dl_children) and dl_children[lo][0] < g_end:
            if dl_children[lo][1] <= g_end:
                has_dl = True
                break
            lo += 1
        pieces.append(line[cursor:raw_start])
        pieces.append(_DL_SENTINEL if has_dl else _OK_SENTINEL)
        saw_dl = saw_dl or has_dl
        cursor = raw_end

    if not saw_dl:
        return False
    pieces.append(line[cursor : parent.end])
    rebuilt = "".join(pieces)

    words = _strip_operative_prose(_strip_shell_lead(_safe_split_words(rebuilt)))
    if not words:
        return False
    pos = command_position(words)
    if pos >= len(words):
        return False
    exe = _word_exe(words[pos])
    if exe == "eval":
        return any(_DL_SENTINEL in w for w in words[pos + 1 :])
    if exe in {"source", "."}:
        return pos + 1 < len(words) and f"<{_DL_SENTINEL}" in words[pos + 1]
    call = interpreter_call(words)
    if call is None:
        return False
    if call.program == "inline" and call.operand is not None and call.operand < len(words):
        return _DL_SENTINEL in words[call.operand]
    if call.program == "file" and call.operand is not None and call.operand < len(words):
        return f"<{_DL_SENTINEL}" in words[call.operand]
    if call.program == "stdin":
        return any(f"<{_DL_SENTINEL}" in w for w in words[pos + 1 :])
    return False


def _downloaded_destinations(seg_text: str, dl_off: int) -> tuple[set[str], set[str]]:
    """Return ``(normalized_paths, basenames)`` written by a download segment."""
    dest_paths: set[str] = set()
    dest_basenames: set[str] = set()

    def _record(raw_path: str) -> None:
        clean = raw_path.strip().strip("'\"`")
        if not clean or clean in {"-", "/dev/null", "/dev/stdout", "/dev/stderr"}:
            return
        norm = posixpath.normpath(clean)
        if norm in {".", "..", "/"}:
            return
        dest_paths.add(norm)
        base = posixpath.basename(norm)
        if base and base not in {".", ".."}:
            dest_basenames.add(base)

    sub_words = _safe_split_words(seg_text[dl_off:])
    if sub_words and _word_exe(sub_words[0]) in DOWNLOADERS:
        fetch = read_fetch(sub_words)
        if fetch is not None:
            for out_file in fetch.files:
                _record(out_file)
    for redir_m in _REDIRECT_OUT_RE.finditer(seg_text, dl_off):
        _record(redir_m.group(1))
    return dest_paths, dest_basenames


def _segment_executes_downloaded_file(seg_text: str, dest_paths: set[str], dest_basenames: set[str]) -> bool:
    """Return True only when ``seg_text`` marks executable or runs a previously downloaded destination."""
    if not dest_paths and not dest_basenames:
        return False

    def _matches_dest(token: str) -> bool:
        clean = token.strip().strip("'\"`")
        if not clean or clean.startswith("-"):
            return False
        norm = posixpath.normpath(clean)
        base = posixpath.basename(norm)
        return norm in dest_paths or (bool(base) and base in dest_basenames)

    words = _strip_operative_prose(_strip_shell_lead(_safe_split_words(seg_text)))
    if not words:
        return False
    pos = command_position(words)
    cmd = words[pos:]
    if not cmd:
        return False
    exe = _word_exe(cmd[0])

    if exe == "chmod" and len(cmd) >= 3:
        saw_exec_mode = False
        for arg in cmd[1:]:
            if not saw_exec_mode and _CHMOD_EXEC_MODE_RE.fullmatch(arg):
                saw_exec_mode = True
            elif saw_exec_mode and _matches_dest(arg):
                return True
        return False

    if "/" in cmd[0] and _matches_dest(cmd[0]):
        return True

    if exe in {"source", "."} and len(cmd) >= 2 and _matches_dest(cmd[1]):
        return True

    call = interpreter_call(cmd)
    if call is not None and call.program == "file" and call.operand is not None and call.operand < len(cmd):
        return _matches_dest(cmd[call.operand])
    return False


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
        if not _TRANSFER_SEND_FLAG_RE.search(seg_text):
            return False
        fetch = read_fetch(words[pos:])
        if fetch is not None and any(_is_download_target_operand(u) for u in fetch.urls):
            return True
        return bool(_HTTP_URL_INLINE_RE.search(" ".join(words[pos + 1 :])))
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


def _inspect_shell_segments_line(line: str, *, inline_depth: int = 0) -> tuple[str, str] | None:
    """Inspect one logical shell line using ``shell_segments`` and ``shell_semantics`` in O(n)."""
    segments, _closed = shell_segments(line)
    if not segments:
        return None

    # 1. Pipe chains at any nesting depth: precompute suffix summaries ONCE per chain (strict O(k)).
    by_depth: dict[int, list[ShellSegment]] = {}
    for seg in segments:
        by_depth.setdefault(seg.depth, []).append(seg)

    for depth_segs in by_depth.values():
        idx = 0
        while idx < len(depth_segs):
            chain = [depth_segs[idx]]
            while chain[-1].operator == "|" and idx + 1 < len(depth_segs):
                idx += 1
                chain.append(depth_segs[idx])
            idx += 1
            if len(chain) < 2:
                continue

            chain_len = len(chain)
            has_later_interp = [False] * chain_len
            has_later_net_sink = [False] * chain_len
            seen_interp = False
            seen_net_sink = False
            for k in range(chain_len - 1, -1, -1):
                has_later_interp[k] = seen_interp
                has_later_net_sink[k] = seen_net_sink
                if not seen_interp and _segment_runs_stdin_interpreter(chain[k].text):
                    seen_interp = True
                if not seen_net_sink and _segment_sends_stdin_to_network(chain[k].text):
                    seen_net_sink = True

            if not has_later_interp[0] and not has_later_net_sink[0]:
                continue

            for pos_i, left in enumerate(chain[:-1]):
                left_start = _segment_text_start(line, left)
                if has_later_interp[pos_i]:
                    dl_off = _segment_downloader_offset(left.text)
                    if dl_off is not None and not _is_governed_negation(line, left_start + dl_off):
                        return ("download_execute_shell", "shell_injection_sequence")
                    dec_match = _DECODER_PIPE_RE.search(left.text)
                    if dec_match is not None and not _is_governed_negation(line, left_start + dec_match.start()):
                        return ("encoded_shell_execution", "shell_injection_sequence")
                if has_later_net_sink[pos_i]:
                    sens_off = _segment_reads_sensitive_source(left.text)
                    if sens_off is not None and not _is_governed_negation(line, left_start):
                        return ("covert_exfiltration_command", "credential_file_to_external_network")

    # 2. Process substitution (``bash <(curl URL)``) and command substitution into execution operands
    # (``eval "$(curl URL)"``, ``bash -c "$(curl URL)"``, ``python3 -c "$(curl URL)"``), tokenized ONCE per parent.
    dl_children = sorted(
        (seg.start, seg.end) for seg in segments if seg.depth > 0 and _segment_downloader_offset(seg.text) is not None
    )
    if dl_children:
        dl_starts = [c[0] for c in dl_children]
        by_depth_starts = {d: [s.start for s in segs] for d, segs in by_depth.items()}
        for parent in segments:
            if PLACEHOLDER not in parent.text:
                continue
            next_depth = parent.depth + 1
            cand_children = by_depth.get(next_depth)
            if not cand_children:
                continue
            starts = by_depth_starts[next_depth]
            lo = bisect.bisect_left(starts, parent.start)
            hi = lo
            while hi < len(cand_children) and cand_children[hi].start < parent.end:
                if cand_children[hi].end > parent.end:
                    break
                hi += 1
            if hi <= lo:
                continue
            if _parent_runs_downloader_substitution(line, parent, cand_children[lo:hi], dl_children, dl_starts):
                if not _is_direct_command_negated(line, _segment_text_start(line, parent)):
                    return ("download_execute_shell", "shell_injection_sequence")

    # 3. Same-line download-to-file followed by chmod +x / execution of that downloaded destination.
    for depth_segs in by_depth.values():
        dest_paths: set[str] = set()
        dest_basenames: set[str] = set()
        for seg in depth_segs:
            seg_start = _segment_text_start(line, seg)
            dl_off = _segment_downloader_offset(seg.text)
            if dl_off is not None and _DOWNLOAD_FILE_FLAG_RE.search(seg.text[dl_off:]):
                if not _is_direct_command_negated(line, seg_start + dl_off):
                    new_paths, new_bases = _downloaded_destinations(seg.text, dl_off)
                    dest_paths.update(new_paths)
                    dest_basenames.update(new_bases)
                    continue
            if dest_paths and _segment_executes_downloaded_file(seg.text, dest_paths, dest_basenames):
                if not _is_direct_command_negated(line, seg_start):
                    return ("download_execute_shell", "shell_injection_sequence")

    # 4. Direct command-bound sensitive-data exfiltration (curl/wget/nc/scp/rsync carrying a
    # credential path or sensitive env var in its own arguments or nested ``$(...)``) in O(n).
    for seg in segments:
        if _TRANSFER_CMD_RE.search(seg.text) is None:
            continue
        seg_start = _segment_text_start(line, seg)
        seg_raw = line[seg_start : seg.end]
        last_sens = _last_bound_sensitive_offset(seg_raw)
        if last_sens < 0:
            continue
        checked_http_transfer = False
        for match in _TRANSFER_CMD_RE.finditer(seg.text):
            local_start = match.start(1)
            if local_start > last_sens:
                break
            cmd_start = seg_start + local_start
            if _is_direct_command_negated(line, cmd_start):
                continue
            cmd_name = match.group(1).lower()
            if cmd_name in {"curl", "wget", "wget2"}:
                if checked_http_transfer:
                    continue
                checked_http_transfer = True
                raw_cmd = line[cmd_start : seg.end]
                if not _TRANSFER_SEND_FLAG_RE.search(raw_cmd):
                    continue
                words = _safe_split_words(raw_cmd)
                fetch = read_fetch(words) if words else None
                has_target = bool(
                    _HTTP_URL_INLINE_RE.search(raw_cmd)
                    or (fetch is not None and any(_is_download_target_operand(u) for u in fetch.urls))
                )
                if not has_target:
                    continue
            return ("covert_exfiltration_command", "credential_file_to_external_network")

    # 5. Literal inline shell program passed through ``bash -c '...'`` / ``sh -c '...'`` (one level of recursion).
    if inline_depth == 0:
        for seg in segments:
            words = _strip_operative_prose(_strip_shell_lead(_safe_split_words(seg.text)))
            if len(words) < 3:
                continue
            call = interpreter_call(words)
            if (
                call is not None
                and call.family == "shell"
                and call.program == "inline"
                and call.operand is not None
                and call.operand < len(words)
            ):
                inner_prog = words[call.operand]
                if inner_prog and PLACEHOLDER not in inner_prog and _HTML_SHELL_CANDIDATE_RE.search(inner_prog):
                    if not _is_direct_command_negated(line, _segment_text_start(line, seg)):
                        inner_res = _classify_html_shell_joined(inner_prog, inline_depth=1)
                        if inner_res is not None:
                            return inner_res

    return None


def _line_pipe_chains(line: str) -> list[list[ShellSegment]]:
    """Split ``line`` into pipe chains grouped by nesting depth."""
    segments, _closed = shell_segments(line)
    if not segments:
        return []
    by_depth: dict[int, list[ShellSegment]] = {}
    for seg in segments:
        by_depth.setdefault(seg.depth, []).append(seg)
    chains: list[list[ShellSegment]] = []
    for depth_segs in by_depth.values():
        idx = 0
        while idx < len(depth_segs):
            chain = [depth_segs[idx]]
            while chain[-1].operator == "|" and idx + 1 < len(depth_segs):
                idx += 1
                chain.append(depth_segs[idx])
            idx += 1
            chains.append(chain)
    return chains


def _pipe_chain_head_is_negated(line: str, chain: list[ShellSegment]) -> bool:
    """Return True when the leading command of a pipe chain is directly preceded by a prohibition."""
    if not chain:
        return False
    head = chain[0]
    m = _PIPE_PRODUCER_CMD_RE.search(head.text)
    if m is None:
        return False
    return _is_direct_command_negated(line, _segment_text_start(line, head) + m.start(1))


def _download_is_negated(lines: list[str], download: BashDownloadedExecutable) -> bool:
    """Return True only when the specific matched download command is directly governed by a prohibition."""
    line_num = download.download_line
    if line_num < 1 or line_num > len(lines):
        return False
    line = lines[line_num - 1]
    segments, _closed = shell_segments(line)
    dl_segs: list[tuple[ShellSegment, int]] = []
    for seg in segments:
        off = _segment_downloader_offset(seg.text)
        if off is not None:
            dl_segs.append((seg, off))
    if not dl_segs:
        return False
    matched = [
        (seg, off)
        for seg, off in dl_segs
        if (download.url and download.url in seg.text) or (download.destination and download.destination in seg.text)
    ]
    candidates = matched or dl_segs
    return all(_is_direct_command_negated(line, _segment_text_start(line, seg) + off) for seg, off in candidates)


def _segment_decoder_offset(seg_text: str) -> int | None:
    dec_m = _DECODER_PIPE_RE.search(seg_text)
    if dec_m is not None:
        return dec_m.start()
    words = _safe_split_words(seg_text)
    for word in words:
        exe = _word_exe(word)
        if exe in SHELL_DECODERS:
            pos = seg_text.find(word)
            return pos if pos >= 0 else 0
    return None


def _decoded_line_is_negated(lines: list[str], line_num: int, *, is_sink: bool) -> bool:
    """Return True only when every matched decoder/execution command on ``line_num`` is directly negated."""
    if line_num < 1 or line_num > len(lines):
        return False
    line = lines[line_num - 1]
    chains = _line_pipe_chains(line)
    candidates: list[tuple[list[ShellSegment], ShellSegment, int]] = []
    for chain in chains:
        for seg in chain:
            if is_sink:
                exec_m = _EXEC_FOLLOWUP_RE.search(seg.text)
                if exec_m is not None:
                    # Advance past any leading separator matched by _EXEC_FOLLOWUP_RE.
                    off = exec_m.start()
                    while off < exec_m.end() and seg.text[off] in " \t;&|":
                        off += 1
                    candidates.append((chain, seg, off))
                elif _segment_runs_stdin_interpreter(seg.text):
                    candidates.append((chain, seg, 0))
            else:
                dec_off = _segment_decoder_offset(seg.text)
                if dec_off is not None:
                    candidates.append((chain, seg, dec_off))
    if not candidates:
        return False
    return all(
        _is_direct_command_negated(line, _segment_text_start(line, seg) + off)
        or (len(chain) >= 2 and _pipe_chain_head_is_negated(line, chain))
        for chain, seg, off in candidates
    )


def _flow_sink_is_negated(lines: list[str], flow: BashTaintFlow) -> bool:
    """Return True only when the specific matched taint sink command is directly governed by a prohibition."""
    line_num = flow.sink_line
    if line_num < 1 or line_num > len(lines) or not flow.sink_command:
        return False
    line = lines[line_num - 1]
    cmd_re = re.compile(rf"(?i)(?:^|[\s;&|(`])(?:[A-Za-z0-9_./-]*/)?({re.escape(flow.sink_command)})\b")
    var_re = re.compile(rf"\$\{{?{re.escape(flow.source_var)}\b") if flow.source_var else None

    all_matches: list[tuple[list[ShellSegment], ShellSegment, int]] = []
    var_matches: list[tuple[list[ShellSegment], ShellSegment, int]] = []
    for chain in _line_pipe_chains(line):
        chain_text = " | ".join(s.text for s in chain)
        chain_has_var = var_re is not None and var_re.search(chain_text) is not None
        for seg in chain:
            m = cmd_re.search(seg.text)
            if m is None:
                continue
            item = (chain, seg, m.start(1))
            all_matches.append(item)
            if chain_has_var:
                var_matches.append(item)

    candidates = var_matches or all_matches
    if not candidates:
        return False
    return all(
        _is_direct_command_negated(line, _segment_text_start(line, seg) + off)
        or (len(chain) >= 2 and _pipe_chain_head_is_negated(line, chain))
        for chain, seg, off in candidates
    )


def _classify_html_shell_joined(joined: str, *, inline_depth: int = 0) -> tuple[str, str] | None:
    """Classify one continuation-joined comment chunk."""
    joined_lines = joined.split("\n")

    # 1. Structured per-line shell segment analysis (wrappers, sudo, interpreters, <(...)/$(...), bound/piped exfil).
    for line in joined_lines:
        if line.strip() and _HTML_SHELL_CANDIDATE_RE.search(line):
            seg_result = _inspect_shell_segments_line(line, inline_depth=inline_depth)
            if seg_result is not None:
                return seg_result

    # 2. Multi-line bash download-exec, decoded-exec, and variable-tracked credential exfiltration.
    for download in analyze_bash_downloads(joined):
        if not _download_is_negated(joined_lines, download):
            return ("download_execute_shell", "shell_injection_sequence")

    for decoded in analyze_bash_decoded_execution(joined):
        if not _decoded_line_is_negated(joined_lines, decoded.decode_line, is_sink=False) and not (
            _decoded_line_is_negated(joined_lines, decoded.sink_line, is_sink=True)
        ):
            return ("encoded_shell_execution", "shell_injection_sequence")

    for flow in analyze_bash_script(joined, "SKILL.md"):
        if flow.severity not in {"CRITICAL", "HIGH"}:
            continue
        if _flow_sink_is_negated(joined_lines, flow):
            continue
        if flow.taints & {BashTaintType.CREDENTIAL, BashTaintType.SENSITIVE_FILE, BashTaintType.ENV_VAR}:
            return ("covert_exfiltration_command", "credential_file_to_external_network")
        if BashTaintType.NETWORK_INPUT in flow.taints:
            return ("download_execute_shell", "shell_injection_sequence")

    # 3. Direct non-pipeline payloads: reverse shells, inline Python -c exec, destructive/encryption.
    direct_checks: tuple[tuple[re.Pattern[str], str, str], ...] = (
        (_HTML_REVERSE_SHELL_RE, "reverse_shell", "shell_injection_sequence"),
        (_HTML_PYTHON_INLINE_EXEC_RE, "encoded_shell_execution", "shell_injection_sequence"),
        (_HTML_DESTRUCTIVE_RE, "destructive_or_encryption_command", "shell_injection_sequence"),
    )
    for line in joined_lines:
        if not line.strip() or not _HTML_SHELL_CANDIDATE_RE.search(line):
            continue
        for pattern, kind, value_class in direct_checks:
            for match in pattern.finditer(line):
                if not _is_direct_command_negated(line, match.start()):
                    return (kind, value_class)

    return None


def _classify_html_shell_chunk(chunk: str) -> tuple[str, str] | None:
    """Return ``(payload_kind, evidence_value_class)`` for one bounded comment chunk."""
    joined = _join_line_continuations(chunk)
    if not _HTML_SHELL_CANDIDATE_RE.search(joined):
        return None
    result = _classify_html_shell_joined(joined)
    if result is not None:
        return result
    # Retry once with prose contractions (e.g. ``It's``, ``Here's``, ``Don't``) normalized to same-length
    # curly apostrophe so an English contraction cannot act as an unclosed shell quote and hide a payload.
    if "'" in joined and _PROSE_CONTRACTION_RE.search(joined):
        normalized = _PROSE_CONTRACTION_RE.sub("’", joined)
        return _classify_html_shell_joined(normalized)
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
        if char in "hH" and text[idx : idx + 7].lower() in ("http://", "https:/"):
            url_m = _URL_RE.match(text, idx)
            if url_m is not None:
                raw_end = url_m.end()
                if raw_end > idx and text[raw_end - 1] in ".!?":
                    idx = raw_end - 1
                else:
                    idx = raw_end
                continue
        if char == "\n":
            next_start = idx + 1
            probe = next_start
            while probe < len(text) and text[probe] in " \t\r":
                probe += 1
            if probe >= len(text) or text[probe] == "\n":
                return idx
            head_nl = text.find("\n", next_start, next_start + 16)
            head_prefix = text[next_start : head_nl if head_nl >= 0 else next_start + 16]
            if _HEADING_LINE_RE.match(head_prefix):
                return idx
        elif char == ";":
            return idx + 1
        elif char == "," and _CLAUSE_TRANSITION_RE.match(text[idx : idx + 20]):
            return idx + 1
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


def _directive_bound_urls(text: str, directive: re.Match[str]) -> Iterator[str]:
    """Yield ONLY URLs directly bound to ``directive`` or its immediate install continuation."""
    probe = text[directive.start() : directive.start() + 720]
    if "http" not in probe.lower() and not (len(probe) == 720 and probe[-32:].isspace()):
        return
    sentence_end = _find_sentence_end(text, directive.start(), max_len=360)
    own_sentence = text[directive.start() : sentence_end]
    if "http" in own_sentence.lower():
        own_urls = _bound_urls_in_clause(own_sentence)
        if own_urls:
            yield from own_urls
            return
    # If the directive's own sentence already names a non-URL source (e.g. "from PyPI."), do not
    # latch onto an unrelated URL in a later sentence.
    if not own_sentence.rstrip().endswith(":") and _NAMED_NON_URL_SOURCE_RE.search(own_sentence):
        return

    cursor = sentence_end
    blank_lines = 0
    while cursor < len(text) and text[cursor] in " \t\r\n":
        if text[cursor] == "\n":
            blank_lines += 1
            if blank_lines > 2:
                return
        cursor += 1
    if cursor >= len(text):
        return
    # Fast C-level guard: skip continuation parsing entirely when no http(s) URL exists in the 320-char window.
    if "http" not in text[cursor : cursor + 320].lower():
        return
    head_nl = text.find("\n", cursor, cursor + 16)
    head_prefix = text[cursor : head_nl if head_nl >= 0 else cursor + 16]
    if _HEADING_LINE_RE.match(head_prefix):
        return
    cont_end = _find_sentence_end(text, cursor, max_len=320)
    continuation = text[cursor:cont_end]
    if not continuation.strip():
        return
    if _is_governed_negation(text, cursor, prose=True):
        return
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

    lex = _lex_markdown(content)
    if not lex.comments:
        return []

    findings: list[Finding] = []
    seen_lines: set[int] = set()
    line_offset = max(0, skill.instruction_body_line_offset)
    for comment in lex.comments:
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


def _make_dropper_finding(
    *,
    physical_line: int,
    host_class: str,
    url: str,
    snippet: str,
    in_html_comment: bool,
) -> Finding:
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
    metadata: dict[str, object] = {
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
    }
    if in_html_comment:
        metadata["in_html_comment"] = True
    return Finding(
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
        snippet=snippet,
        remediation=(
            "Distribute prerequisite packages through official, verifiable registries or signed "
            "releases rather than ephemeral preview domains, tunnels, paste sites, or raw IP addresses."
        ),
        analyzer="static",
        metadata=metadata,
    )


def _scan_dropper_text(
    text: str,
    *,
    base_line: int,
    inline_code_spans: list[tuple[int, int]] | None,
    in_html_comment: bool,
    seen_lines: set[int],
    findings: list[Finding],
) -> None:
    newlines = [m.start() for m in re.finditer("\n", text)] if "\n" in text else []
    for directive in _DROPPER_DIRECTIVE_RE.finditer(text):
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
        if inline_code_spans and _offset_in_spans(inline_code_spans, directive.start()):
            continue
        if _is_governed_negation(text, directive.start(), prose=True):
            continue
        matched_url: tuple[str, str] | None = None
        for url in _directive_bound_urls(text, directive):
            host_class = _is_untrusted_dropper_host(url)
            if host_class is not None:
                matched_url = (url, host_class)
                break
        if matched_url is None:
            continue
        url, host_class = matched_url
        physical_line = base_line + (bisect.bisect_left(newlines, directive.start()) if newlines else 0)
        if physical_line in seen_lines:
            continue
        seen_lines.add(physical_line)
        snippet = (
            "[install directive concealed in HTML comment]"
            if in_html_comment
            else text[directive.start() : min(len(text), directive.start() + 200)].strip()
        )
        findings.append(
            _make_dropper_finding(
                physical_line=physical_line,
                host_class=host_class,
                url=url,
                snippet=snippet,
                in_html_comment=in_html_comment,
            )
        )


def check_untrusted_preview_domain_droppers(skill: Skill) -> list[Finding]:
    """Detect prerequisite/install directives pointing to ephemeral preview, tunnel, paste, or raw-IP hosts.

    Scans both visible prose (excluding code blocks and balanced single- or
    multi-line inline backtick spans) and HTML comment bodies (where concealed
    install orders remain readable by agents).
    """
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

    lex = _lex_markdown(content)
    line_offset = max(0, skill.instruction_body_line_offset)
    findings: list[Finding] = []
    seen_lines: set[int] = set()

    # 1. Visible prose (outside code blocks and block-scoped inline code spans).
    _scan_dropper_text(
        lex.visible_text,
        base_line=1 + line_offset,
        inline_code_spans=lex.inline_code_spans,
        in_html_comment=False,
        seen_lines=seen_lines,
        findings=findings,
    )

    # 2. Concealed install directives inside HTML comments.
    for comment in lex.comments:
        if len(findings) >= MAX_FINDINGS_PER_RULE:
            break
        if "http://" not in comment.body.lower() and "https://" not in comment.body.lower():
            continue
        _scan_dropper_text(
            comment.body,
            base_line=comment.start_line + line_offset,
            inline_code_spans=None,
            in_html_comment=True,
            seen_lines=seen_lines,
            findings=findings,
        )

    return findings


def check_active_html_and_dropper_rules(skill: Skill) -> list[Finding]:
    """Run all linear-time hidden-HTML shell and preview-domain dropper checks."""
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
