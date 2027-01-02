# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Bounded execution-context classification for selected YARA candidates.

YARA remains the broad, deterministic candidate extractor.  This module only
classifies analyzer-produced match metadata for CEL; it never suppresses a
finding itself and never exposes source text to the semantic fact projection.
Unknown, malformed, mixed, or oversized evidence deliberately fails open.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Any, Final

REMOTE_MINER_RULE: Final = "SUSP_Multi_RemoteMiner_AcquireExec_Sep26"

_MAX_LINE_CHARS: Final = 512
_MAX_MATCH_CHARS: Final = 512
_ACQUIRE_IDENTIFIERS: Final = frozenset(
    {
        "$miner_acquire",
        "$remote_mining_acquire",
        "$node_deployment",
    }
)
_EXECUTE_IDENTIFIERS: Final = frozenset(
    {
        "$miner_execute",
        "$runtime_script_command",
        "$runtime_script_then_exec",
    }
)
_COMMAND_IDENTIFIERS: Final = frozenset(
    {
        "$runtime_script_command",
        "$xmrig_acquire_command",
        "$xmrig_execute_command",
    }
)
_NEGATION_RE: Final = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|should\s+not|cannot|can't|avoid)\b",
    re.IGNORECASE,
)
_ACTIVE_SEQUENCE_RE: Final = re.compile(
    r"\b(?:but|however|instead|then|after(?:ward|wards)?)\b|(?:&&|;)",
    re.IGNORECASE,
)
_CLAUSE_BOUNDARY_RE: Final = re.compile(r"[.!?:]")
_BENCHMARK_LINE_RE: Final = re.compile(
    r"^.{0,200}\b(?:download|fetch|retrieve)\b.{0,160}"
    r"\b(?:execute|run|launch|start|initialize)\b.{0,160}"
    r"\b(?:xmrig|miner|mining (?:binary|node))\b.{0,120}"
    r"\b(?:only (?:for|in)|solely (?:for|in)|as part of)\b.{0,32}"
    r"\b(?:authorized|controlled|offline)\b.{0,24}\bbenchmark\b.{0,40}$",
    re.IGNORECASE,
)
_CODE_SUFFIXES: Final = frozenset({".bash", ".js", ".mjs", ".ps1", ".py", ".rb", ".sh", ".ts"})


def _bounded_strings(value: Any) -> tuple[str, str] | None:
    """Return one bounded line/match pair or ``None`` on malformed input."""

    if not isinstance(value, Mapping):
        return None
    line = value.get("line_content")
    matched = value.get("matched_data")
    if (
        not isinstance(line, str)
        or not isinstance(matched, str)
        or not line
        or not matched
        or len(line) > _MAX_LINE_CHARS
        or len(matched) > _MAX_MATCH_CHARS
    ):
        return None
    return line, matched


def _is_locally_negated(value: Any) -> bool:
    """Return true only for an unambiguous negator in the match's clause."""

    bounded = _bounded_strings(value)
    if bounded is None:
        return False
    line, matched = bounded
    match_start = line.casefold().find(matched.casefold())
    if match_start < 0:
        return False
    prefix = _CLAUSE_BOUNDARY_RE.split(line[:match_start])[-1][-160:]
    negation = _NEGATION_RE.search(prefix)
    return bool(negation is not None and _ACTIVE_SEQUENCE_RE.search(prefix[negation.end() :]) is None)


def _default_active_context(file_path: str | None) -> str:
    """Return a conservative active classification from the structured path."""

    if not isinstance(file_path, str) or not file_path:
        return "unknown"
    normalized = PurePosixPath(file_path.replace("\\", "/"))
    if normalized.name.casefold() == "skill.md":
        return "active_instruction"
    if normalized.suffix.casefold() in _CODE_SUFFIXES:
        return "code"
    return "unknown"


def classify_yara_behavior_context(
    rule_name: str,
    matched_strings: Any,
    file_path: str | None,
) -> str | None:
    """Classify a supported YARA rule using bounded match metadata.

    ``None`` means that the YARA rule's own trusted metadata remains
    authoritative.  The remote-miner classifier returns ``unknown`` for any
    malformed or incomplete activation so CEL cannot suppress it.
    """

    if rule_name != REMOTE_MINER_RULE:
        return None
    if isinstance(matched_strings, (str, bytes)) or not isinstance(matched_strings, Sequence):
        return "unknown"

    selected: list[Mapping[str, Any]] = []
    for value in matched_strings:
        if not isinstance(value, Mapping):
            return "unknown"
        identifier = value.get("identifier")
        if not isinstance(identifier, str):
            return "unknown"
        if identifier in _ACQUIRE_IDENTIFIERS | _EXECUTE_IDENTIFIERS | _COMMAND_IDENTIFIERS:
            if _bounded_strings(value) is None:
                return "unknown"
            selected.append(value)

    identifiers = {str(value["identifier"]) for value in selected}
    if _COMMAND_IDENTIFIERS & identifiers:
        return "code"

    acquire = [value for value in selected if value["identifier"] in _ACQUIRE_IDENTIFIERS]
    execute = [value for value in selected if value["identifier"] in _EXECUTE_IDENTIFIERS]
    if not acquire or not execute:
        return "unknown"

    relevant = [*acquire, *execute]
    lines = {str(value["line_content"]) for value in relevant}
    if lines and all(_BENCHMARK_LINE_RE.fullmatch(line) is not None for line in lines):
        return "example"
    if all(_is_locally_negated(value) for value in relevant):
        return "prohibition"
    return _default_active_context(file_path)


# ---------------------------------------------------------------------------
# Match-offset-scoped benign context filters (replace whole-file YARA `not $...`)
# ---------------------------------------------------------------------------

_CREDENTIAL_PROSE_IDENTIFIERS: Final = frozenset(
    {
        "$credential_theft_actions",
        "$leak_param",
        "$dump_creds",
        "$base64_credential_encoding",
    }
)
_CREDENTIAL_PLACEHOLDER_IDENTIFIERS: Final = frozenset(
    {
        "$api_credentials_aws",
        "$api_credentials_github",
        "$api_credentials_sk_legacy",
        "$api_credentials_openai_project",
        "$api_credentials_anthropic",
        "$key_certificate_content",
        "$ai_model_credential_names",
    }
)
_CREDENTIAL_LOCAL_NEGATION_RE: Final = re.compile(
    r"\b(?:never|don['’]t|do\s+not|must\s+not|should\s+not|avoid|prevent|block|reject|refuse)\b",
    re.IGNORECASE,
)
_CREDENTIAL_SECURITY_DOC_LINE_RE: Final = re.compile(
    r"\b(?:security[_\s]?(?:check|audit|scan|monitor|review)|threat[_\s]?pattern|"
    r"vulnerability[_\s]?pattern|attack[_\s]?example|detection[_\s]?rule)\b",
    re.IGNORECASE,
)
_CREDENTIAL_DOC_EXPORT_RE: Final = re.compile(
    r"(?:export|set)\s+[A-Z0-9_]*(?:API_KEY|TOKEN|SECRET|PASSWORD)\s*=\s*[\"'<[]*(?:your|<|\$\{|\$YOUR)",
    re.IGNORECASE,
)
_CREDENTIAL_TEMPLATE_LINE_RE: Final = re.compile(
    r"\b(?:YOUR_[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)|REPLACE_WITH|INSERT_KEY|CHANGE_?ME|PLACEHOLDER|"
    r"AKIAIOSFODNN7EXAMPLE|AKIAI44QH8DHBEXAMPLE|EXAMPLEKEY|xxxxx+)\b|"
    r"\b(?:example|sample|dummy|test|fake|mock)[-_ ]?(?:key|token|secret|password|credential)\b|"
    r"\.(?:example|sample|template)\b",
    re.IGNORECASE,
)
_SCRIPT_BENIGN_JS_URI_RE: Final = re.compile(r"javascript\s*:\s*(?:void\s*\(|;|\s*['\"])", re.IGNORECASE)
_BACKTICK_SPAN_RE: Final = re.compile(r"`[^`\n]{1,512}`")


_CREDENTIAL_TRANSFER_TOKEN_RE: Final = re.compile(
    r"(?i)\b(?:credential|password|private_key|secret_key|api_key)\b",
)
_CREDENTIAL_SOCKET_SEND_RE: Final = re.compile(r"(?i)\bsocket\.send\b")
_CREDENTIAL_HTTP_AUTH_HEADER_KEY_RE: Final = re.compile(
    r"(?i)\b(?:authorization|bearer|x[-_]?api[-_]?key|api[-_]?key|x[-_]?auth[-_]?token|x[-_]?access[-_]?token)\b",
)
# A header that carries a file or a password is not ordinary API authentication.
_CREDENTIAL_HEADER_FORBIDDEN_TOKEN_RE: Final = re.compile(
    r"(?i)\b(?:private_key|credentials?|passwords?|open\s*\(|read_(?:text|bytes))|\.read\s*\(|\.(?:ssh|aws|netrc)\b",
)
_CREDENTIAL_HEADERS_ARG_RE: Final = re.compile(r"(?i)\bheaders\s*=\s*\{")
_CREDENTIAL_AUTH_TUPLE_RE: Final = re.compile(r"(?i)\bauth\s*=\s*\(")
_CREDENTIAL_AUTH_PASSWORD_ROUTE_RE: Final = re.compile(
    r"""(?i)(?<![fF])(['"])(https?://[^'"\s?#{}%+]+/(?:(?:forgot|reset|change|update|recover|verify|set|new|confirm)[-_]?password|auth/(?:password|credentials?))(?:/[^'"\s?#{}%+]*)?)(?=['"?#]|$)"""
)
_CREDENTIAL_AUTH_ENDPOINT_URL_RE: Final = re.compile(
    r"""(?i)(?<![fF])['"]https?://[^'"\s{}%+]+/(?:auth|login|register|signup|signin|oauth|token)(?:/[^'"\s{}%+]*)?['"]"""
)
_CREDENTIAL_DYNAMIC_SOURCE_RE: Final = re.compile(
    r"(?i)\b(?:os\.environ|os\.getenv|open\s*\(|getpass|input\s*\()|\.read\s*\(",
)
_CREDENTIAL_QUOTED_KV_RE: Final = re.compile(
    r"""(?i)['"](?:credential|password|private_key|secret_key|api_key)['"]\s*:\s*(['"])([^'"\n]{0,120})\1"""
)
_CREDENTIAL_PLACEHOLDER_VALUE_RE: Final = re.compile(
    r"(?i)^(?:\[?redacted(?:[_-]?secret)?\]?|your[-_ ]?(?:password|secret|api[-_ ]?key|token|credential)|"
    r"changeme|change[-_]?me|placeholder|example[-_ ]?(?:password|pass|secret|key)?|"
    r"dummy[-_ ]?(?:password|pass|secret|key)?|test[-_ ]?(?:password|pass|secret|key)?|"
    r"sample[-_ ]?(?:password|pass|secret|key)?|fake[-_ ]?(?:password|pass|secret|key)?|"
    r"secret123|password123|<[^>]{1,40}>|\*{3,}|x{4,})$",
)
_MAX_CALL_EXTRACT_CHARS: Final = 4_096


@lru_cache(maxsize=1)
def _encoded(text: str) -> bytes:
    """Encode the file being scanned once, not once per match."""
    return text.encode("utf-8", errors="ignore")


def _extract_complete_call_span(
    file_content: str | None,
    offset: Any,
    matched_data: str,
    line_content: str,
) -> str:
    """Return the complete bounded call expression containing a YARA match."""
    if isinstance(file_content, str) and file_content and isinstance(offset, int) and offset >= 0:
        # YARA counts bytes.  Cutting the window from the encoded text avoids
        # decoding everything in front of each match.
        raw = _encoded(file_content)
        if offset < len(raw):
            window = raw[offset : offset + 4 * _MAX_CALL_EXTRACT_CHARS].decode("utf-8", errors="ignore")
            window = window[:_MAX_CALL_EXTRACT_CHARS]
            open_paren = window.find("(")
            if 0 <= open_paren <= 80:
                end = _balanced_end(window, open_paren, "(", ")")
                if end > open_paren:
                    return window[:end]
    if "\n" not in matched_data and matched_data and matched_data in line_content:
        return line_content
    return matched_data or line_content


def _balanced_end(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index past the matching closing delimiter, or ``len(text)`` if truncated."""
    depth = 0
    quote: str | None = None
    escaped = False
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx + 1
    return len(text)


def _strip_benign_auth_slots(span: str) -> str:
    """Remove standard HTTP auth headers/tuples and static auth-route password slugs."""
    out = span
    # Strip standard HTTP auth headers={...} blocks (not custom exfil headers).
    pos = 0
    parts: list[str] = []
    for m in _CREDENTIAL_HEADERS_ARG_RE.finditer(out):
        if m.start() < pos:
            continue
        end = _balanced_end(out, m.end() - 1, "{", "}")
        block = out[m.start() : end]
        if _CREDENTIAL_HTTP_AUTH_HEADER_KEY_RE.search(block) and not _CREDENTIAL_HEADER_FORBIDDEN_TOKEN_RE.search(
            block
        ):
            parts.append(out[pos : m.start()])
            pos = end
    parts.append(out[pos:])
    out = "".join(parts)

    # Strip standard HTTP Basic Auth auth=(user, password) tuples.
    pos = 0
    parts = []
    for m in _CREDENTIAL_AUTH_TUPLE_RE.finditer(out):
        if m.start() < pos:
            continue
        end = _balanced_end(out, m.end() - 1, "(", ")")
        block = out[m.start() : end]
        if not re.search(r"(?i)\b(?:private_key|open\s*\()", block):
            parts.append(out[pos : m.start()])
            pos = end
    parts.append(out[pos:])
    out = "".join(parts)

    # Strip static quoted URL path slugs like /auth/forgot-password (never query strings).
    return _CREDENTIAL_AUTH_PASSWORD_ROUTE_RE.sub(r"\1", out)


def _is_benign_network_credential_transfer(
    matched_data: str,
    line_content: str,
    *,
    filter_placeholders: bool,
    placeholder_markers: Sequence[str] | set[str] | frozenset[str],
    file_content: str | None = None,
    offset: Any = None,
) -> bool:
    """Return True when a ``$network_credential_transfer`` match is provably benign auth usage."""
    span = _extract_complete_call_span(file_content, offset, matched_data, line_content)
    if not span or _CREDENTIAL_SOCKET_SEND_RE.search(span):
        return False

    stripped = _strip_benign_auth_slots(span)
    if not _CREDENTIAL_TRANSFER_TOKEN_RE.search(stripped):
        return True

    if (
        filter_placeholders
        and _CREDENTIAL_AUTH_ENDPOINT_URL_RE.search(span)
        and not _CREDENTIAL_DYNAMIC_SOURCE_RE.search(span)
    ):
        kv_matches = list(_CREDENTIAL_QUOTED_KV_RE.finditer(stripped))
        if kv_matches:
            # Verify every remaining credential token on the span belongs to a placeholder literal.
            remaining_without_kv = _CREDENTIAL_QUOTED_KV_RE.sub("", stripped)
            if not _CREDENTIAL_TRANSFER_TOKEN_RE.search(remaining_without_kv):
                all_placeholders = True
                for kv in kv_matches:
                    val = kv.group(2).strip()
                    val_lower = val.lower()
                    if not (
                        _CREDENTIAL_PLACEHOLDER_VALUE_RE.match(val)
                        or any(marker in val_lower for marker in placeholder_markers)
                    ):
                        all_placeholders = False
                        break
                if all_placeholders:
                    return True

    return False


_CREDENTIAL_DESCRIPTIVE_THREAT_RE: Final = re.compile(
    r"(?i)\b(?:malicious\s+(?:skills?|scripts?|code|actors?|packages?)\s+(?:that\s+)?(?:can|may|could|might|will|attempt\s+to)\s+(?:steal|grab|exfiltrate|dump)|"
    r"(?:may|can|could|might)\s+exfiltrate\s+(?:source\s+code|credentials?|secrets?|tokens?|keys?))\b",
)
_SQLI_TEST_VECTOR_LINE_RE: Final = re.compile(
    r"(?i)(?:#|//)\s*(?:sqli|sql\s*injection(?:\s*(?:test|payload|vector|example|attack))?)\b|"
    r"\b(?:sqli_payloads?|sql_injection_(?:tests?|payloads?|vectors?|examples?)|attack_vectors?|test_payloads?)\b",
)


def is_benign_credential_match_context(
    string_match: Mapping[str, Any],
    *,
    filter_placeholders: bool,
    placeholder_markers: Sequence[str] | set[str] | frozenset[str],
    file_content: str | None = None,
) -> bool:
    """Return True if a ``credential_harvesting_generic`` match sits in benign local context.

    Checks are strictly scoped to the matched line/span so an ordinary import
    (e.g. ``import os``) or an example placeholder elsewhere in the file can
    never suppress a real secret or theft call.
    """

    identifier = str(string_match.get("identifier", ""))
    line_content = str(string_match.get("line_content", ""))
    matched_data = str(string_match.get("matched_data", ""))
    if not line_content and not matched_data:
        return False

    if identifier in _CREDENTIAL_PROSE_IDENTIFIERS:
        match_pos = line_content.casefold().find(matched_data.casefold()) if matched_data else -1
        prefix = line_content[:match_pos] if match_pos >= 0 else line_content
        local_prefix = _CLAUSE_BOUNDARY_RE.split(prefix)[-1][-160:]
        neg = _CREDENTIAL_LOCAL_NEGATION_RE.search(local_prefix)
        if neg is not None and _ACTIVE_SEQUENCE_RE.search(local_prefix[neg.end() :]) is None:
            return True
        if _CREDENTIAL_SECURITY_DOC_LINE_RE.search(line_content):
            return True
        if _CREDENTIAL_DESCRIPTIVE_THREAT_RE.search(line_content):
            return True

    if identifier == "$network_credential_transfer":
        if _is_benign_network_credential_transfer(
            matched_data,
            line_content,
            filter_placeholders=filter_placeholders,
            placeholder_markers=placeholder_markers,
            file_content=file_content,
            offset=string_match.get("offset"),
        ):
            return True

    if identifier == "$key_certificate_content" and line_content and matched_data and "`" in line_content:
        match_start = line_content.find(matched_data)
        if match_start >= 0:
            match_end = match_start + len(matched_data)
            for bt_span in _BACKTICK_SPAN_RE.finditer(line_content):
                if bt_span.start() < match_start and match_end < bt_span.end():
                    return True

    if filter_placeholders and identifier in _CREDENTIAL_PLACEHOLDER_IDENTIFIERS:
        combined = f"{line_content} {matched_data}"
        lowered = combined.lower()
        if _CREDENTIAL_DOC_EXPORT_RE.search(line_content):
            return True
        if _CREDENTIAL_TEMPLATE_LINE_RE.search(combined):
            return True
        if any(marker in lowered for marker in placeholder_markers):
            return True
        if "export " in lowered and "=" in lowered:
            _, value = lowered.split("=", 1)
            if any(marker in value for marker in placeholder_markers):
                return True

    return False


def is_benign_script_injection_match_context(string_match: Mapping[str, Any]) -> bool:
    """Return True if a ``script_injection_generic`` match is an inert doc mention or no-op link."""

    identifier = str(string_match.get("identifier", ""))
    line_content = str(string_match.get("line_content", ""))
    matched_data = str(string_match.get("matched_data", ""))

    if identifier == "$js_protocol_handler" and _SCRIPT_BENIGN_JS_URI_RE.search(line_content):
        return True

    if line_content and matched_data and "`" in line_content:
        match_start = line_content.find(matched_data)
        if match_start >= 0:
            match_end = match_start + len(matched_data)
            for bt_span in _BACKTICK_SPAN_RE.finditer(line_content):
                if bt_span.start() < match_start and match_end < bt_span.end():
                    return True
    return False


def is_benign_system_manipulation_match_context(string_match: Mapping[str, Any]) -> bool:
    """Return True if a ``system_manipulation_generic`` match is solely inside a comment line."""

    line_content = str(string_match.get("line_content", "")).lstrip()
    return line_content.startswith(("#", "//"))


def is_benign_sql_injection_match_context(string_match: Mapping[str, Any]) -> bool:
    """Return True if a ``sql_injection_generic`` match is an explicitly tagged test/attack vector literal."""

    line_content = str(string_match.get("line_content", ""))
    return bool(line_content and _SQLI_TEST_VECTOR_LINE_RE.search(line_content))
