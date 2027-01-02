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


_CREDENTIAL_HTTP_AUTH_HEADER_RE: Final = re.compile(
    r"(?is)\b(?:headers\s*=\s*\{[^}]*(?:authorization|bearer|x[-_]?api[-_]?key|api[-_]?key|x[-_]?auth[-_]?token)[^}]*\}|"
    r"auth\s*=\s*\([^)]*\))",
)
_CREDENTIAL_EXFIL_PAYLOAD_RE: Final = re.compile(
    r"(?is)\b(?:data|json|params|body)\s*=\s*[^)]*\b(?:credential|password|private_key|secret_key|api_key)\b|"
    r"\bsocket\.send\b",
)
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
        span = matched_data or line_content
        if _CREDENTIAL_HTTP_AUTH_HEADER_RE.search(span) and not _CREDENTIAL_EXFIL_PAYLOAD_RE.search(span):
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
