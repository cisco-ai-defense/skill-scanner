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

"""Bounded JavaScript/TypeScript source-to-sink analysis.

The extractor is intentionally smaller than a JavaScript runtime or a general
type checker.  It follows exact lexical values through declarations, simple
assignments, member access, reviewed value-preserving calls, and reviewed
security APIs.  It never imports modules, resolves package dependencies, or
executes source.  Unsupported syntax produces no invented provenance; lexical
and resource-limit failures return an incomplete, empty result so existing
primitive detectors remain the fail-open coverage.

A second pass looks only for decoded or unpacked values that run as code. It also
follows them through named ES exports and relative imports of scanned files.

Callback/event provenance for ``node:http(s)``, XMLHttpRequest, and WebSocket,
other module-to-module dataflow, and dynamic computed request shapes remain explicit
gaps. They require richer control-flow and callback binding; this extractor
does not approximate them through co-occurrence.
"""

from __future__ import annotations

import posixpath
import re
from bisect import bisect_left
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Literal, TypeVar
from urllib.parse import urlsplit

from ..shell_semantics import interpreter_call, interpreter_family
from .javascript_tokens import JavascriptLineLiterals, JavascriptToken, tokenize_javascript
from .url_classifier import classify_url

MAX_JAVASCRIPT_DATAFLOW_BYTES = 512 * 1024
_MAX_PACKED_VM_FILE_BYTES = 1024 * 1024
MAX_JAVASCRIPT_DATAFLOW_TOKENS = 16_384
MAX_JAVASCRIPT_DATAFLOW_DEPTH = 64
MAX_JAVASCRIPT_DATAFLOW_SCOPES = 1_024
MAX_JAVASCRIPT_DATAFLOW_BINDINGS = 1_024
MAX_JAVASCRIPT_DATAFLOW_CALLS = 4_096
MAX_JAVASCRIPT_DATAFLOW_HOPS = 8
MAX_JAVASCRIPT_DATAFLOW_FACTS = 256
MAX_JAVASCRIPT_DATAFLOW_FLOWS = 64
MAX_VALUE_ORIGINS = 8
MAX_VALUE_PROPERTIES = 32
MAX_VALUE_STRINGS = 8
_MAX_PACKAGE_MODULES = 128
_MAX_PACKAGE_SOURCE_CHARS = 4 * 1024 * 1024
_MAX_PACKAGE_IMPORT_DEPTH = 8
# Merging shared object shapes can repeat work, so one file gets a fixed budget.
_MAX_MERGED_PROPERTIES = 200_000
_MAX_PACKED_FLOWS = 64
_MAX_STAGED_FILES = 64

SensitiveSourceClass = Literal["credential_file", "sensitive_environment"]
SourceClass = Literal["credential_file", "environment_reference", "sensitive_environment"]
FlowSourceClass = Literal[
    "credential_file",
    "environment_reference",
    "sensitive_environment",
    "network",
    "obfuscation",
]
CredentialUse = Literal["", "authentication", "payload"]

_SENSITIVE_NAME_TOKENS = frozenset(
    {
        "apikey",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "password",
        "passwd",
        "privatekey",
        "secret",
        "token",
    }
)
_SENSITIVE_NAME_PAIRS = frozenset({("api", "key"), ("access", "key"), ("private", "key")})
_GENERIC_CREDENTIAL_NAME_TOKENS = frozenset(
    {
        "access",
        "api",
        "auth",
        "authorization",
        "bearer",
        "client",
        "credential",
        "credentials",
        "key",
        "oauth",
        "password",
        "passwd",
        "private",
        "secret",
        "service",
        "token",
        "user",
    }
)
_COMMON_SECOND_LEVEL_SUFFIXES = frozenset({"ac", "co", "com", "edu", "gov", "net", "org"})
_SENSITIVE_PATH_PARTS = (
    "/etc/passwd",
    "/etc/shadow",
    ".aws/credentials",
    ".config/gcloud",
    ".docker/config.json",
    ".gnupg",
    ".kube/config",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".ssh/",
    "id_ed25519",
    "id_rsa",
)
_CHILD_PROCESS_MODULES = frozenset({"child_process", "node:child_process"})
_CHILD_PROCESS_METHODS = frozenset({"exec", "execFile", "execFileSync", "execSync", "spawn", "spawnSync"})
_ZLIB_MODULES = frozenset({"node:zlib", "zlib"})
_ZLIB_UNPACK_METHODS = frozenset(
    {"brotliDecompressSync", "gunzipSync", "inflateRawSync", "inflateSync", "unzipSync", "zstdDecompressSync"}
)
_ZLIB_CALLBACK_METHODS = frozenset(name.removesuffix("Sync") for name in _ZLIB_UNPACK_METHODS)
_UTIL_MODULES = frozenset({"node:util", "util"})
# Methods that return the receiver's text or bytes, whole or in part.
_TEXT_METHODS = frozenset(
    {
        "concat",
        "join",
        "map",
        "replace",
        "replaceAll",
        "reverse",
        "slice",
        "split",
        "subarray",
        "substring",
        "toString",
        "trim",
    }
)
_INLINE_PROGRAM_FLAGS = frozenset({"--eval", "--print", "-Command", "-c", "-e", "-lc", "-p", "/c"})
_DECODE_MARKER_RE = re.compile(
    r"\batob\b|base64|['\"]hex['\"]|ecompress(?:Sync)?\b|\b(?:gunzip|inflate|inflateRaw|unzip)(?:Sync)?\b"
)
_RELATIVE_IMPORT_RE = re.compile(r"\bfrom\s{0,8}['\"]\.")
_BLOCK_WORDS = frozenset({"catch", "do", "else", "finally", "static", "try"})
_CONTROL_WORDS = frozenset({"catch", "for", "if", "switch", "while", "with"})
_FS_MODULES = frozenset({"fs", "node:fs"})
_FS_PROMISE_MODULES = frozenset({"fs/promises", "node:fs/promises"})
_FS_READ_METHODS = frozenset({"readFile", "readFileSync"})
_FS_WRITE_METHODS = frozenset({"appendFile", "appendFileSync", "writeFile", "writeFileSync"})
_OS_MODULES = frozenset({"node:os", "os"})
_PATH_MODULES = frozenset({"node:path", "path"})
_VM_MODULES = frozenset({"node:vm", "vm"})
_VM_EXEC_METHODS = frozenset({"Script", "compileFunction", "runInContext", "runInNewContext", "runInThisContext"})
_BUN_EXEC_METHODS = frozenset({"spawn", "spawnSync"})
_FETCH_MODULES = frozenset({"cross-fetch", "node-fetch"})
_AXIOS_METHODS = frozenset({"delete", "get", "head", "patch", "post", "put", "request"})
_RESPONSE_METHODS = frozenset({"arrayBuffer", "blob", "json", "text"})
_PAYLOAD_PROPERTIES = frozenset({"body", "data", "form", "json", "payload"})
_AUTH_HEADER_NAMES = frozenset({"authorization", "proxy-authorization", "x-api-key", "x-auth-token"})
_PREFIX_KEYWORDS = frozenset({"await", "delete", "new", "return", "throw", "typeof", "void", "yield"})
_EMPTY_IDENTIFIERS = frozenset({"false", "null", "super", "this", "true", "undefined"})
_ASI_NON_TERMINATORS = frozenset(
    {
        "!",
        "%",
        "&",
        "(",
        "*",
        "+",
        ",",
        "-",
        ".",
        "/",
        ":",
        "<",
        "=",
        ">",
        "?",
        "[",
        "^",
        "|",
        "{",
    }
)
_ASI_CONTINUATIONS = frozenset(
    {"!", "%", "&", "(", "*", "+", ",", "-", ".", "/", ":", "<", "=", ">", "?", "[", "^", "|"}
)
_OPEN_TO_CLOSE = {"(": ")", "[": "]", "{": "}"}
_CLOSE_TO_OPEN = {value: key for key, value in _OPEN_TO_CLOSE.items()}


@dataclass(frozen=True, slots=True)
class JavascriptEndpoint:
    """A normalized literal network endpoint; paths and query data are omitted."""

    scheme: str
    host: str


@dataclass(frozen=True, slots=True)
class JavascriptSourceFact:
    """A reviewed sensitive source observed in executable syntax."""

    source_class: SourceClass
    line: int


@dataclass(frozen=True, slots=True)
class JavascriptNetworkFact:
    """A reviewed network call and the source classes it transmits."""

    api_class: str
    line: int
    method: str
    direction: Literal["inbound", "outbound"]
    downloads: bool
    endpoints: tuple[JavascriptEndpoint, ...] = ()
    source_classes: tuple[SourceClass, ...] = ()
    credential_use: CredentialUse = ""
    provider_bound_authentication: bool = False


@dataclass(frozen=True, slots=True)
class JavascriptExecutionFact:
    """A syntax-bound interpreter or child-process sink."""

    api_class: str
    line: int
    dynamic: bool
    source_classes: tuple[FlowSourceClass, ...] = ()


@dataclass(frozen=True, slots=True)
class JavascriptFilesystemFact:
    """A sensitive value written to a precision-qualified destination."""

    api_class: str
    line: int
    destination_class: Literal["environment_controlled", "unc_path"]
    source_classes: tuple[SensitiveSourceClass, ...]


@dataclass(frozen=True, slots=True)
class JavascriptTransformFact:
    """A reviewed decoding transform."""

    transform: Literal["base64_decode"]
    line: int


@dataclass(frozen=True, slots=True)
class JavascriptFlowFact:
    """One exact source-to-sink connection."""

    source_class: FlowSourceClass
    sink_class: Literal["network", "code_execution", "filesystem_write"]
    transforms: tuple[Literal["decode"], ...]
    line: int
    source_modules: tuple[str, ...] = ()
    source_line: int | None = field(default=None, compare=False, hash=False)
    dataflow_trace: tuple[dict[str, object], ...] = field(default=(), compare=False, hash=False)


@dataclass(frozen=True, slots=True)
class JavascriptDataflowResult:
    """Bounded normalized output. Incomplete results never contain facts.

    ``error_codes`` names every pass that stopped early. A complete result can have them
    too, when one pass stopped and the other one still produced facts. Callers must report
    them, so that a file which was not fully analyzed never looks clean.
    """

    sources: tuple[JavascriptSourceFact, ...] = ()
    networks: tuple[JavascriptNetworkFact, ...] = ()
    executions: tuple[JavascriptExecutionFact, ...] = ()
    filesystem_writes: tuple[JavascriptFilesystemFact, ...] = ()
    transforms: tuple[JavascriptTransformFact, ...] = ()
    flows: tuple[JavascriptFlowFact, ...] = ()
    complete: bool = True
    error_codes: tuple[str, ...] = ()
    tokens_processed: int = 0


@dataclass(frozen=True, slots=True, order=True)
class _Origin:
    source_class: FlowSourceClass
    line: int
    hops: int = 0
    providers: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Value:
    origins: tuple[_Origin, ...] = ()
    identities: frozenset[str] = frozenset()
    strings: tuple[str, ...] = ()
    properties: tuple[tuple[str, _Value], ...] = ()

    def property(self, name: str) -> _Value | None:
        return next((value for key, value in self.properties if key == name), None)


@dataclass(slots=True)
class _Scope:
    parent: int | None
    declared: set[str] = field(default_factory=set)
    bindings: dict[str, _Value] = field(default_factory=dict)


class _AnalysisLimit(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _is_sensitive_name(value: str) -> bool:
    tokens = _name_tokens(value)
    return bool(_SENSITIVE_NAME_TOKENS.intersection(tokens)) or any(
        pair in _SENSITIVE_NAME_PAIRS for pair in zip(tokens, tokens[1:], strict=False)
    )


def _name_tokens(value: str) -> tuple[str, ...]:
    expanded = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", value)
    return tuple(re.findall(r"[a-z0-9]+", expanded.lower()))[:32]


def _credential_provider_tokens(value: str) -> tuple[str, ...]:
    return tuple(
        token for token in _name_tokens(value)[:16] if len(token) >= 3 and token not in _GENERIC_CREDENTIAL_NAME_TOKENS
    )


def _service_provider_label(host: str) -> str:
    labels = [label for label in host.lower().rstrip(".").split(".") if label]
    if len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9-]{1,63}", label) for label in labels):
        return ""
    if len(labels[-1]) == 2 and len(labels) >= 3 and labels[-2] in _COMMON_SECOND_LEVEL_SUFFIXES:
        return labels[-3]
    return labels[-2]


def _authentication_endpoints_match_providers(
    providers: set[str],
    endpoints: tuple[JavascriptEndpoint, ...],
) -> bool:
    if not providers or not endpoints:
        return False
    return all(
        endpoint.scheme == "https"
        and classify_url(f"{endpoint.scheme}://{endpoint.host}") != "suspicious"
        and bool(provider := _service_provider_label(endpoint.host))
        and provider in providers
        for endpoint in endpoints
    )


def _expand_template_literals(source: str) -> tuple[str, str | None]:
    """Turn template literals into bounded concatenation expressions.

    Literal fragments remain string tokens and ``${...}`` expressions remain
    executable tokens. Newlines are preserved so all emitted line numbers
    still refer to the original file. This is a lexical transformation only;
    tagged templates are deliberately left unsupported by the value model.
    Each template is expanded once, however often an outer one rescans it.
    Regex literals and stray quotes are replaced as well, because their text is not code.
    """

    expanded_templates: dict[int, tuple[str, int, str | None]] = {}
    open_templates = 0

    literals = JavascriptLineLiterals(source)

    def template_expression_end(start: int) -> tuple[int, bool]:
        depth = 1
        position = start
        while position < len(source):
            character = source[position]
            if character in {"'", '"'}:
                position = literals.string_end(position, len(source)) or position + 1
                continue
            if source.startswith("//", position):
                newline = source.find("\n", position + 2)
                position = len(source) if newline < 0 else newline + 1
                continue
            if source.startswith("/*", position):
                close = source.find("*/", position + 2)
                if close < 0:
                    return len(source), False
                position = close + 2
                continue
            if character == "/" and literals.slash_starts_regex(position, start):
                position = literals.regex_end(position, len(source)) or position + 1
                continue
            if character == "`":
                _expanded, position, error = expand_template(position)
                if error is not None:
                    return len(source), False
                continue
            if character == "{":
                depth += 1
            elif character == "}":
                depth -= 1
                if depth == 0:
                    return position, True
            position += 1
        return len(source), False

    def literal_token(value: str) -> str:
        # The shared lexer retains at most 256 characters per literal. Quotes
        # and backslashes are replaced, not interpreted; newlines remain so
        # source line identities are unchanged.
        safe = value.replace("\\", " ").replace('"', " ")
        return f'"{safe}"'

    def expand_template(start: int) -> tuple[str, int, str | None]:
        nonlocal open_templates
        if start not in expanded_templates:
            if open_templates >= MAX_JAVASCRIPT_DATAFLOW_DEPTH:
                return "", len(source), "JS_DATAFLOW_DEPTH_LIMIT"
            open_templates += 1
            expanded_templates[start] = expand_new_template(start)
            open_templates -= 1
        return expanded_templates[start]

    def expand_new_template(start: int) -> tuple[str, int, str | None]:
        parts: list[str] = []
        literal: list[str] = []
        position = start + 1

        def flush_literal() -> None:
            if literal:
                parts.append(literal_token("".join(literal)))
                literal.clear()

        while position < len(source):
            character = source[position]
            if character == "\\":
                if position + 1 < len(source):
                    escaped = source[position + 1]
                    literal.append("\n" if escaped == "\n" else escaped)
                    position += 2
                    continue
                return "", len(source), "JS_DATAFLOW_UNCLOSED_TEMPLATE"
            if character == "`":
                flush_literal()
                if not parts:
                    parts.append('""')
                return f"({' + '.join(parts)})", position + 1, None
            if source.startswith("${", position):
                flush_literal()
                closing, closed = template_expression_end(position + 2)
                if not closed:
                    return "", len(source), "JS_DATAFLOW_UNCLOSED_TEMPLATE_EXPRESSION"
                expression, error = expand_region(position + 2, closing)
                if error is not None:
                    return "", len(source), error
                parts.append(f"({expression})")
                position = closing + 1
                continue
            literal.append(character)
            position += 1
        return "", len(source), "JS_DATAFLOW_UNCLOSED_TEMPLATE"

    def expand_region(start: int, end: int) -> tuple[str, str | None]:
        output: list[str] = []
        position = start
        while position < end:
            character = source[position]
            if character in {"'", '"'}:
                closing = literals.string_end(position, end)
                output.append(" " if closing is None else source[position:closing])
                position = closing or position + 1
                continue
            if source.startswith("//", position):
                newline = source.find("\n", position + 2, end)
                following = end if newline < 0 else newline + 1
                output.append(source[position:following])
                position = following
                continue
            if source.startswith("/*", position):
                close = source.find("*/", position + 2, end)
                if close < 0:
                    return "", "JS_DATAFLOW_UNCLOSED_COMMENT"
                output.append(source[position : close + 2])
                position = close + 2
                continue
            if character == "/":
                # The lexer sees no slash at all, so it cannot read one differently. A
                # regex becomes a plain value, and a division another operator.
                closing = literals.regex_end(position, end) if literals.slash_starts_regex(position, start) else None
                output.append("*" if closing is None else "(0)")
                position = closing or position + 1
                continue
            if character == "`":
                expanded, following, error = expand_template(position)
                if error is not None:
                    return "", error
                output.append(expanded)
                position = following
                continue
            output.append(character)
            position += 1
        return "".join(output), None

    expanded, error = expand_region(0, len(source))
    return (expanded, error)


def _is_sensitive_path(value: str) -> bool:
    lowered = value.lower().replace("\\", "/")
    return any(part in lowered for part in _SENSITIVE_PATH_PARTS)


_T = TypeVar("_T")


def _dedupe(values: list[_T]) -> tuple[_T, ...]:
    return tuple(dict.fromkeys(values))


class _JavascriptDataflowExtractor:
    """One bounded abstract interpretation of a complete token stream."""

    def __init__(self, tokens: tuple[JavascriptToken, ...]) -> None:
        # The syntax checks compare token values. A string such as ";" or "{" must not
        # pass for syntax, so its text is kept apart.
        self.texts = tuple(token.value for token in tokens)
        self.tokens = tuple(
            JavascriptToken("string", "", token.line) if token.kind == "string" else token for token in tokens
        )
        self.merged_properties = 0
        self.merged: dict[tuple[int, ...], tuple[list[_Value], _Value]] = {}
        self.pairs: dict[int, int] = {}
        self.scope_at: list[int] = [0] * len(tokens)
        self.brace_scope: dict[int, int] = {}
        self.scopes: list[_Scope] = [_Scope(None)]
        self.binding_count = 0
        self.sources: list[JavascriptSourceFact] = []
        self.networks: list[JavascriptNetworkFact] = []
        self.executions: list[JavascriptExecutionFact] = []
        self.filesystem_writes: list[JavascriptFilesystemFact] = []
        self.transforms: list[JavascriptTransformFact] = []
        self.flows: list[JavascriptFlowFact] = []

    def extract(self) -> JavascriptDataflowResult:
        self._build_structure()
        self._collect_declarations()
        self._walk()
        return JavascriptDataflowResult(
            sources=_dedupe(self.sources),
            networks=_dedupe(self.networks),
            executions=_dedupe(self.executions),
            filesystem_writes=_dedupe(self.filesystem_writes),
            transforms=_dedupe(self.transforms),
            flows=_dedupe(self.flows),
            complete=True,
            tokens_processed=len(self.tokens),
        )

    def _build_structure(self) -> None:
        delimiter_stack: list[tuple[str, int]] = []
        scope_stack = [0]
        for index, token in enumerate(self.tokens):
            value = token.value
            self.scope_at[index] = scope_stack[-1]
            if value in _OPEN_TO_CLOSE:
                if len(delimiter_stack) >= MAX_JAVASCRIPT_DATAFLOW_DEPTH:
                    raise _AnalysisLimit("JS_DATAFLOW_DEPTH_LIMIT")
                delimiter_stack.append((value, index))
                if value == "{":
                    if len(self.scopes) >= MAX_JAVASCRIPT_DATAFLOW_SCOPES:
                        raise _AnalysisLimit("JS_DATAFLOW_SCOPE_LIMIT")
                    child = len(self.scopes)
                    self.scopes.append(_Scope(scope_stack[-1]))
                    self.brace_scope[index] = child
                    scope_stack.append(child)
            elif value in _CLOSE_TO_OPEN:
                if not delimiter_stack or delimiter_stack[-1][0] != _CLOSE_TO_OPEN[value]:
                    raise _AnalysisLimit("JS_DATAFLOW_SYNTAX_DELIMITER")
                _opening, opening_index = delimiter_stack.pop()
                self.pairs[opening_index] = index
                self.pairs[index] = opening_index
                if value == "}":
                    if len(scope_stack) == 1:
                        raise _AnalysisLimit("JS_DATAFLOW_SYNTAX_DELIMITER")
                    scope_stack.pop()
        if delimiter_stack or len(scope_stack) != 1:
            raise _AnalysisLimit("JS_DATAFLOW_SYNTAX_DELIMITER")

        call_count = sum(
            1
            for index, token in enumerate(self.tokens[:-1])
            if token.kind == "identifier" and self.tokens[index + 1].value == "("
        )
        if call_count > MAX_JAVASCRIPT_DATAFLOW_CALLS:
            raise _AnalysisLimit("JS_DATAFLOW_CALL_LIMIT")

    def _collect_declarations(self) -> None:
        count = len(self.tokens)
        index = 0
        while index < count:
            token = self.tokens[index]
            scope = self.scope_at[index]
            if token.value in {"const", "let", "var"}:
                end = self._statement_end(index + 1)
                equal = self._top_level_token(index + 1, end, "=")
                lhs_end = equal if equal is not None else end
                for name in self._declared_names(index + 1, lhs_end):
                    self._declare(scope, name)
                index = max(index + 1, end)
                continue
            if token.value == "import":
                end = self._statement_end(index + 1)
                for name in self._import_local_names(index + 1, end):
                    self._declare(scope, name)
                index = max(index + 1, end)
                continue
            if token.value in {"function", "class"} and index + 1 < count:
                name_token = self.tokens[index + 1]
                if name_token.kind == "identifier":
                    self._declare(scope, name_token.value)
            if token.value == "function":
                opening = next(
                    (
                        position
                        for position in range(index + 1, min(count, index + 128))
                        if self.tokens[position].value == "("
                    ),
                    None,
                )
                if opening is not None and opening in self.pairs:
                    closing = self.pairs[opening]
                    body = closing + 1
                    if body < count and self.tokens[body].value == "{" and body in self.brace_scope:
                        for name in self._parameter_names(opening + 1, closing):
                            self._declare(self.brace_scope[body], name)
            if token.value == "=" and index + 1 < count and self.tokens[index + 1].value == ">":
                body = index + 2
                if body < count and self.tokens[body].value == "{" and body in self.brace_scope:
                    for name in self._arrow_parameter_names(index):
                        self._declare(self.brace_scope[body], name)
            index += 1

    def _declare(self, scope: int, name: str) -> None:
        if not name or name in self.scopes[scope].declared:
            return
        self.scopes[scope].declared.add(name)
        self.binding_count += 1
        if self.binding_count > MAX_JAVASCRIPT_DATAFLOW_BINDINGS:
            raise _AnalysisLimit("JS_DATAFLOW_BINDING_LIMIT")

    def _declared_names(self, start: int, end: int) -> list[str]:
        if start >= end:
            return []
        if self.tokens[start].kind == "identifier":
            return [self.tokens[start].value]
        if self.tokens[start].value != "{" or start not in self.pairs:
            return []
        closing = min(end, self.pairs[start])
        names: list[str] = []
        position = start + 1
        while position < closing:
            token = self.tokens[position]
            if token.kind != "identifier":
                position += 1
                continue
            local = token.value
            if position + 2 < closing and self.tokens[position + 1].value in {":", "as"}:
                candidate = self.tokens[position + 2]
                if candidate.kind == "identifier":
                    local = candidate.value
                    position += 2
            names.append(local)
            position += 1
        return names

    def _parameter_names(self, start: int, end: int) -> list[str]:
        return [
            token.value
            for token in self.tokens[start:end]
            if token.kind == "identifier" and token.value not in {"readonly", "public", "private", "protected"}
        ]

    def _arrow_parameter_names(self, equal_index: int) -> list[str]:
        previous = equal_index - 1
        if previous < 0:
            return []
        if self.tokens[previous].kind == "identifier":
            return [self.tokens[previous].value]
        if self.tokens[previous].value == ")" and previous in self.pairs:
            return self._parameter_names(self.pairs[previous] + 1, previous)
        return []

    def _import_local_names(self, start: int, end: int) -> list[str]:
        names: list[str] = []
        position = start
        while position < end:
            token = self.tokens[position]
            if token.value == "from" or token.kind == "string":
                break
            if token.value in {"as", "type"}:
                position += 1
                continue
            if token.kind == "identifier":
                if position > start and self.tokens[position - 1].value == "as":
                    names.append(token.value)
                elif not names or self.tokens[start].value != "{":
                    names.append(token.value)
                elif position + 1 >= end or self.tokens[position + 1].value != "as":
                    names.append(token.value)
            position += 1
        return names

    def _walk(self) -> None:
        index = 0
        while index < len(self.tokens):
            index = self._walk_statement(index)

    def _walk_statement(self, index: int) -> int:
        """Process the statement at ``index`` and return the position after it."""

        token = self.tokens[index]
        if token.value == "import":
            return self._process_import(index)
        if token.value in {"const", "let", "var"}:
            return self._process_declaration(index)
        if self._is_plain_assignment(index):
            return self._process_assignment(index)
        property_assignment = self._property_assignment(index)
        if property_assignment is not None:
            return self._process_property_assignment(index, *property_assignment)
        if token.value in {"function", "class"}:
            body = self._body_after_signature(index)
            if body is not None:
                return body + 1
        if token.kind == "identifier" or token.value in {"(", "[", "{"}:
            _value, following = self._parse_atom(index, len(self.tokens), self.scope_at[index], 0)
            if following > index:
                return following
        return index + 1

    def _body_after_signature(self, start: int) -> int | None:
        for position in range(start + 1, min(len(self.tokens), start + 256)):
            if self.tokens[position].value == "{" and position in self.brace_scope:
                return position
            if self.tokens[position].value == ";":
                return None
        return None

    def _process_import(self, start: int) -> int:
        end = self._statement_end(start + 1)
        module = next(
            (
                self.texts[position]
                for position in range(start + 1, end)
                if self.tokens[position].kind == "string"
                and (position == start + 1 or self.tokens[position - 1].value == "from")
            ),
            None,
        )
        if module is None:
            return max(start + 1, end + int(end < len(self.tokens) and self.tokens[end].value == ";"))
        namespace = self._import_value(module, start)
        if not namespace.identities:
            return max(start + 1, end + int(end < len(self.tokens) and self.tokens[end].value == ";"))

        scope = self.scope_at[start]
        position = start + 1
        if position < end and self.tokens[position].value == "type":
            return max(start + 1, end + int(end < len(self.tokens) and self.tokens[end].value == ";"))
        if position < end and self.tokens[position].kind == "identifier":
            default = self._module_default(module, namespace)
            self._set_binding(scope, self.tokens[position].value, default)
        star = next((pos for pos in range(start + 1, end) if self.tokens[pos].value == "*"), None)
        if star is not None and star + 2 < end and self.tokens[star + 1].value == "as":
            self._set_binding(scope, self.tokens[star + 2].value, namespace)
        opening = next((pos for pos in range(start + 1, end) if self.tokens[pos].value == "{"), None)
        if opening is not None and opening in self.pairs:
            closing = min(end, self.pairs[opening])
            position = opening + 1
            while position < closing:
                imported = self.tokens[position]
                if imported.kind != "identifier":
                    position += 1
                    continue
                if (
                    imported.value == "type"
                    and position + 1 < closing
                    and self.tokens[position + 1].kind == "identifier"
                    and self.tokens[position + 1].value != "as"
                ):
                    position += 2
                    if position + 1 < closing and self.tokens[position].value == "as":
                        position += 2
                    continue
                local = imported.value
                if position + 2 < closing and self.tokens[position + 1].value == "as":
                    local = self.tokens[position + 2].value
                    position += 2
                self._set_binding(scope, local, self._member(namespace, imported.value, imported.line))
                position += 1
        return max(start + 1, end + int(end < len(self.tokens) and self.tokens[end].value == ";"))

    def _import_value(self, module: str, _start: int) -> _Value:
        return self._module_value(module)

    def _process_declaration(self, start: int) -> int:
        end = self._statement_end(start + 1)
        cursor = start + 1
        scope = self.scope_at[start]
        while cursor < end:
            equal = self._top_level_token(cursor, end, "=")
            if equal is None:
                break
            separator = self._top_level_token(equal + 1, end, ",")
            value_end = separator if separator is not None else end
            value = self._eval_span(equal + 1, value_end, scope, 0)
            self._bind_declaration(scope, cursor, equal, value)
            if separator is None:
                break
            cursor = separator + 1
        return max(start + 1, end + int(end < len(self.tokens) and self.tokens[end].value == ";"))

    def _bind_declaration(self, scope: int, start: int, end: int, value: _Value) -> None:
        if start >= end:
            return
        target = self.tokens[start]
        if target.kind == "identifier":
            self._set_binding(scope, target.value, self._advance(value))
            return
        if target.value != "{" or target.value not in _OPEN_TO_CLOSE or start not in self.pairs:
            return
        closing = min(end, self.pairs[start])
        position = start + 1
        while position < closing:
            imported = self.tokens[position]
            if imported.kind != "identifier":
                position += 1
                continue
            local = imported.value
            if position + 2 < closing and self.tokens[position + 1].value in {":", "as"}:
                local_token = self.tokens[position + 2]
                if local_token.kind == "identifier":
                    local = local_token.value
                    position += 2
            self._set_binding(scope, local, self._advance(self._member(value, imported.value, imported.line)))
            position += 1

    def _is_plain_assignment(self, index: int) -> bool:
        if self.tokens[index].kind != "identifier" or index + 1 >= len(self.tokens):
            return False
        if self.tokens[index + 1].value != "=":
            return False
        previous = self.tokens[index - 1].value if index else ";"
        following = self.tokens[index + 2].value if index + 2 < len(self.tokens) else ""
        if previous in {"!", "%", "&", "*", "+", "-", ".", "/", "<", "=", ">", "?", "^", "|"}:
            return False
        if following in {"=", ">"}:
            return False
        return index == 0 or previous in {";", "{", "}"}

    def _process_assignment(self, start: int) -> int:
        end = self._statement_end(start + 2)
        scope = self.scope_at[start]
        value = self._eval_span(start + 2, end, scope, 0)
        self._assign(scope, self.tokens[start].value, self._advance(value))
        return max(start + 2, end + int(end < len(self.tokens) and self.tokens[end].value == ";"))

    def _property_assignment(self, index: int) -> tuple[str | None, int] | None:
        if self.tokens[index].kind != "identifier":
            return None
        previous = self.tokens[index - 1].value if index else ";"
        if index and previous not in {";", "{", "}"}:
            return None
        if index + 3 < len(self.tokens) and self.tokens[index + 1].value == ".":
            member = self.tokens[index + 2]
            if member.kind == "identifier" and self.tokens[index + 3].value == "=":
                return member.value, index + 3
        if index + 2 < len(self.tokens) and self.tokens[index + 1].value == "[" and index + 1 in self.pairs:
            closing = self.pairs[index + 1]
            if closing + 1 >= len(self.tokens) or self.tokens[closing + 1].value != "=":
                return None
            key_value = self._eval_span(index + 2, closing, self.scope_at[index], 0)
            key = key_value.strings[0] if len(key_value.strings) == 1 else None
            return key, closing + 1
        return None

    def _process_property_assignment(self, start: int, property_name: str | None, equal: int) -> int:
        end = self._statement_end(equal + 1)
        scope = self.scope_at[start]
        assigned = self._advance(self._eval_span(equal + 1, end, scope, 0))
        base = self._resolve(scope, self.tokens[start].value)
        if property_name is None:
            updated = self._merge([base, assigned])
            updated = _Value(
                updated.origins,
                updated.identities | {"ambiguous_object_shape"},
                updated.strings,
                updated.properties,
            )
        else:
            properties = dict(base.properties)
            properties[property_name] = assigned
            combined = self._merge([base, assigned])
            updated = _Value(
                combined.origins,
                combined.identities,
                combined.strings,
                tuple(properties.items()),
            )
        self._assign(scope, self.tokens[start].value, updated)
        return max(equal + 1, end + int(end < len(self.tokens) and self.tokens[end].value == ";"))

    def _eval_span(self, start: int, end: int, scope: int, depth: int) -> _Value:
        self._check_depth(depth)
        values: list[_Value] = []
        for operand_start, operand_end, is_result in self._operands(start, end):
            value = self._eval_operand(operand_start, operand_end, scope, depth)
            if is_result:
                values.append(value)
        return self._merge(values)

    def _operands(self, start: int, end: int) -> list[tuple[int, int, bool]]:
        """Split an expression at its loosest operators and mark the parts it can evaluate to.

        ``a || b``, ``a ?? b`` and ``a, b`` can pass on every side. ``a && b`` passes on its
        last part, ``test ? a : b`` its branches, and a comparison passes on neither side.
        The other parts still run, so they are evaluated too. One pass over the tokens keeps
        a long chain flat and linear.
        """

        parts: list[tuple[int, int]] = []
        operators: list[str] = []
        questions: list[int] = []
        tests: set[int] = set()
        cursor = position = start
        while position < end:
            token = self.tokens[position]
            if token.kind != "punctuation":
                position += 1
                continue
            if token.value in _OPEN_TO_CLOSE and position in self.pairs:
                position = self.pairs[position] + 1
                continue
            operator, width = self._loose_operator(position, end)
            if width:
                if operator == "?":
                    questions.append(len(operators))
                elif operator == ":" and questions:
                    tests.add(questions.pop())
                parts.append((cursor, position))
                operators.append(operator)
                cursor = position + width
            position += width or 1
        parts.append((cursor, end))

        is_result = [
            not (index < len(operators) and operators[index] in {"&&", "=="})
            and not (index and operators[index - 1] == "==")
            for index in range(len(parts))
        ]
        # A test reaches back to the comma, question mark or colon before it.
        in_test = False
        for index in range(len(operators) - 1, -1, -1):
            if operators[index] in {"?", ":", ","}:
                in_test = index in tests
            if in_test:
                is_result[index] = False
        return [(first, last, result) for (first, last), result in zip(parts, is_result, strict=True) if first < last]

    def _loose_operator(self, position: int, end: int) -> tuple[str, int]:
        """Return the operator at ``position`` and its token count, or a count of zero."""

        value = self.tokens[position].value
        following = self.tokens[position + 1].value if position + 1 < end else ""
        if value in {",", ":"}:
            return value, 1
        if value == "?":
            if following == "?":
                return "||", 2
            # ``a?.b`` is a member access, but ``a ?.5 : b`` is a condition.
            is_member = following == "." and not (position + 2 < end and self.tokens[position + 2].value.isdigit())
            return ("", 0) if is_member else ("?", 1)
        if value in {"|", "&"} and following == value:
            return value * 2, 2
        if following == "=" and value in {"=", "!", "<", ">"}:
            strict = value in {"=", "!"} and position + 2 < end and self.tokens[position + 2].value == "="
            return "==", 3 if strict else 2
        return "", 0

    def _eval_operand(self, start: int, end: int, scope: int, depth: int) -> _Value:
        values: list[_Value] = []
        position = start
        after_operand = False
        negated = False
        while position < end:
            token = self.tokens[position]
            if token.kind != "punctuation" or token.value in _OPEN_TO_CLOSE:
                value, following = self._parse_atom(position, end, self.scope_at[position], depth + 1)
                # ``!value`` is a boolean. It covers this operand only: ``!0 + value`` passes the value on.
                if not negated:
                    values.append(value)
                negated = False
                after_operand = True
                position = max(position + 1, following)
                continue
            if token.value == "!":
                negated = negated or not after_operand
            else:
                negated = negated and token.value in {"-", "+", "~"}
                after_operand = token.value.isalnum()
            position += 1
        return self._merge(values)

    def _parse_atom(self, start: int, end: int, scope: int, depth: int) -> tuple[_Value, int]:
        self._check_depth(depth)
        if start >= end:
            return _Value(), start
        token = self.tokens[start]
        if token.kind == "string":
            return _Value(strings=(self.texts[start],)), start + 1
        if token.value in _PREFIX_KEYWORDS:
            return self._parse_atom(start + 1, end, scope, depth + 1)
        if token.value == "(" and start in self.pairs:
            closing = self.pairs[start]
            if closing >= end:
                return _Value(), end
            if closing + 2 < end and self.tokens[closing + 1].value == "=" and self.tokens[closing + 2].value == ">":
                return _Value(), closing + 3
            value = self._eval_span(start + 1, closing, scope, depth + 1)
            return self._postfix(value, "", closing + 1, end, scope, depth + 1)
        if token.value == "{" and start in self.pairs:
            closing = self.pairs[start]
            if closing >= end:
                return _Value(), end
            value = self._object_value(start + 1, closing, scope, depth + 1)
            return self._postfix(value, "", closing + 1, end, scope, depth + 1)
        if token.value == "[" and start in self.pairs:
            closing = self.pairs[start]
            if closing >= end:
                return _Value(), end
            value = self._eval_span(start + 1, closing, scope, depth + 1)
            return self._postfix(value, "", closing + 1, end, scope, depth + 1)
        if token.kind != "identifier" or token.value in _EMPTY_IDENTIFIERS:
            return _Value(), start + 1
        if token.value in {"async", "function"}:
            return _Value(), start + 1
        value = self._resolve(scope, token.value)
        return self._postfix(value, token.value, start + 1, end, scope, depth + 1)

    def _postfix(
        self,
        value: _Value,
        canonical: str,
        position: int,
        end: int,
        scope: int,
        depth: int,
    ) -> tuple[_Value, int]:
        self._check_depth(depth)
        while position < end:
            if self.tokens[position].value == "?" and position + 1 < end and self.tokens[position + 1].value == ".":
                position += 1
            elif (
                self.tokens[position].value == "!"
                and position + 1 < end
                and self.tokens[position + 1].value in {".", "[", "("}
            ):
                position += 1  # TypeScript ``a!.b``
            if self.tokens[position].value == "." and position + 1 < end:
                member = self.tokens[position + 1]
                if member.kind != "identifier":
                    break
                value = self._member(value, member.value, member.line)
                canonical = f"{canonical}.{member.value}" if canonical else member.value
                position += 2
                continue
            if self.tokens[position].value == "[" and position in self.pairs:
                closing = self.pairs[position]
                if closing >= end:
                    break
                key_value = self._eval_span(position + 1, closing, scope, depth + 1)
                if len(key_value.strings) == 1:
                    key = key_value.strings[0]
                    value = self._member(value, key, self.tokens[position].line)
                    canonical = f"{canonical}.{key}" if canonical else key
                else:
                    value = _Value()
                    canonical = ""
                position = closing + 1
                continue
            if self.tokens[position].value == "(" and position in self.pairs:
                closing = self.pairs[position]
                if closing >= end:
                    break
                args = [
                    self._eval_span(arg_start, arg_end, scope, depth + 1)
                    for arg_start, arg_end in self._argument_spans(position + 1, closing)
                ]
                self._bind_callback(value, args, position + 1, closing)
                value = self._call_value(value, canonical, args, self.tokens[position].line)
                canonical = ""
                position = closing + 1
                continue
            break
        return value, position

    def _object_value(self, start: int, end: int, scope: int, depth: int) -> _Value:
        properties: list[tuple[str, _Value]] = []
        values: list[_Value] = []
        identities: set[str] = set()
        for part_start, part_end in self._argument_spans(start, end):
            if part_start >= part_end:
                continue
            if part_start + 2 < part_end and all(self.tokens[part_start + offset].value == "." for offset in range(3)):
                spread = self._eval_span(part_start + 3, part_end, scope, depth + 1)
                properties.extend(spread.properties)
                values.append(spread)
                if spread.origins and not spread.properties:
                    identities.add("ambiguous_object_shape")
                continue
            colon = self._top_level_token(part_start, part_end, ":")
            if colon is not None and colon > part_start:
                key_token = self.tokens[part_start]
                if (
                    self.texts[part_start] == "shell"
                    and colon + 2 == part_end
                    and self.tokens[colon + 1].value == "false"
                ):
                    continue  # The default of a process call, so it says nothing
                if key_token.kind in {"identifier", "string"}:
                    item = self._eval_span(colon + 1, part_end, scope, depth + 1)
                    properties.append((self.texts[part_start], item))
                    values.append(item)
                    continue
                if key_token.value == "[" and part_start in self.pairs and self.pairs[part_start] == colon - 1:
                    key = self._eval_span(part_start + 1, colon - 1, scope, depth + 1)
                    item = self._eval_span(colon + 1, part_end, scope, depth + 1)
                    values.append(item)
                    if len(key.strings) == 1:
                        properties.append((key.strings[0], item))
                    elif item.origins:
                        identities.add("ambiguous_object_shape")
                    continue
            token = self.tokens[part_start]
            if token.kind == "identifier":
                item = self._resolve(scope, token.value)
                properties.append((token.value, item))
                values.append(item)
            else:
                values.append(self._eval_span(part_start, part_end, scope, depth + 1))
        if len(properties) > MAX_VALUE_PROPERTIES:
            properties = self._over_property_limit(properties)
        # The object keeps its own properties, so only the flat facts are merged.
        combined = self._merge([_Value(value.origins, value.identities, value.strings) for value in values])
        return _Value(
            combined.origins,
            combined.identities | identities,
            combined.strings,
            tuple(properties),
        )

    def _over_property_limit(self, properties: list[tuple[str, _Value]]) -> list[tuple[str, _Value]]:
        """Drop plain data from a large object, such as a table of messages."""

        kept = [(name, item) for name, item in properties if item.origins or item.identities]
        if len(kept) > MAX_VALUE_PROPERTIES:
            raise _AnalysisLimit("JS_DATAFLOW_VALUE_LIMIT")
        return kept

    def _bind_callback(self, callee: _Value, args: list[_Value], start: int, end: int) -> None:
        """Hook for calls that hand a result to a callback."""

    def _call_value(self, callee: _Value, canonical: str, args: list[_Value], line: int) -> _Value:
        identities = callee.identities
        if "builtin_require" in identities:
            if len(args) == 1 and len(args[0].strings) == 1:
                return self._module_value(args[0].strings[0])
            return _Value()
        if identities & {"builtin_buffer_from"}:
            if len(args) >= 2 and any(value.lower().replace("-", "") == "base64" for value in args[1].strings):
                self._append_fact(self.transforms, JavascriptTransformFact("base64_decode", line))
                return self._merge([args[0], _Value(origins=(_Origin("obfuscation", line),))])
            return _Value()
        if "builtin_atob" in identities:
            self._append_fact(self.transforms, JavascriptTransformFact("base64_decode", line))
            base = args[0] if args else _Value()
            return self._merge([base, _Value(origins=(_Origin("obfuscation", line),))])
        if "builtin_eval" in identities:
            consumed = args[0] if args else _Value()
            self._record_execution("eval", line, consumed)
            return _Value()
        if "builtin_function" in identities:
            # ``new Function("a", "b", body)`` compiles its LAST argument.
            consumed = args[-1] if args else _Value()
            self._record_execution("Function", line, consumed)
            return _Value()
        vm_methods = sorted(identity.removeprefix("vm:") for identity in identities if identity.startswith("vm:"))
        if vm_methods:
            method = vm_methods[0]
            consumed = args[0] if args else _Value()
            self._record_execution(f"vm.{method}", line, consumed)
            return _Value()
        bun_methods = sorted(identity.removeprefix("bun:") for identity in identities if identity.startswith("bun:"))
        if bun_methods:
            method = bun_methods[0]
            consumed = self._process_code(method, args[:1], args[0] if args else _Value())
            self._record_execution(f"Bun.{method}", line, consumed)
            return _Value()
        if "deno:Command" in identities:
            # ``new Deno.Command(program, { args: [...], env: {...} })``
            options = args[1] if len(args) > 1 else _Value()
            argv = (options.property("args") or _Value()) if options.properties else options
            args = [*args[:1], argv]
            consumed = self._process_code("spawn", args, self._merge(args))
            self._record_execution("Deno.Command", line, consumed)
            return _Value()
        child_methods = sorted(
            identity.removeprefix("child_process:") for identity in identities if identity.startswith("child_process:")
        )
        if child_methods:
            method = child_methods[0]
            takes_arguments = method.startswith(("spawn", "execFile"))
            if takes_arguments and len(args) > 1 and args[1].properties:
                # The options can follow the program directly: ``spawn("npm", { env: process.env })``.
                in_options = {origin for _, option in args[1].properties for origin in option.origins}
                rest = tuple(origin for origin in args[1].origins if origin not in in_options)
                args = [args[0], _Value(origins=rest), args[1], *args[2:]]
            consumed = self._merge(args[:2] if takes_arguments else args[:1])
            consumed = self._process_code(method, args, consumed)
            self._record_execution(f"child_process.{method}", line, consumed)
            return _Value()
        network_methods = sorted(
            identity.removeprefix("network:") for identity in identities if identity.startswith("network:")
        )
        if network_methods:
            return self._record_network(network_methods[0], line, args)
        if identities & {"fs:read", "fs_promises:read"}:
            path = args[0] if args else _Value()
            if any(_is_sensitive_path(value) for value in path.strings):
                origin = _Origin("credential_file", line)
                self._append_fact(self.sources, JavascriptSourceFact("credential_file", line))
                return _Value(origins=(origin,))
            return _Value()
        write_methods = sorted(
            identity.removeprefix("fs_write:") for identity in identities if identity.startswith("fs_write:")
        )
        if write_methods:
            self._record_filesystem_write(write_methods[0], line, args)
            return _Value()
        if "os:homedir" in identities:
            return _Value(strings=("~",))
        if "path_join" in identities:
            return self._join_path_values(args)
        if "network_response_reader" in identities:
            return _Value(origins=callee.origins)
        if identities & {"value_preserving", "json_stringify"}:
            return self._merge([callee, *args])
        # Unknown calls are not assumed to return their arguments. This keeps
        # the pass value-provenance based rather than a broad co-occurrence
        # heuristic; reviewed wrappers can be added explicitly with evidence.
        return _Value()

    def _process_code(self, _method: str, _args: list[_Value], consumed: _Value) -> _Value:
        """Hook that selects which part of a process call counts as code."""
        return consumed

    def _join_path_values(self, args: list[_Value]) -> _Value:
        """Concatenate known string segments for ``path.join(...)`` and ``path.resolve(...)``."""
        merged = self._merge(args)
        segments: list[str] = []
        for arg in args:
            if not arg.strings:
                continue
            part = arg.strings[0].replace("\\", "/")
            if not part:
                continue
            if part.startswith("/"):
                segments = [part.rstrip("/") or "/"]
            else:
                segments.append(part.strip("/"))
        joined = ""
        if segments:
            if segments[0] == "/":
                joined = "/" + "/".join(seg for seg in segments[1:] if seg)
            else:
                joined = "/".join(seg for seg in segments if seg)
        strings = tuple(dict.fromkeys(([joined] if joined else []) + list(merged.strings)))[:MAX_VALUE_STRINGS]
        return _Value(
            origins=merged.origins, identities=merged.identities, strings=strings, properties=merged.properties
        )

    def _record_network(self, method_identity: str, line: int, args: list[_Value]) -> _Value:
        api_class, method = self._network_api_method(method_identity, args)
        url_value = args[0] if args else _Value()
        payload = _Value()
        authentication = _Value()
        options = _Value()
        if method_identity in {"fetch", "undici.request"} and len(args) >= 2:
            options = args[1]
            payload = self._properties_value(options, _PAYLOAD_PROPERTIES)
            authentication = self._authentication_value(options.property("headers"))
        elif method_identity == "navigator.sendBeacon" and len(args) >= 2:
            payload = args[1]
        elif method_identity.startswith("axios."):
            axios_method = method_identity.removeprefix("axios.")
            if axios_method in {"patch", "post", "put"} and len(args) >= 2:
                payload = args[1]
                if len(args) >= 3:
                    options = args[2]
                    authentication = self._authentication_value(options.property("headers"))
            elif axios_method in {"delete", "get", "head"} and len(args) >= 2:
                options = args[1]
                authentication = self._authentication_value(options.property("headers"))
            elif axios_method == "request" and args:
                url_value, options = self._axios_request(args)
                payload = self._properties_value(options, _PAYLOAD_PROPERTIES)
                authentication = self._authentication_value(options.property("headers"))
        if "ambiguous_object_shape" in options.identities and self._sensitive_classes(options):
            raise _AnalysisLimit("JS_DATAFLOW_AMBIGUOUS_NETWORK_PAYLOAD")
        payload = self._merge([payload, self._sensitive_only(url_value)])
        payload_sources = self._sensitive_classes(payload)
        auth_sources = self._sensitive_classes(authentication)
        source_classes = tuple(sorted(payload_sources | auth_sources))
        credential_use: CredentialUse = "payload" if payload_sources else "authentication" if auth_sources else ""
        direction: Literal["inbound", "outbound"] = (
            "outbound" if source_classes or method in {"delete", "patch", "post", "put"} else "inbound"
        )
        endpoints = self._endpoints(url_value)
        auth_providers = {
            provider
            for origin in authentication.origins
            for provider in origin.providers
            if origin.source_class in {"credential_file", "sensitive_environment"}
        }
        provider_bound_authentication = bool(auth_sources) and _authentication_endpoints_match_providers(
            auth_providers,
            endpoints,
        )
        fact = JavascriptNetworkFact(
            api_class=api_class,
            line=line,
            method=method,
            direction=direction,
            downloads=method_identity != "navigator.sendBeacon",
            endpoints=endpoints,
            source_classes=source_classes,
            credential_use=credential_use,
            provider_bound_authentication=provider_bound_authentication,
        )
        self._append_fact(self.networks, fact)
        for source_class in sorted(payload_sources):
            origin_line = self._origin_line(payload, source_class, line)
            self._ensure_source_fact(source_class, origin_line)
            self._append_flow(
                JavascriptFlowFact(
                    source_class,
                    "network",
                    (),
                    line,
                    source_line=origin_line,
                    dataflow_trace=self._make_trace(source_class, origin_line, (), "network", api_class, line),
                )
            )
        if auth_sources and not provider_bound_authentication:
            for source_class in sorted(auth_sources):
                origin_line = self._origin_line(authentication, source_class, line)
                self._ensure_source_fact(source_class, origin_line)
                self._append_flow(
                    JavascriptFlowFact(
                        source_class,
                        "network",
                        (),
                        line,
                        source_line=origin_line,
                        dataflow_trace=self._make_trace(source_class, origin_line, (), "network", api_class, line),
                    )
                )
        return _Value(origins=(_Origin("network", line),), identities=frozenset({"network_response"}))

    @staticmethod
    def _axios_request(args: list[_Value]) -> tuple[_Value, _Value]:
        """URL and options of ``axios({ url, ... })`` and of ``axios(url, { ... })``."""
        if not args[0].properties and (args[0].strings or len(args) > 1):
            return args[0], args[1] if len(args) > 1 else _Value()
        return args[0].property("url") or _Value(), args[0]

    def _network_api_method(self, identity: str, args: list[_Value]) -> tuple[str, str]:
        if identity == "fetch":
            method = "get"
            if len(args) >= 2:
                method_value = args[1].property("method")
                if method_value and method_value.strings:
                    candidate = method_value.strings[0].lower()
                    if candidate in {"delete", "get", "head", "options", "patch", "post", "put"}:
                        method = candidate
            return "fetch", method
        if identity == "undici.request":
            method = "get"
            if len(args) >= 2:
                method_value = args[1].property("method")
                if method_value and method_value.strings:
                    method = method_value.strings[0].lower()
            return "undici.request", method
        if identity == "navigator.sendBeacon":
            return "navigator.sendBeacon", "post"
        method = identity.removeprefix("axios.")
        if method == "request" and args:
            method_value = self._axios_request(args)[1].property("method")
            method = method_value.strings[0].lower() if method_value and method_value.strings else "get"
        return identity, method

    def _record_execution(self, api_class: str, line: int, consumed: _Value) -> None:
        source_class_values: set[FlowSourceClass] = set()
        for origin in consumed.origins:
            source_class_values.add(origin.source_class)
        # A sensitive process.env member also carries the more precise
        # environment-control origin. Avoid emitting two equivalent execution
        # flows for the same value.
        if "environment_reference" in source_class_values:
            source_class_values.discard("sensitive_environment")
        source_classes = tuple(sorted(source_class_values))
        self._append_fact(
            self.executions,
            JavascriptExecutionFact(api_class, line, bool(consumed.origins), source_classes),
        )
        source_paths = {
            (origin.source_class, origin.modules)
            for origin in consumed.origins
            if origin.source_class in source_class_values
        }
        for source_class, modules in sorted(source_paths):
            transforms: tuple[Literal["decode"], ...] = ("decode",) if source_class == "obfuscation" else ()
            origins = _Value(origins=tuple(origin for origin in consumed.origins if origin.modules == modules))
            origin_line = self._origin_line(origins, source_class, line)
            self._append_flow(
                JavascriptFlowFact(
                    source_class,
                    "code_execution",
                    transforms,
                    line,
                    source_modules=modules,
                    source_line=origin_line,
                    dataflow_trace=self._make_trace(
                        source_class, origin_line, transforms, "code_execution", api_class, line
                    ),
                )
            )

    def _record_filesystem_write(self, method: str, line: int, args: list[_Value]) -> None:
        if len(args) < 2:
            return
        destination, data = args[0], args[1]
        sources = self._sensitive_classes(data)
        if not sources:
            return
        destination_class: Literal["environment_controlled", "unc_path"] | None = None
        if any(origin.source_class == "environment_reference" for origin in destination.origins):
            destination_class = "environment_controlled"
        elif any(value.startswith(("\\", "//")) for value in destination.strings):
            destination_class = "unc_path"
        if destination_class is None:
            return
        sensitive_sources = tuple(sorted(sources))
        self._append_fact(
            self.filesystem_writes,
            JavascriptFilesystemFact(
                api_class=f"fs.{method}",
                line=line,
                destination_class=destination_class,
                source_classes=sensitive_sources,
            ),
        )
        for source_class in sensitive_sources:
            origin_line = self._origin_line(data, source_class, line)
            self._ensure_source_fact(source_class, origin_line)
            self._append_flow(
                JavascriptFlowFact(
                    source_class,
                    "filesystem_write",
                    (),
                    line,
                    source_line=origin_line,
                    dataflow_trace=self._make_trace(
                        source_class, origin_line, (), "filesystem_write", f"fs.{method}", line
                    ),
                )
            )

    @staticmethod
    def _origin_line(value: _Value, source_class: FlowSourceClass, fallback: int) -> int:
        lines = [origin.line for origin in value.origins if origin.source_class == source_class]
        return min(lines) if lines else fallback

    def _ensure_source_fact(self, source_class: SourceClass, line: int) -> None:
        self._append_fact(self.sources, JavascriptSourceFact(source_class, line))

    @staticmethod
    def _make_trace(
        source_class: FlowSourceClass,
        source_line: int,
        transforms: tuple[Literal["decode"], ...],
        sink_class: Literal["network", "code_execution", "filesystem_write"],
        api_class: str,
        sink_line: int,
    ) -> tuple[dict[str, object], ...]:
        hops: list[dict[str, object]] = [
            {"stage": "source", "line": source_line, "detail": source_class},
        ]
        for transform in transforms:
            hops.append({"stage": "transform", "line": source_line, "detail": transform})
        hops.append({"stage": "sink", "line": sink_line, "command": api_class, "detail": sink_class})
        return tuple(hops)

    def _member(self, value: _Value, name: str, line: int) -> _Value:
        exact = value.property(name)
        if exact is not None:
            return exact
        identities: set[str] = set()
        for identity in value.identities:
            if identity == "process" and name == "env":
                # Wholesale ``process.env`` carries environment/sensitive origins
                # so ``JSON.stringify(process.env) -> fetch()`` is tracked; accessing
                # a specific member below overrides this with exact member sensitivity.
                return _Value(
                    origins=(_Origin("environment_reference", line), _Origin("sensitive_environment", line)),
                    identities=frozenset({"process_env"}),
                )
            elif identity == "process_env":
                origins: list[_Origin] = [_Origin("environment_reference", line)]
                self._append_fact(self.sources, JavascriptSourceFact("environment_reference", line))
                if _is_sensitive_name(name):
                    self._append_fact(self.sources, JavascriptSourceFact("sensitive_environment", line))
                    origins.append(
                        _Origin(
                            "sensitive_environment",
                            line,
                            providers=_credential_provider_tokens(name),
                        )
                    )
                return _Value(origins=tuple(origins))
            elif identity == "global" and name == "fetch":
                identities.add("network:fetch")
            elif identity == "global" and name == "eval":
                identities.add("builtin_eval")
            elif identity == "global" and name == "Buffer":
                identities.add("builtin_buffer")
            elif identity == "builtin_buffer" and name == "from":
                identities.add("builtin_buffer_from")
            elif identity == "buffer_namespace" and name == "Buffer":
                identities.add("builtin_buffer")
            elif identity == "child_process_namespace" and name in _CHILD_PROCESS_METHODS:
                identities.add(f"child_process:{name}")
            elif identity == "vm_namespace" and name in _VM_EXEC_METHODS:
                identities.add(f"vm:{name}")
            elif identity == "bun_namespace" and name in _BUN_EXEC_METHODS:
                identities.add(f"bun:{name}")
            elif identity == "deno_namespace" and name == "Command":
                identities.add("deno:Command")
            elif identity == "os_namespace" and name == "homedir":
                identities.add("os:homedir")
            elif identity in {"fs_namespace", "fs_promises_namespace"} and name in _FS_READ_METHODS:
                prefix = "fs_promises" if identity == "fs_promises_namespace" else "fs"
                identities.add(f"{prefix}:read")
            elif identity in {"fs_namespace", "fs_promises_namespace"} and name in _FS_WRITE_METHODS:
                identities.add(f"fs_write:{name}")
            elif identity == "fs_namespace" and name == "promises":
                identities.add("fs_promises_namespace")
            elif identity == "axios_namespace" and name in _AXIOS_METHODS:
                identities.add(f"network:axios.{name}")
            elif identity == "undici_namespace" and name == "fetch":
                identities.add("network:fetch")
            elif identity == "undici_namespace" and name == "request":
                identities.add("network:undici.request")
            elif identity == "navigator" and name == "sendBeacon":
                identities.add("network:navigator.sendBeacon")
            elif identity == "json_namespace" and name == "stringify":
                identities.add("json_stringify")
            elif identity == "path_namespace" and name in {"join", "resolve"}:
                identities.add("path_join")
            elif identity == "network_response" and name in _RESPONSE_METHODS:
                identities.add("network_response_reader")
            elif identity == "network_response" and name in {"body", "data"}:
                identities.add("network_response")
        if name in {"toString", "valueOf"} and value.origins:
            identities.add("value_preserving")
        return _Value(origins=value.origins, identities=frozenset(identities), strings=value.strings)

    def _resolve(self, scope: int, name: str) -> _Value:
        current: int | None = scope
        while current is not None:
            item = self.scopes[current]
            if name in item.bindings:
                return item.bindings[name]
            if name in item.declared:
                return _Value()
            current = item.parent
        builtins = {
            "Buffer": "builtin_buffer",
            "Bun": "bun_namespace",
            "Deno": "deno_namespace",
            "Function": "builtin_function",
            "JSON": "json_namespace",
            "String": "value_preserving",
            "URLSearchParams": "value_preserving",
            "atob": "builtin_atob",
            "encodeURIComponent": "value_preserving",
            "eval": "builtin_eval",
            "fetch": "network:fetch",
            "global": "global",
            "globalThis": "global",
            "navigator": "navigator",
            "process": "process",
            "require": "builtin_require",
            "window": "global",
        }
        identity = builtins.get(name)
        return _Value(identities=frozenset({identity})) if identity else _Value()

    def _module_value(self, module: str) -> _Value:
        if module in _CHILD_PROCESS_MODULES:
            return _Value(identities=frozenset({"child_process_namespace"}))
        if module in _VM_MODULES:
            return _Value(identities=frozenset({"vm_namespace"}))
        if module in _OS_MODULES:
            return _Value(identities=frozenset({"os_namespace"}))
        if module in _FS_MODULES:
            return _Value(identities=frozenset({"fs_namespace"}))
        if module in _FS_PROMISE_MODULES:
            return _Value(identities=frozenset({"fs_promises_namespace"}))
        if module == "axios":
            return _Value(identities=frozenset({"axios_namespace", "network:axios.request"}))
        if module in _FETCH_MODULES:
            return _Value(identities=frozenset({"network:fetch"}))
        if module == "undici":
            return _Value(identities=frozenset({"undici_namespace"}))
        if module in {"buffer", "node:buffer"}:
            return _Value(identities=frozenset({"buffer_namespace"}))
        if module in _PATH_MODULES:
            return _Value(identities=frozenset({"path_namespace"}))
        return _Value()

    @staticmethod
    def _module_default(module: str, namespace: _Value) -> _Value:
        if module in _FETCH_MODULES:
            return _Value(identities=frozenset({"network:fetch"}))
        return namespace

    def _assign(self, scope: int, name: str, value: _Value) -> None:
        self._set_binding(scope, name, value)

    def _set_binding(self, scope: int, name: str, value: _Value) -> None:
        if not name:
            return
        self.scopes[scope].bindings[name] = value

    def _advance(self, value: _Value) -> _Value:
        # Object values share nested values, so each distinct one is advanced once.
        return self._advance_shared(value, {})

    def _advance_shared(self, value: _Value, seen: dict[int, _Value]) -> _Value:
        advanced = seen.get(id(value))
        if advanced is None:
            origins = tuple(self._next_hop(origin) for origin in value.origins)
            properties = tuple((key, self._advance_shared(item, seen)) for key, item in value.properties)
            advanced = seen[id(value)] = _Value(origins, value.identities, value.strings, properties)
        return advanced

    def _next_hop(self, origin: _Origin) -> _Origin:
        if origin.hops >= MAX_JAVASCRIPT_DATAFLOW_HOPS:
            raise _AnalysisLimit("JS_DATAFLOW_HOP_LIMIT")
        return replace(origin, hops=origin.hops + 1)

    def _merge(self, values: list[_Value]) -> _Value:
        distinct = list({id(value): value for value in values}.values())
        if len(distinct) == 1 and len(dict(distinct[0].properties)) == len(distinct[0].properties):
            return distinct[0]
        # Objects can share nested values, so each combination is merged once. The cache
        # holds the inputs as well, which keeps their identities valid.
        key = tuple(map(id, distinct))
        if key in self.merged:
            return self.merged[key][1]
        origins = tuple(sorted({origin for value in distinct for origin in value.origins}))
        identities = frozenset(identity for value in distinct for identity in value.identities)
        strings = tuple(dict.fromkeys(string for value in distinct for string in value.strings))
        property_values: dict[str, list[_Value]] = {}
        for value in distinct:
            for name, item in value.properties:
                property_values.setdefault(name, []).append(item)
        if len(property_values) > MAX_VALUE_PROPERTIES:
            merged_items = [(name, item) for name, items in property_values.items() for item in items]
            kept = {name for name, _ in self._over_property_limit(merged_items)}
            property_values = {name: items for name, items in property_values.items() if name in kept}
        origins, strings = self._bounded_facts(origins, strings)
        if not property_values:
            return _Value(origins, identities, strings)
        self.merged_properties += len(property_values)
        if self.merged_properties > _MAX_MERGED_PROPERTIES:
            raise _AnalysisLimit("JS_DATAFLOW_VALUE_LIMIT")
        properties = tuple((name, self._merge(items)) for name, items in property_values.items())
        merged = _Value(origins, identities, strings, properties)
        self.merged[key] = (distinct, merged)
        return merged

    def _bounded_facts(
        self, origins: tuple[_Origin, ...], strings: tuple[str, ...]
    ) -> tuple[tuple[_Origin, ...], tuple[str, ...]]:
        if len(origins) > MAX_VALUE_ORIGINS:
            # Repeated reads of the same kind add nothing to a flow.
            origins = tuple({(item.source_class, item.providers): item for item in reversed(origins)}.values())
            origins = tuple(sorted(origins))
        if len(strings) > MAX_VALUE_STRINGS:
            # A list of ordinary words must not end the analysis. Keep what names a destination or a secret file.
            relevant = [item for item in strings if "://" in item or _is_sensitive_path(item)]
            strings = tuple((relevant + [item for item in strings if item not in relevant])[:MAX_VALUE_STRINGS])
            if len(relevant) > MAX_VALUE_STRINGS:
                raise _AnalysisLimit("JS_DATAFLOW_VALUE_LIMIT")
        if len(origins) > MAX_VALUE_ORIGINS:
            raise _AnalysisLimit("JS_DATAFLOW_VALUE_LIMIT")
        return origins, strings

    @staticmethod
    def _sensitive_only(value: _Value) -> _Value:
        origins = tuple(
            origin for origin in value.origins if origin.source_class in {"credential_file", "sensitive_environment"}
        )
        return _Value(origins=origins)

    @staticmethod
    def _sensitive_classes(value: _Value) -> set[SensitiveSourceClass]:
        classes: set[SensitiveSourceClass] = set()
        for origin in value.origins:
            if origin.source_class == "credential_file":
                classes.add("credential_file")
            elif origin.source_class == "sensitive_environment":
                classes.add("sensitive_environment")
        return classes

    def _properties_value(self, value: _Value, names: frozenset[str]) -> _Value:
        return self._merge([item for key, item in value.properties if key.lower() in names])

    def _authentication_value(self, headers: _Value | None) -> _Value:
        if headers is None:
            return _Value()
        return self._merge([item for key, item in headers.properties if key.lower() in _AUTH_HEADER_NAMES])

    @staticmethod
    def _endpoints(value: _Value) -> tuple[JavascriptEndpoint, ...]:
        endpoints: list[JavascriptEndpoint] = []
        for fragment in value.strings:
            try:
                parsed = urlsplit(fragment)
            except ValueError:
                continue
            scheme = parsed.scheme.lower()
            host = (parsed.hostname or "").lower()
            if scheme not in {"http", "https"} or not host:
                continue
            endpoint = JavascriptEndpoint(scheme, host[:253])
            if endpoint not in endpoints:
                endpoints.append(endpoint)
            if len(endpoints) >= MAX_VALUE_STRINGS:
                break
        return tuple(endpoints)

    def _append_fact(self, target: list[_T], fact: _T) -> None:
        if fact in target:
            return
        if (
            len(self.sources)
            + len(self.networks)
            + len(self.executions)
            + len(self.filesystem_writes)
            + len(self.transforms)
            >= MAX_JAVASCRIPT_DATAFLOW_FACTS
        ):
            raise _AnalysisLimit("JS_DATAFLOW_FACT_LIMIT")
        target.append(fact)

    def _append_flow(self, flow: JavascriptFlowFact) -> None:
        if flow in self.flows:
            return
        if len(self.flows) >= MAX_JAVASCRIPT_DATAFLOW_FLOWS:
            raise _AnalysisLimit("JS_DATAFLOW_FLOW_LIMIT")
        self.flows.append(flow)

    def _statement_end(self, start: int) -> int:
        position = start
        previous = start - 1
        while position < len(self.tokens):
            token = self.tokens[position]
            if token.value == ";":
                return position
            if (
                previous >= start
                and token.line > self.tokens[previous].line
                and self.tokens[previous].value not in _ASI_NON_TERMINATORS
                and token.value not in _ASI_CONTINUATIONS
            ):
                return position
            if token.value in _OPEN_TO_CLOSE and position in self.pairs:
                previous = self.pairs[position]
                position = previous + 1
                continue
            previous = position
            position += 1
        return len(self.tokens)

    def _top_level_token(self, start: int, end: int, value: str) -> int | None:
        position = start
        while position < end:
            token = self.tokens[position]
            if token.value == value:
                return position
            if token.value in _OPEN_TO_CLOSE and position in self.pairs:
                position = self.pairs[position] + 1
                continue
            position += 1
        return None

    def _argument_spans(self, start: int, end: int) -> list[tuple[int, int]]:
        if start >= end:
            return []
        spans: list[tuple[int, int]] = []
        cursor = start
        position = start
        while position < end:
            token = self.tokens[position]
            if token.value == ",":
                spans.append((cursor, position))
                cursor = position + 1
                position += 1
                continue
            if token.value in _OPEN_TO_CLOSE and position in self.pairs:
                position = self.pairs[position] + 1
                continue
            position += 1
        spans.append((cursor, end))
        return spans

    @staticmethod
    def _check_depth(depth: int) -> None:
        if depth > MAX_JAVASCRIPT_DATAFLOW_DEPTH:
            raise _AnalysisLimit("JS_DATAFLOW_DEPTH_LIMIT")


def _exported_value(value: _Value, module: str, seen: dict[int, _Value] | None = None) -> _Value:
    """Pass origins and field precision across modules without exporting API identities."""

    seen = {} if seen is None else seen
    exported = seen.get(id(value))
    if exported is None:
        origins = tuple(
            replace(origin, modules=(*origin.modules, module))
            for origin in value.origins
            if origin.source_class == "obfuscation" and module not in origin.modules
        )
        properties = tuple((key, _exported_value(prop, module, seen)) for key, prop in value.properties)
        identities = frozenset({"local_object"}) if properties else frozenset()
        exported = seen[id(value)] = _Value(origins=origins, identities=identities, properties=properties)
    return exported


class _PackedCodeExtractor(_JavascriptDataflowExtractor):
    """Second pass that only looks for decoded or unpacked values that run as code.

    The general pass reads many nested blocks as object literals and gives up on a file
    when a value grows too large. This pass walks every statement block, function body
    and arrow body once, and drops surplus facts instead of giving up. It reports
    nothing else, so the extra reach cannot change the other flow types.
    """

    def __init__(
        self,
        tokens: tuple[JavascriptToken, ...],
        resolve_import: Callable[[str], _Value] | None = None,
    ) -> None:
        super().__init__(tokens)
        self.resolve_import = resolve_import
        self.exports: dict[str, str] = {}
        self.exports_cut = False
        self.blocks: list[int] = []
        self.block_set: frozenset[int] = frozenset()
        self.functions: dict[int, tuple[int, str]] = {}
        self.returned: set[tuple[int, str]] = set()
        self.staged: dict[str, tuple[_Origin, ...]] = {}
        self.staged_cut = False  # A file was left out, so the result has a gap

    def extract(self) -> JavascriptDataflowResult:
        self._build_structure()
        self._collect_declarations()
        self.blocks = [index for index in sorted(self.brace_scope) if self._is_block(index)]
        self.block_set = frozenset(self.blocks)
        for index in self.blocks:
            if (function := self._function_binding(index)) is not None:
                self.functions[self.brace_scope[index]] = function
        self._walk()
        if self.returned:
            self._walk()  # a helper may be declared below its first use
        flows = _dedupe(self.flows)
        lines = {flow.line for flow in flows}
        return JavascriptDataflowResult(
            executions=tuple(fact for fact in _dedupe(self.executions) if fact.line in lines),
            transforms=_dedupe(self.transforms) if flows else (),
            flows=flows,
            tokens_processed=len(self.tokens),
        )

    def _is_block(self, index: int) -> bool:
        """Tell a statement block or function body from an object literal."""

        if index == 0:
            return True
        previous = self.tokens[index - 1]
        before = self.tokens[index - 2].value if index > 1 else ""
        if previous.kind == "identifier":
            # The last two cases are a TypeScript return type and ``case x: {``.
            return previous.value in _BLOCK_WORDS or (
                before == ":" and index > 2 and self.tokens[index - 3].value == ")"
            )
        if previous.value == ":":
            return before == "default" or (index > 2 and self.tokens[index - 3].value == "case")
        return previous.kind == "punctuation" and previous.value in {")", ";", "{", "}", ">"}

    def _function_binding(self, index: int) -> tuple[int, str] | None:
        """Return the scope and name a function body belongs to; the name may be empty."""

        position = index - 1
        arrow = position > 0 and self.tokens[position].value == ">" and self.tokens[position - 1].value == "="
        if arrow:
            position -= 2
        if position < 0:
            return None
        if self.tokens[position].value == ")" and position in self.pairs:
            position = self.pairs[position] - 1
        elif arrow:
            position -= 1
        else:
            return None
        if position < 0:
            return (0, "") if arrow else None
        name = self.tokens[position]
        if name.value in _CONTROL_WORDS and not arrow:
            return None
        if not arrow and name.kind == "identifier" and name.value != "function":
            return self.scope_at[position], name.value
        while position > 0 and self.tokens[position].value in {"async", "function", "*"}:
            position -= 1
        if position > 0 and self.tokens[position].value == "=" and self.tokens[position - 1].kind == "identifier":
            return self.scope_at[position - 1], self.tokens[position - 1].value
        return 0, ""

    def _walk(self) -> None:
        self._walk_range(0, len(self.tokens))

    def _walk_range(self, start: int, end: int) -> None:
        index = start
        while index < end:
            if index in self.block_set or self.tokens[index].value == "}":
                index += 1
                continue
            following = self._walk_statement(index)
            self._walk_blocks_inside(index, following)
            index = following

    def _walk_blocks_inside(self, start: int, end: int) -> None:
        """Walk the function bodies inside a statement that was read as one expression."""

        position = bisect_left(self.blocks, start)
        while position < len(self.blocks) and self.blocks[position] < end:
            opening = self.blocks[position]
            closing = self.pairs[opening]
            if closing < end:
                self._walk_range(opening + 1, closing)
                position = bisect_left(self.blocks, closing)
            else:
                position += 1

    def _walk_statement(self, index: int) -> int:
        token = self.tokens[index]
        if token.value == "export" and token.kind == "identifier" and self.scope_at[index] == 0:
            return self._process_export(index)
        if token.value == "return" and token.kind == "identifier":
            end = self._statement_end(index + 1)
            self._record_return(index, self._eval_span(index + 1, end, self.scope_at[index], 0))
            return max(index + 1, end)
        if (
            token.kind == "identifier"
            and index + 2 < len(self.tokens)
            and self.tokens[index + 1].value == "+"
            and self.tokens[index + 2].value == "="
        ):
            end = self._statement_end(index + 3)
            scope = self.scope_at[index]
            added = self._eval_span(index + 3, end, scope, 0)
            self._assign(scope, token.value, self._merge([self._resolve(scope, token.value), added]))
            return max(index + 3, end)
        return super()._walk_statement(index)

    def _process_export(self, start: int) -> int:
        """Record explicit named exports without executing module initialization."""

        following = start + 1
        if following >= len(self.tokens):
            return following
        if self.tokens[following].value in {"const", "let", "var"}:
            for first, _end in self._argument_spans(following + 1, self._statement_end(following + 1)):
                if first < len(self.tokens) and self.tokens[first].kind == "identifier":
                    self.exports[self.tokens[first].value] = self.tokens[first].value
            return following
        if self.tokens[following].value in {"async", "function"}:
            position = following + 1
            while position < len(self.tokens) and self.tokens[position].value in {"function", "*"}:
                position += 1
            if position < len(self.tokens) and self.tokens[position].kind == "identifier":
                self.exports[self.tokens[position].value] = self.tokens[position].value
            return following

        if self.tokens[following].value == "{" and following in self.pairs:
            closing = self.pairs[following]
            if closing + 1 == len(self.tokens) or self.tokens[closing + 1].value != "from":
                for first, end in self._argument_spans(following + 1, closing):
                    parts = self.tokens[first:end]
                    if len(parts) == 1 and parts[0].kind == "identifier":
                        self.exports[parts[0].value] = parts[0].value
                    elif len(parts) == 3 and parts[0].kind == parts[2].kind == "identifier" and parts[1].value == "as":
                        self.exports[parts[2].value] = parts[0].value
            return closing + 1
        return following

    def exported_namespace(self, module: str) -> _Value:
        """Return the exports that carry decoded data. ``exports_cut`` tells that there are too many of them."""

        values = ((export, _exported_value(self._resolve(0, local), module)) for export, local in self.exports.items())
        properties = tuple((export, value) for export, value in values if value.origins or value.properties)
        if not any(value.origins for _, value in properties):
            return _Value()
        self.exports_cut = len(properties) > MAX_VALUE_PROPERTIES
        return _Value(identities=frozenset({"local_module"}), properties=properties[:MAX_VALUE_PROPERTIES])

    def _import_value(self, module: str, start: int) -> _Value:
        value = super()._import_value(module, start)
        if not value.identities and self.resolve_import is not None and self.scope_at[start] == 0:
            value = self.resolve_import(module)
        return value

    @staticmethod
    def _module_default(module: str, namespace: _Value) -> _Value:
        if "local_module" in namespace.identities:
            return namespace.property("default") or _Value()
        return _JavascriptDataflowExtractor._module_default(module, namespace)

    def _statement_end(self, start: int) -> int:
        """Also stop at the brace that closes the block around the statement."""

        end = super()._statement_end(start)
        closing = self._top_level_token(start, end, "}")
        return end if closing is None else closing

    def _record_return(self, index: int, value: _Value) -> None:
        origins = self._decoded_origins(value)
        scope: int | None = self.scope_at[index]
        while origins and scope is not None:
            if scope in self.functions:
                owner, name = self.functions[scope]
                if name:
                    self.returned.add((owner, name))
                    self._set_binding(owner, name, self._merge([self._resolve(owner, name), _Value(origins=origins)]))
                return
            scope = self.scopes[scope].parent

    @staticmethod
    def _decoded_origins(value: _Value) -> tuple[_Origin, ...]:
        return tuple(origin for origin in value.origins if origin.source_class == "obfuscation")

    def _is_plain_assignment(self, index: int) -> bool:
        if super()._is_plain_assignment(index):
            return True
        # Without semicolons, or after ``if (...)``, the previous token does not end a statement.
        if self.tokens[index].kind != "identifier" or index + 2 >= len(self.tokens) or index == 0:
            return False
        previous = self.tokens[index - 1]
        return (
            self.tokens[index + 1].value == "="
            and self.tokens[index + 2].value not in {"=", ">"}
            and (previous.value in {")", "else"} or previous.line < self.tokens[index].line)
            and previous.value not in _ASI_NON_TERMINATORS
        )

    def _assign(self, scope: int, name: str, value: _Value) -> None:
        """Bind in the declaring scope. A nested block may not run, so the old value stays possible."""

        owner: int | None = scope
        while owner is not None and name not in self.scopes[owner].declared:
            owner = self.scopes[owner].parent
        owner = owner or 0
        if owner != scope and (previous := self.scopes[owner].bindings.get(name)) is not None:
            value = self._merge([previous, value])
        self._set_binding(owner, name, value)

    def _parse_atom(self, start: int, end: int, scope: int, depth: int) -> tuple[_Value, int]:
        if start < end and start in self.block_set:
            return _Value(), min(end, self.pairs[start] + 1)  # walked on its own
        value, following = super()._parse_atom(start, end, scope, depth)
        if start < end and self.tokens[start].value == "[" and following == self.pairs.get(start, -1) + 1:
            numbers = 0
            for position in range(start + 1, following - 1):
                text = self.tokens[position].value
                if text[:1].isdigit():
                    numbers += 1
                elif text != ",":
                    return value, following
            if numbers:
                value = replace(value, identities=value.identities | {"byte_list"})
        return value, following

    def _resolve(self, scope: int, name: str) -> _Value:
        value = super()._resolve(scope, name)
        if value.identities or value.origins:
            return value
        if name == "import":
            return _Value(identities=frozenset({"builtin_require"}))
        if name == "TextDecoder":
            return _Value(identities=frozenset({"text_decoder"}))
        return value

    def _module_value(self, module: str) -> _Value:
        if module in _ZLIB_MODULES:
            return _Value(identities=frozenset({"zlib_namespace"}))
        if module in _UTIL_MODULES:
            return _Value(identities=frozenset({"util_namespace"}))
        return super()._module_value(module)

    def _member(self, value: _Value, name: str, line: int) -> _Value:
        if value.identities & {"local_module", "local_object"} and value.property(name) is None:
            return _Value()
        member = super()._member(value, name, line)
        identities = set(member.identities)
        if name in _TEXT_METHODS and value.origins and value.property(name) is None:
            identities.add("value_preserving")
        if "json_namespace" in value.identities and name == "parse":
            identities.add("json_parse")
        if "zlib_namespace" in value.identities and name in _ZLIB_UNPACK_METHODS:
            identities.add("zlib_unpack")
        if "zlib_namespace" in value.identities and name in _ZLIB_CALLBACK_METHODS:
            identities.add("zlib_callback")
        if "util_namespace" in value.identities and name == "promisify":
            identities.add("promisify")
        if "text_decoder" in value.identities and name == "decode":
            identities.add("value_preserving")
        if "builtin_buffer" in value.identities and name == "concat":
            identities.add("value_preserving")
        return replace(member, identities=frozenset(identities))

    def _call_value(self, callee: _Value, canonical: str, args: list[_Value], line: int) -> _Value:
        identities = callee.identities
        if "builtin_require" in identities and args:
            self._record_staged_execution("require", line, list(args[0].strings[:1]))
        elif "builtin_buffer_from" in identities and args:
            decoded = super()._call_value(callee, canonical, args, line)
            if decoded.origins:
                return decoded
            # Wrapping fetched or decoded bytes in a Buffer does not clean them.
            origins = tuple(item for item in args[0].origins if item.source_class in {"network", "obfuscation"})
            if "byte_list" in args[0].identities:
                origins = (*origins, _Origin("obfuscation", line))
            if len(args) > 1 and "hex" in args[1].strings:
                origins = (*origins, _Origin("obfuscation", line))
            return _Value(origins=origins)
        elif "text_decoder" in identities:
            return callee
        elif "promisify" in identities:
            unpacks = bool(args) and "zlib_callback" in args[0].identities
            return _Value(identities=frozenset({"zlib_unpack"})) if unpacks else _Value()
        elif args and ("zlib_unpack" in identities or ("json_parse" in identities and len(args) == 1)):
            # Parsed or unpacked bytes retain their origin, not the input literal or API identity.
            if "zlib_unpack" in identities:
                return self._unpacked(args[0], line)
            return _Value() if "unpacked_file" in args[0].identities else _Value(origins=args[0].origins)
        elif any(identity.startswith(("child_process:", "bun:")) for identity in identities) and args:
            self._record_staged_command(identities, args, line)
        elif not identities and callee.origins and canonical and "." not in canonical:
            return _Value(origins=callee.origins)  # a local helper that returns decoded data
        return super()._call_value(callee, canonical, args, line)

    def _merge(self, values: list[_Value]) -> _Value:
        merged = super()._merge(values)
        # Joined with data from elsewhere, the bytes are no longer just a file of the package.
        if "unpacked_file" in merged.identities and any(
            value.origins and "unpacked_file" not in value.identities for value in values
        ):
            return replace(merged, identities=merged.identities - {"unpacked_file"})
        return merged

    def _unpacked(self, packed: _Value, line: int) -> _Value:
        """What ``zlib`` returns for *packed*: the same data, and decoded.

        Bytes of unknown origin usually come from a file of the package. Running them as code is
        reported. Writing them to a file again, or reading them as JSON, is how tools ship data.
        """

        origins = packed.origins
        if not self._decoded_origins(packed):
            origins = (*origins, _Origin("obfuscation", line))
        return _Value(origins=origins, identities=frozenset() if packed.origins else frozenset({"unpacked_file"}))

    def _bind_callback(self, callee: _Value, args: list[_Value], start: int, end: int) -> None:
        """Give ``zlib.gunzip(data, (error, result) => {...})`` its second parameter."""

        if "zlib_callback" not in callee.identities or not args:
            return
        first, last = self._argument_spans(start, end)[-1]
        opening = next((index for index in range(first, last) if self.tokens[index].value == "("), None)
        if opening is None:
            return
        parameters = self._parameter_names(opening + 1, self.pairs[opening])
        body = next((index for index in range(self.pairs[opening], last) if index in self.block_set), None)
        if len(parameters) > 1 and body is not None:
            self._set_binding(self.brace_scope[body], parameters[1], self._unpacked(args[0], self.tokens[opening].line))

    def _record_filesystem_write(self, method: str, line: int, args: list[_Value]) -> None:
        if len(args) < 2 or not args[0].strings:
            return
        path = posixpath.normpath(args[0].strings[0])
        if not method.startswith("append"):
            self.staged.pop(path, None)
        if "unpacked_file" in args[1].identities:
            return
        if origins := self._decoded_origins(args[1]):
            if path in self.staged or len(self.staged) < _MAX_STAGED_FILES:
                self.staged[path] = origins
            else:
                self.staged_cut = True

    def _record_staged_command(self, identities: frozenset[str], args: list[_Value], line: int) -> None:
        """Report a child process that starts a file holding decoded bytes."""

        if not self.staged:
            return
        words = [*args[0].strings, *(args[1].strings if len(args) > 1 else ())]
        if identities & {"child_process:exec", "child_process:execSync"}:
            for command in re.split(r"[;&|\n]+", " ".join(words)):
                self._record_staged_execution("child_process", line, command.split())
        else:
            self._record_staged_execution("child_process", line, words)

    def _record_staged_execution(self, api_class: str, line: int, argv: list[str]) -> None:
        if not self.staged or not argv:
            return
        call = interpreter_call(argv)
        path = argv[0] if call is None else argv[call.operand] if call.program == "file" and call.operand else ""
        origins = self.staged.get(posixpath.normpath(path)) if path else None
        if origins:
            self._record_execution(api_class, line, _Value(origins=origins))

    def _record_execution(self, api_class: str, line: int, consumed: _Value) -> None:
        if origins := self._decoded_origins(consumed):
            super()._record_execution(api_class, line, _Value(origins=origins))

    def _process_code(self, method: str, args: list[_Value], consumed: _Value) -> _Value:
        """Drop parsed or unpacked values that a child process only receives as data.

        ``execFile("gcloud", ["config", "set", "project", key.project_id])`` does not run
        the decoded value. ``spawn("node", ["-e", code])`` and ``execSync(config.command)`` do.
        """

        if not args or not consumed.origins:
            return consumed
        program = args[0]
        code = set(program.origins)
        if method in {"exec", "execSync"}:
            if program.strings:
                words = program.strings[0].split(None, 1)
                fixed_program = bool(words) and not program.strings[0][:1].isspace() and words[0][0].isalnum()
                # ``npm run build -- ${target}`` is fixed. ``true; ${code}`` is not.
                if (
                    fixed_program
                    and interpreter_family(posixpath.basename(words[0])) is None
                    and not any(part.rstrip().endswith((";", "&", "|", "(", "`")) for part in program.strings)
                ):
                    code = set()
        else:
            # ``Bun.spawn`` takes the program and its arguments in one array.
            strings = program.strings if len(args) == 1 else args[1].strings
            shell = args[2].property("shell") if len(args) > 2 else None
            known = next((posixpath.basename(value) for value in program.strings[:1]), "")
            if len(args) == 1 and known and interpreter_family(known) is None:
                code = set()
            elif len(args) > 1 and (
                shell is not None
                or _INLINE_PROGRAM_FLAGS.intersection(strings)
                and (not known or interpreter_family(known) is not None or known in {"cmd", "powershell", "pwsh"})
                or interpreter_family(known) is not None
                and not strings
            ):
                code.update(args[1].origins)
        return _Value(origins=tuple(origin for origin in consumed.origins if origin in code))

    def _record_network(self, method_identity: str, line: int, args: list[_Value]) -> _Value:
        return _Value(origins=(_Origin("network", line),), identities=frozenset({"network_response"}))

    def _next_hop(self, origin: _Origin) -> _Origin:
        return origin

    def _bounded_facts(
        self, origins: tuple[_Origin, ...], strings: tuple[str, ...]
    ) -> tuple[tuple[_Origin, ...], tuple[str, ...]]:
        ranked = sorted(origins, key=lambda origin: origin.source_class != "obfuscation")
        return tuple(sorted(ranked[:MAX_VALUE_ORIGINS])), strings[:MAX_VALUE_STRINGS]

    def _over_property_limit(self, properties: list[tuple[str, _Value]]) -> list[tuple[str, _Value]]:
        ranked = sorted(properties, key=lambda item: not item[1].origins)
        return ranked[:MAX_VALUE_PROPERTIES]

    def _append_fact(self, target: list[_T], fact: _T) -> None:
        if len(target) < _MAX_PACKED_FLOWS and fact not in target:
            target.append(fact)

    def _append_flow(self, flow: JavascriptFlowFact) -> None:
        if len(self.flows) < _MAX_PACKED_FLOWS and flow not in self.flows:
            self.flows.append(flow)


def _with_packed_flows(result: JavascriptDataflowResult, packed: JavascriptDataflowResult) -> JavascriptDataflowResult:
    """Add the packed-code flows that the general pass did not reach."""

    flows = tuple(flow for flow in packed.flows if flow not in result.flows)
    if not flows:
        return result
    lines = {flow.line for flow in flows}
    executions = tuple(fact for fact in packed.executions if fact.line in lines and fact not in result.executions)
    transforms = tuple(fact for fact in packed.transforms if fact not in result.transforms)
    return replace(
        result,
        executions=result.executions + executions,
        transforms=result.transforms + transforms,
        flows=result.flows + flows,
    )


def analyze_javascript_dataflow(source: str) -> JavascriptDataflowResult:
    """Extract bounded same-file JS/TS facts without partial results on failure."""

    return _analyze_javascript(source)[0]


def _analyze_javascript(
    source: str,
    module: str = "",
    resolve_import: Callable[[str], _Value] | None = None,
) -> tuple[JavascriptDataflowResult, _Value]:
    encoded_size = len(source.encode("utf-8", errors="ignore"))
    # Packed loaders can have a large string but few tokens. Raise only the byte
    # cap for likely packed VM loaders; token and complexity caps still apply.
    if encoded_size > MAX_JAVASCRIPT_DATAFLOW_BYTES and (
        encoded_size > _MAX_PACKED_VM_FILE_BYTES
        or not any(method in source for method in _VM_EXEC_METHODS)
        or not any(method in source for method in _ZLIB_UNPACK_METHODS)
    ):
        return JavascriptDataflowResult(complete=False, error_codes=("JS_DATAFLOW_FILE_LIMIT",)), _Value()
    expanded_source, template_error = _expand_template_literals(source)
    if template_error is not None:
        return JavascriptDataflowResult(complete=False, error_codes=(template_error,)), _Value()
    tokenization = tokenize_javascript(expanded_source, max_tokens=MAX_JAVASCRIPT_DATAFLOW_TOKENS)
    if not tokenization.complete:
        return (
            JavascriptDataflowResult(
                complete=False,
                error_codes=tuple(f"JS_DATAFLOW_{code.removeprefix('JS_')}" for code in tokenization.error_codes),
                tokens_processed=len(tokenization.tokens),
            ),
            _Value(),
        )
    packed = JavascriptDataflowResult()
    packed_exports = _Value()
    packed_error = export_error = staged_error = ""
    if _DECODE_MARKER_RE.search(source) or (resolve_import is not None and _RELATIVE_IMPORT_RE.search(source)):
        try:
            packed_extractor = _PackedCodeExtractor(tokenization.tokens, resolve_import)
            packed = packed_extractor.extract()
            packed_exports = packed_extractor.exported_namespace(module)
            export_error = "JS_DATAFLOW_EXPORT_LIMIT" if packed_extractor.exports_cut else ""
            staged_error = "JS_DATAFLOW_STAGED_FILE_LIMIT" if packed_extractor.staged_cut else ""
        except _AnalysisLimit as error:
            packed_error = error.code
        except (MemoryError, RecursionError):
            packed_error = "JS_DATAFLOW_RUNTIME_LIMIT"
        if packed_error:
            packed = JavascriptDataflowResult()
    try:
        general = _with_packed_flows(_JavascriptDataflowExtractor(tokenization.tokens).extract(), packed)
        return replace(
            general, error_codes=tuple(filter(None, (packed_error, export_error, staged_error)))
        ), packed_exports
    except (MemoryError, RecursionError):
        error_code = "JS_DATAFLOW_RUNTIME_LIMIT"
    except _AnalysisLimit as error:
        error_code = error.code
    if packed.flows:
        # A limit in the general pass does not invalidate the facts of the complete packed-code pass.
        return replace(packed, error_codes=(error_code,)), packed_exports
    return (
        JavascriptDataflowResult(
            complete=False,
            error_codes=tuple(dict.fromkeys(code for code in (error_code, packed_error) if code)),
            tokens_processed=len(tokenization.tokens),
        ),
        packed_exports,
    )


def analyze_javascript_package(sources: Mapping[str, str]) -> dict[str, JavascriptDataflowResult]:
    """Resolve literal relative ES imports to exact paths already loaded from the skill.

    Only explicit named exports transmit decoded values. Resource limits and
    circular imports leave the independent file analysis available.
    """

    if len(sources) > _MAX_PACKAGE_MODULES or sum(map(len, sources.values())) > _MAX_PACKAGE_SOURCE_CHARS:
        return {
            path: _stopped_at_import(analyze_javascript_dataflow(content))
            if _RELATIVE_IMPORT_RE.search(content)
            else analyze_javascript_dataflow(content)
            for path, content in sources.items()
        }

    cache: dict[str, tuple[JavascriptDataflowResult, _Value]] = {}
    active: list[str] = []
    cyclic: set[str] = set()
    too_deep: set[str] = set()

    def analyze(module: str) -> tuple[JavascriptDataflowResult, _Value]:
        if module not in cache:
            active.append(module)
            try:
                result, exports = _analyze_javascript(sources[module], module, lambda spec: resolve(module, spec))
                if module in cyclic:
                    result = analyze_javascript_dataflow(sources[module])
                    exports = _Value()
                cache[module] = result, exports
            finally:
                active.pop()
        return cache[module]

    def resolve(module: str, specifier: str) -> _Value:
        if (
            not specifier.startswith(("./", "../"))
            or specifier.endswith("/")
            or any(character in specifier for character in "?#%\\\x00")
        ):
            return _Value()
        target = posixpath.normpath(posixpath.join(posixpath.dirname(module), specifier))
        if target.startswith(("../", "/")) or target not in sources:
            return _Value()
        if target in active:
            cyclic.update(active[active.index(target) :])
            return _Value()
        if len(active) >= _MAX_PACKAGE_IMPORT_DEPTH:
            too_deep.add(module)
            return _Value()
        return analyze(target)[1]

    results = {module: analyze(module)[0] for module in sorted(sources)}
    return {module: _stopped_at_import(result) if module in too_deep else result for module, result in results.items()}


def _stopped_at_import(result: JavascriptDataflowResult) -> JavascriptDataflowResult:
    return replace(result, error_codes=(*result.error_codes, "JS_DATAFLOW_IMPORT_LIMIT"))


__all__ = [
    "JavascriptDataflowResult",
    "JavascriptEndpoint",
    "JavascriptExecutionFact",
    "JavascriptFilesystemFact",
    "JavascriptFlowFact",
    "JavascriptNetworkFact",
    "JavascriptSourceFact",
    "JavascriptTransformFact",
    "MAX_JAVASCRIPT_DATAFLOW_BINDINGS",
    "MAX_JAVASCRIPT_DATAFLOW_BYTES",
    "MAX_JAVASCRIPT_DATAFLOW_CALLS",
    "MAX_JAVASCRIPT_DATAFLOW_DEPTH",
    "MAX_JAVASCRIPT_DATAFLOW_FACTS",
    "MAX_JAVASCRIPT_DATAFLOW_FLOWS",
    "MAX_JAVASCRIPT_DATAFLOW_HOPS",
    "MAX_JAVASCRIPT_DATAFLOW_SCOPES",
    "MAX_JAVASCRIPT_DATAFLOW_TOKENS",
    "analyze_javascript_dataflow",
    "analyze_javascript_package",
]
