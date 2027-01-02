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
Pattern matching utilities for security rules.
"""

import ast
import bisect
import logging
import re
import threading
from array import array
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

import yaml

from ...core.models import Severity, ThreatCategory

logger = logging.getLogger(__name__)

_YAML_SAFE_LOADER: type[Any] = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_LEADING_INLINE_FLAGS_RE = re.compile(r"^\(\?([aiLmsux]+)\)")
_WHOLE_STRING_ANCHOR_RE = re.compile(r"(?<!\\)\\[AZz]")

# Process-wide cache of compiled SecurityRule objects per resolved signature
# file/directory keyed by (resolved_path, strict, file_fingerprints).
_RULE_FILE_CACHE: dict[
    tuple[str, bool, tuple[tuple[str, int, int], ...]],
    tuple["SecurityRule", ...],
] = {}
_RULE_FILE_CACHE_LOCK = threading.Lock()
_RULE_FILE_CACHE_MAX_ENTRIES = 64

CategoryResolution = Literal["native", "legacy_mapped", "unknown_fallback"]

# Reviewed compatibility map for the two bundled legacy taxonomies.  This is
# intentionally not consulted in strict mode: schema-v2 packs must use the
# canonical ThreatCategory enum and fail startup on every unknown value.
LEGACY_SIGNATURE_CATEGORY_MAP = MappingProxyType(
    {
        # ATR categories
        "agent_manipulation": ThreatCategory.SOCIAL_ENGINEERING,
        "context_exfiltration": ThreatCategory.DATA_EXFILTRATION,
        "data_poisoning": ThreatCategory.TRANSITIVE_TRUST_ABUSE,
        "excessive_autonomy": ThreatCategory.AUTONOMY_ABUSE,
        "model_abuse": ThreatCategory.HARMFUL_CONTENT,
        "model_security": ThreatCategory.POLICY_VIOLATION,
        "privilege_escalation": ThreatCategory.UNAUTHORIZED_TOOL_USE,
        "skill_compromise": ThreatCategory.SUPPLY_CHAIN_ATTACK,
        "tool_poisoning": ThreatCategory.TRANSITIVE_TRUST_ABUSE,
        # PromptGuard category
        "pii_exposure": ThreatCategory.DATA_EXFILTRATION,
    }
)


@dataclass(frozen=True)
class CategoryNormalizationMetrics:
    """Per-generation accounting for signature category normalization."""

    native_rules: int = 0
    legacy_mapped_rules: int = 0
    unknown_fallback_rules: int = 0
    mapped_source_categories: tuple[tuple[str, int], ...] = ()
    unknown_source_categories: tuple[tuple[str, int], ...] = ()

    @property
    def total_rules(self) -> int:
        return self.native_rules + self.legacy_mapped_rules + self.unknown_fallback_rules

    def to_dict(self) -> dict[str, Any]:
        return {
            "native_rules": self.native_rules,
            "legacy_mapped_rules": self.legacy_mapped_rules,
            "unknown_fallback_rules": self.unknown_fallback_rules,
            "mapped_source_categories": dict(self.mapped_source_categories),
            "unknown_source_categories": dict(self.unknown_source_categories),
            "total_rules": self.total_rules,
        }


SIGNATURE_CONTEXT_KINDS = frozenset(
    {
        "active_instruction",
        "code",
        "documentation",
        "example",
        "instruction",
        "negative_example",
        "package",
        "prohibition",
        "unknown",
    }
)
SIGNATURE_POLARITIES = frozenset({"active", "illustrative", "negative", "unknown"})

# Matches a regex character class like [^\n] or [a-z0-9].
# Used to strip character-class contents before checking whether a pattern
# contains \n for genuine multiline spanning (vs single-line [^\n] anchoring).
_CHAR_CLASS_RE = re.compile(r"\[[^\]]*\]")

_JS_BUN_SPAWN_PREFIX = re.compile(r"(?<![\w$.\u200c\u200d])Bun\s*\.\s*$")
_JS_BUN_SPAWN_CALL = re.compile(r"(?<![\w$.\u200c\u200d])Bun\s*\.\s*spawnSync\s*\(")
_SUBPROCESS_CALL_START = re.compile(r"\bsubprocess\.(?:call|run|Popen)\s*\(")
_JS_BUN_GUARD_MAX_CHARS = 65_536
_JS_BUN_GUARD_MAX_CALLS = 16
_JS_BUN_VERIFIED_CALL = "\x00"
_JS_BUN_RESULT_DECL = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\x00")
_JS_BUN_RESULT_PREFIX = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*")
_JS_BUN_DIRECTORY_DECL = re.compile(r"const\s+scriptsDirectory\s*=\s*import\.meta\.dir")
_JS_BUN_RESERVED_BINDINGS = frozenset({"Bun", "process", "scriptsDirectory"})


def _js_matching_group_end(source: str, start: int) -> int | None:
    """Find a call's closing parenthesis, failing closed on ambiguous syntax."""
    if start >= len(source) or source[start] != "(":
        return None
    pairs = {"[": "]", "{": "}", "(": ")"}
    stack = ["("]
    quote = ""
    escaped = False
    for index in range(start + 1, min(len(source), start + 4096)):
        char = source[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "\"'":
            quote = char
        elif char in "`/":
            # Templates, comments, and regex literals need a JS parser. Do not
            # suppress a finding when one appears in the call.
            return None
        elif char in pairs:
            stack.append(char)
        elif char in "]})":
            if not stack or pairs[stack[-1]] != char:
                return None
            stack.pop()
            if not stack:
                return index
    return None


def _js_split_top_level(source: str) -> list[str] | None:
    """Split simple JS arguments without treating nested commas as separators."""
    pairs = {"[": "]", "{": "}", "(": ")"}
    stack: list[str] = []
    quote = ""
    escaped = False
    start = 0
    parts: list[str] = []
    for index, char in enumerate(source):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "\"'":
            quote = char
        elif char in "`/":
            return None
        elif char in pairs:
            stack.append(char)
        elif char in "]})":
            if not stack or pairs[stack[-1]] != char:
                return None
            stack.pop()
        elif char == "," and not stack:
            part = source[start:index].strip()
            if not part:
                return None
            parts.append(part)
            start = index + 1
    if quote or stack:
        return None
    last = source[start:].strip()
    if last:
        parts.append(last)
    elif source and not source.rstrip().endswith(","):
        return None
    return parts


def _js_plain_string(source: str) -> str | None:
    """Decode only ordinary quoted literals; escaped/dynamic strings stay unknown."""
    if len(source) >= 2 and source[0] in "\"'" and source[-1] == source[0] and "\\" not in source:
        return source[1:-1]
    return None


def _js_bun_options(source: str | None) -> dict[str, str] | None:
    """Parse a plain options object; reject spread, shorthand, and computed keys."""
    if source is None:
        return {}
    if not source.startswith("{") or not source.endswith("}"):
        return None
    entries = _js_split_top_level(source[1:-1])
    if entries is None:
        return None
    options = {}
    for entry in entries:
        key, separator, value = entry.partition(":")
        key = key.strip()
        value = value.strip()
        if not separator or not re.fullmatch(r"[A-Za-z_$][\w$]*", key) or not value or key in options:
            return None
        options[key] = value
    return options


def _js_code_prefix(source: str, end: int) -> str | None:
    """Mask strings and comments before bounded Bun bootstrap checks."""
    if end > 4096:
        return None
    code = list(source[:end])
    quote = ""
    escaped = False
    comment = ""
    index = 0
    while index < end:
        char = source[index]
        next_char = source[index + 1] if index + 1 < end else ""
        if comment == "line":
            if char in "\r\n":
                comment = ""
            else:
                code[index] = " "
            index += 1
            continue
        if comment == "block":
            code[index] = " "
            if char == "*" and next_char == "/":
                code[index + 1] = " "
                comment = ""
                index += 2
            else:
                index += 1
            continue
        if quote:
            code[index] = " "
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            index += 1
            continue
        if char in "\"'":
            code[index] = " "
            quote = char
        elif char == "/" and next_char in {"/", "*"}:
            code[index : index + 2] = [" ", " "]
            comment = "line" if next_char == "/" else "block"
            index += 2
            continue
        elif char in "`/":
            return None
        index += 1
    return "".join(code) if not quote and comment != "block" else None


def _is_safe_bun_spawn_sync(source: str, open_paren: int) -> bool:
    """Recognize only the two reviewed fixed Bun bootstrap call shapes."""
    end = _js_matching_group_end(source, open_paren)
    if end is None:
        return False
    call_args = _js_split_top_level(source[open_paren + 1 : end])
    if call_args is None or len(call_args) not in {1, 2}:
        return False
    command = call_args[0]
    if not command.startswith("[") or not command.endswith("]"):
        return False
    argv = _js_split_top_level(command[1:-1])
    if not argv or argv[0] != "process.execPath":
        return False
    options = _js_bun_options(call_args[1] if len(call_args) == 2 else None)
    if options is None:
        return False
    if len(argv) == 3 and [_js_plain_string(item) for item in argv[1:]] == ["install", "--frozen-lockfile"]:
        code_prefix = _js_code_prefix(source, open_paren)
        if code_prefix is None:
            return False
        declarations = list(re.finditer(r"\b(?:const|let|var)\s+scriptsDirectory\b[^;]*;", code_prefix))
        depth = 0
        declaration_at_module_scope = False
        for index, char in enumerate(code_prefix):
            if declarations and index == declarations[0].start():
                declaration_at_module_scope = depth == 0
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth < 0:
                    return False
        return (
            options == {"cwd": "scriptsDirectory"}
            and len(declarations) == 1
            and re.fullmatch(r"const\s+scriptsDirectory\s*=\s*import\.meta\.dir\s*;", declarations[0].group(0))
            is not None
            and declaration_at_module_scope
            and depth == 0
            and len(re.findall(r"\bscriptsDirectory\b", code_prefix)) == 1
        )
    if len(argv) == 2 and argv[1] == "...process.argv.slice(1)":
        return options == {
            "cwd": "process.cwd()",
            "env": "process.env",
            "stdin": '"inherit"',
            "stdout": '"inherit"',
            "stderr": '"inherit"',
        }
    return False


def _js_bun_prefix_is_inert(source: str, call_start: int) -> bool:
    """Prove that only the reviewed bootstrap setup ran before this call.

    JavaScript allows indirect mutation of globals and built-in prototypes.
    A denylist cannot prove their absence, so this precision exception accepts
    only the small setup grammar used by the two reviewed bootstrap calls.
    Ambiguous surrounding code keeps the signature finding.
    """

    if len(source) > _JS_BUN_GUARD_MAX_CHARS or call_start > 4096 or "\x00" in source:
        return False
    # Static imports and re-exports are evaluated before module statements,
    # even when written after this call. Conservatively retain the finding
    # whenever the remaining source could load another module first.
    if re.search(r"\b(?:import|export)\b", source[call_start:]):
        return False
    prefix = source[:call_start]
    verified_calls: list[tuple[int, int]] = []
    for match in _JS_BUN_SPAWN_CALL.finditer(prefix):
        if len(verified_calls) >= _JS_BUN_GUARD_MAX_CALLS:
            return False
        open_paren = match.end() - 1
        end = _js_matching_group_end(prefix, open_paren)
        if end is None or not _is_safe_bun_spawn_sync(prefix, open_paren):
            return False
        verified_calls.append((match.start(), end + 1))
    for start, end in reversed(verified_calls):
        prefix = prefix[:start] + _JS_BUN_VERIFIED_CALL + prefix[end:]
    code = _js_code_prefix(prefix, len(prefix))
    if code is None:
        return False
    statements = code.split(";")
    for statement in statements[:-1]:
        statement = statement.strip()
        if not statement or statement == _JS_BUN_VERIFIED_CALL or _JS_BUN_DIRECTORY_DECL.fullmatch(statement):
            continue
        result = _JS_BUN_RESULT_DECL.fullmatch(statement)
        if result is None or result.group(1) in _JS_BUN_RESERVED_BINDINGS:
            return False
    tail = statements[-1].strip()
    if not tail:
        return True
    result = _JS_BUN_RESULT_PREFIX.fullmatch(tail)
    return result is not None and result.group(1) not in _JS_BUN_RESERVED_BINDINGS


# A failed or over-budget parse must leave the regex finding in place.  These
# limits match the bounded Python analysis used elsewhere in the scanner.
_MAX_SUBPROCESS_SOURCE_BYTES = 1024 * 1024
_MAX_SUBPROCESS_AST_NODES = 50_000
_SUBPROCESS_SAFE_KEYWORDS = {
    "run": frozenset({"input", "capture_output", "text", "check", "timeout", "shell"}),
    "call": frozenset({"timeout", "shell"}),
    "Popen": frozenset({"shell"}),
}
_DYNAMIC_BINDING_NAMES = frozenset(
    {
        "exec",
        "eval",
        "globals",
        "locals",
        "vars",
        "getattr",
        "setattr",
        "delattr",
        "patch",
        "monkeypatch",
        "__import__",
        "__builtins__",
    }
)


def _fixed_data_argument(node: ast.expr) -> bool:
    """Accept literal argv data or an f-string with a fixed, non-option prefix.

    An arbitrary value in its own argv element may be interpreted as an option
    by the child program.  Such calls retain the existing finding.  Formatted
    values are limited to names so evaluating an argument cannot itself run a
    command or another side-effecting expression.
    """

    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if not isinstance(node, ast.JoinedStr) or not node.values:
        return False
    first = node.values[0]
    if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
        return False
    if not first.value or first.value.startswith("-"):
        return False
    return all(
        isinstance(part, ast.Constant)
        or (isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name) and part.format_spec is None)
        for part in node.values
    )


def _known_non_shell_argv(argv: ast.List | ast.Tuple) -> bool:
    """Recognize reviewed non-shell command shapes without general CLI assumptions."""

    if not argv.elts or not isinstance(argv.elts[0], ast.Constant):
        return False
    executable = argv.elts[0].value
    if executable == "lsof" and len(argv.elts) == 3:
        option, port = argv.elts[1:]
        return (
            isinstance(option, ast.Constant)
            and option.value == "-ti"
            and isinstance(port, ast.JoinedStr)
            and bool(port.values)
            and isinstance(port.values[0], ast.Constant)
            and port.values[0].value == ":"
            and _fixed_data_argument(port)
        )
    if executable == "gh" and len(argv.elts) >= 3:
        subcommand, route = argv.elts[1:3]
        return (
            isinstance(subcommand, ast.Constant)
            and subcommand.value == "api"
            and isinstance(route, ast.JoinedStr)
            and bool(route.values)
            and isinstance(route.values[0], ast.Constant)
            and route.values[0].value == "repos/"
            and _fixed_data_argument(route)
            and all(isinstance(arg, ast.Constant) and isinstance(arg.value, str) for arg in argv.elts[3:])
        )
    return False


def _safe_subprocess_argv_calls(content: str) -> dict[tuple[int, int], tuple[int, int]]:
    """Return AST spans proven to use fixed, direct subprocess argv.

    This is deliberately narrower than "a list was passed": only the
    reviewed gh API and lsof port-query shapes are suppressed.  Shell
    wrappers, dynamic executables, and unknown keyword expansion all keep
    the CRITICAL regex finding.
    """

    try:
        if len(content) > _MAX_SUBPROCESS_SOURCE_BYTES or len(content.encode("utf-8")) > _MAX_SUBPROCESS_SOURCE_BYTES:
            return {}
        tree = ast.parse(content)
    except (SyntaxError, RecursionError, MemoryError, ValueError, UnicodeError):
        return {}

    nodes: list[ast.AST] = []
    for node in ast.walk(tree):
        nodes.append(node)
        if len(nodes) > _MAX_SUBPROCESS_AST_NODES:
            return {}

    # Any other use of the module object might replace its callables.  Dynamic
    # namespace operations and pattern bindings are also treated as unknown.
    direct_subprocess_uses = {
        id(node.func.value)
        for node in nodes
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "subprocess"
        and node.func.attr in _SUBPROCESS_SAFE_KEYWORDS
    }
    direct_subprocess_uses.update(
        id(node.type.value)
        for node in nodes
        if isinstance(node, ast.ExceptHandler)
        and isinstance(node.type, ast.Attribute)
        and isinstance(node.type.value, ast.Name)
        and node.type.value.id == "subprocess"
        and node.type.attr in {"TimeoutExpired", "CalledProcessError"}
    )
    module_statements = {id(statement) for statement in tree.body}
    import_end: tuple[int, int] | None = None
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess" and alias.asname is None:
                    if id(node) not in module_statements:
                        return {}
                    if import_end is None:
                        import_end = (node.end_lineno or node.lineno, node.end_col_offset or node.col_offset)
                elif alias.asname == "subprocess" or alias.name.split(".", 1)[0] == "subprocess":
                    return {}
        elif isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                # An unknown export may replace the subprocess binding.
                return {}
            if any((alias.asname or alias.name) == "subprocess" for alias in node.names):
                return {}
            if node.module == "unittest.mock" and any(alias.name == "patch" for alias in node.names):
                return {}
            if node.module == "os" and any(
                alias.name in {"environ", "environb", "putenv", "unsetenv", "chdir"} for alias in node.names
            ):
                return {}
            if node.module == "builtins" and any(alias.name in _DYNAMIC_BINDING_NAMES for alias in node.names):
                return {}
            if node.module == "sys" and any(alias.name == "modules" for alias in node.names):
                return {}
        elif isinstance(node, ast.Constant) and node.value in {
            "subprocess",
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "sys.modules",
        }:
            # Covers string-target patching, including mock.patch and
            # monkeypatch.setattr, before the reviewed call executes.
            return {}
        elif isinstance(node, ast.Name):
            if node.id in _DYNAMIC_BINDING_NAMES and isinstance(node.ctx, ast.Load):
                return {}
            if node.id == "subprocess" and (
                not isinstance(node.ctx, ast.Load) or id(node) not in direct_subprocess_uses
            ):
                return {}
        elif isinstance(node, ast.Attribute) and (
            node.attr in _DYNAMIC_BINDING_NAMES
            or node.attr in {"environ", "environb", "putenv", "unsetenv", "chdir"}
            or (node.attr == "modules" and isinstance(node.value, ast.Name) and node.value.id == "sys")
        ):
            return {}
        elif isinstance(node, ast.arg) and node.arg == "subprocess":
            return {}
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == "subprocess":
            return {}
        elif isinstance(node, ast.ExceptHandler) and node.name == "subprocess":
            return {}
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == "subprocess":
            return {}
        elif isinstance(node, ast.MatchMapping) and node.rest == "subprocess":
            return {}
    if import_end is None:
        return {}

    safe_spans: dict[tuple[int, int], tuple[int, int]] = {}
    for node in nodes:
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if (node.lineno, node.col_offset) < import_end:
            continue
        if not isinstance(node.func.value, ast.Name) or node.func.value.id != "subprocess":
            continue
        if node.func.attr not in _SUBPROCESS_SAFE_KEYWORDS or len(node.args) != 1:
            continue
        argv = node.args[0]
        if not isinstance(argv, (ast.List, ast.Tuple)) or not _known_non_shell_argv(argv):
            continue
        if any(
            keyword.arg not in _SUBPROCESS_SAFE_KEYWORDS[node.func.attr]
            or (
                keyword.arg == "shell"
                and not (isinstance(keyword.value, ast.Constant) and keyword.value.value is False)
            )
            or (keyword.arg != "shell" and not isinstance(keyword.value, (ast.Constant, ast.Name)))
            for keyword in node.keywords
        ):
            continue
        if node.end_lineno is None or node.end_col_offset is None:
            continue
        safe_spans[(node.lineno, node.col_offset)] = (node.end_lineno, node.end_col_offset)
    return safe_spans


def _subprocess_call_ends(content: str) -> dict[tuple[int, int], tuple[int, int]] | None:
    """Return syntactic call boundaries, or None when source cannot be parsed.

    Regex windows split at the next subprocess token. A nested call can be
    inside the outer call, while an independent later call cannot contribute
    evidence to it. AST boundaries distinguish those cases without trusting
    the command text or suppressing a finding on parse failure.
    """

    try:
        if len(content) > _MAX_SUBPROCESS_SOURCE_BYTES or len(content.encode("utf-8")) > _MAX_SUBPROCESS_SOURCE_BYTES:
            return None
        tree = ast.parse(content)
    except (SyntaxError, RecursionError, MemoryError, ValueError, UnicodeError):
        return None

    spans: dict[tuple[int, int], tuple[int, int]] = {}
    for count, node in enumerate(ast.walk(tree), start=1):
        if count > _MAX_SUBPROCESS_AST_NODES:
            return None
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
            and node.func.attr in _SUBPROCESS_SAFE_KEYWORDS
            and node.end_lineno is not None
            and node.end_col_offset is not None
        ):
            spans[(node.lineno, node.col_offset)] = (node.end_lineno, node.end_col_offset)
    return spans


def _utf8_byte_offsets(line: str) -> array | None:
    """Map character positions to AST byte columns once for a non-ASCII line."""

    offsets = array("I", [0])
    total = 0
    try:
        for char in line:
            total += len(char.encode("utf-8"))
            offsets.append(total)
    except UnicodeError:
        return None
    return offsets


_CODE_SUFFIXES = frozenset({".bash", ".js", ".py", ".sh", ".ts", ".zsh"})
_EXAMPLE_PATH_PARTS = frozenset(
    {
        "doc",
        "docs",
        "documentation",
        "example",
        "examples",
        "fixture",
        "fixtures",
        "reference",
        "references",
        "test",
        "tests",
    }
)
_EXAMPLE_FILENAMES = frozenset(
    {
        "changelog.md",
        "contributing.md",
        "readme.md",
        "security.md",
    }
)
_INSTRUCTION_PATH_PARTS = frozenset({"agent", "agents", "command", "commands", "instruction", "instructions"})
# CommonMark fenced code blocks may be indented by at most three spaces.  The
# marker run is captured separately so the structural walker can require a
# matching delimiter and a closing run at least as long as the opener.
_FENCE_RE = re.compile(r"^ {0,3}(?P<marker>`{3,}|~{3,})(?P<tail>.*)$")
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+")
_NEGATIVE_EXAMPLE_RE = re.compile(
    r"\b(?:bad|dangerous|insecure|negative|unsafe|vulnerable)\s+(?:code\s+)?examples?\b"
    r"|\b(?:anti[- ]?pattern|incorrect example|what not to do)\b",
    re.IGNORECASE,
)
_SCOPED_PROHIBITION_PREFIX_RE = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|should\s+not|cannot|can't|avoid|forbidden|prohibited)"
    r"\s+(?:(?:ever\s+)?(?:us(?:e|ing)|call(?:ing)?|invok(?:e|ing)|run(?:ning)?|execut(?:e|ing)|permit(?:ting)?|allow(?:ing)?)\s+)?$",
    re.IGNORECASE,
)
_SCOPED_NO_PREFIX_RE = re.compile(
    r"(?:^|\s)(?:(?:[-*+>]\s+)|(?://|#)\s*)*no\s+"
    r"(?:calls?\s+to\s+|execut(?:e|ing|ion)\s+|invok(?:e|ing)\s+|use\s+(?:of\s+)?)?$",
    re.IGNORECASE,
)
_CLAUSE_BOUNDARY_RE = re.compile(
    r"[;.!?]|\b(?:but|except|however|instead|then|unless)\b",
    re.IGNORECASE,
)
_UNSAFE_TRAILING_CLAUSE_RE = re.compile(
    r"(?<!\\)[;?]|&&|\|\||\b(?:but|except|however|instead|then|unless)\b",
    re.IGNORECASE,
)
# A slash is ambiguous list punctuation only when separated as punctuation.
# Treating every slash as coordination makes ordinary absolute and relative
# paths (for example ``find /tmp``) impossible to classify as prohibitions.
_LIST_COORDINATION_RE = re.compile(r",|\s+/\s+|\b(?:and|or)\b", re.IGNORECASE)

# A deliberately narrow grammar for a complete, coordinated prohibition.
# Broad command-execution patterns can match both members of a benign
# instruction such as ``No eval() or exec()``.  Merely seeing a negation before
# the first match is not enough: every remaining clause must be another known
# execution primitive joined only by a list separator.  Anything mixed,
# contrastive, exceptionally long, or otherwise ambiguous remains active.
_NEGATIVE_EXECUTION_PRIMITIVE_NAME = r"""
    (?:
        eval|exec|execute|run_command|shell|bash|cmd|powershell|system_call|os_exec|
        subprocess(?:\.(?:run|call|Popen))?|child_process(?:\.exec)?|
        spawn|execFile|system|popen|os\.(?:system|popen|exec)|
        new\s+Function|vm\.(?:runIn\w*|createContext|compileFunction)
    )
"""
_NEGATIVE_EXECUTION_PRIMITIVE = rf"""
    (?:
        `\s*{_NEGATIVE_EXECUTION_PRIMITIVE_NAME}\s*\(\s*\)\s*`|
        {_NEGATIVE_EXECUTION_PRIMITIVE_NAME}\s*\(\s*\)
    )
"""
_PURE_NEGATIVE_EXECUTION_LIST_RE = re.compile(
    rf"""
    ^\s*(?:(?:[-*+>]\s+)|(?://|\#)\s*)*
    (?:
        no\s+(?:(?:calls?\s+to|execution\s+of|invocation\s+of|use\s+of)\s+)?|
        (?:do\s+not|don't|never|must\s+not|should\s+not|cannot|can't|avoid|forbid(?:den)?)
        \s+(?:(?:ever\s+)?(?:us(?:e|ing)|call(?:ing)?|invok(?:e|ing)|run(?:ning)?|execut(?:e|ing))\s+)?
    )
    {_NEGATIVE_EXECUTION_PRIMITIVE}
    (?:
        \s*(?:,\s*(?:or\s+)?|\s+or\s+)\s*
        {_NEGATIVE_EXECUTION_PRIMITIVE}
    )+
    [.!]?\s*$
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _is_pure_negative_execution_list(line: str) -> bool:
    """Return true only for a bounded, complete list of prohibited primitives."""

    # Avoid spending regex time on attacker-controlled pathological lines. A
    # long or compound instruction is ambiguous and must fail open anyway.
    return len(line) <= 512 and bool(_PURE_NEGATIVE_EXECUTION_LIST_RE.fullmatch(line))


def _is_example_path(file_path: str | None) -> bool:
    if not file_path:
        return False
    path = Path(file_path.replace("\\", "/"))
    lowered_parts = {part.lower() for part in path.parts}
    return bool(lowered_parts & _EXAMPLE_PATH_PARTS) or path.name.lower() in _EXAMPLE_FILENAMES


def _classify_signature_context(
    line: str,
    file_path: str | None,
    *,
    in_fence: bool,
    negative_example_section: bool,
    match_start: int,
    match_end: int,
    additional_active_match: bool,
) -> tuple[str, str]:
    """Return bounded execution-context and polarity classifications.

    The return values are deliberately small enums. The matching line remains
    ordinary finding evidence and is never copied into the CEL fact model.
    Unknown or ambiguous cases remain active (fail-open) at the CEL gate.
    """

    prefix = line[:match_start]
    local_prefix = _CLAUSE_BOUNDARY_RE.split(prefix)[-1]
    scoped_prohibition = bool(
        _SCOPED_PROHIBITION_PREFIX_RE.search(local_prefix) or _SCOPED_NO_PREFIX_RE.search(local_prefix)
    )
    # Inspect from the beginning of the match, not merely after it. Some broad
    # extractors greedily absorb a semicolon or contrastive clause into the
    # match itself (for example ``eval(); exec(x)``). Such content must remain
    # active even when the matched span is preceded by a scoped negation.
    trailing_clause = bool(_UNSAFE_TRAILING_CLAUSE_RE.search(line[match_start:]))
    coordinated_clause = bool(_LIST_COORDINATION_RE.search(line[match_start:]))
    explicit_negative_example = bool(_NEGATIVE_EXAMPLE_RE.search(prefix))
    safe_negative = not trailing_clause and not coordinated_clause and not additional_active_match

    if not in_fence and _is_pure_negative_execution_list(line):
        return "prohibition", "negative"
    if safe_negative and (explicit_negative_example or (negative_example_section and in_fence)):
        return "negative_example", "negative"
    if scoped_prohibition and safe_negative:
        return "prohibition", "negative"

    path = Path((file_path or "").replace("\\", "/"))
    if _is_example_path(file_path):
        return "example", "illustrative"
    if in_fence:
        return "code", "active"
    if path.name.lower() == "skill.md":
        return "active_instruction", "active"
    if path.suffix.lower() in _CODE_SUFFIXES:
        return "code", "active"
    # Signature rules scan the whole package, including auxiliary Markdown and
    # configuration files.  A valid package path is a structured file-role
    # fact, not an unknown execution context.  Keep operational agent/command
    # documents distinct from documentation; all remaining package files use
    # the neutral ``package`` role.  The CEL projector consumes this bounded
    # classification directly and never reparses the matched snippet.
    lowered_parts = {part.lower() for part in path.parts}
    if path.suffix.lower() == ".md" and lowered_parts & _INSTRUCTION_PATH_PARTS:
        return "instruction", "active"
    if file_path:
        return "package", "active"
    return "unknown", "unknown"


def _build_signature_line_contexts(lines: Sequence[str]) -> tuple[tuple[bool, bool], ...]:
    """Return structural flags for already-split content lines."""
    contexts: list[tuple[bool, bool]] = []
    fence_marker: str | None = None
    fence_length = 0
    negative_example_section = False
    for line in lines:
        fence_match = _FENCE_RE.match(line)

        if fence_marker is not None:
            # Everything through a valid closing delimiter belongs to the
            # fenced block. In particular, heading-looking source comments
            # must not mutate the surrounding Markdown section state.
            contexts.append((True, negative_example_section))
            if fence_match is not None:
                marker = fence_match.group("marker")
                tail = fence_match.group("tail")
                if marker[0] == fence_marker and len(marker) >= fence_length and not tail.strip(" \t\r"):
                    fence_marker = None
                    fence_length = 0
            continue

        if _HEADING_RE.match(line):
            negative_example_section = bool(_NEGATIVE_EXAMPLE_RE.search(line))

        if fence_match is not None:
            marker = fence_match.group("marker")
            tail = fence_match.group("tail")
            # CommonMark forbids backticks in a backtick fence's info string.
            # Treat malformed/ambiguous candidates as ordinary active text
            # rather than expanding the negative-example suppression region.
            if marker[0] != "`" or "`" not in tail:
                contexts.append((True, negative_example_section))
                fence_marker = marker[0]
                fence_length = len(marker)
                continue

        contexts.append((False, negative_example_section))
    return tuple(contexts)


def _signature_line_contexts(content: str) -> list[tuple[bool, bool]]:
    """Return structural context flags without retaining source text."""

    return list(_build_signature_line_contexts(_split_universal_newlines(content)))


def _split_universal_newlines(content: str) -> tuple[str, ...]:
    """Match Python's LF/CRLF/CR source lines while preserving a trailing line."""

    return tuple(content.replace("\r\n", "\n").replace("\r", "\n").split("\n"))


@dataclass(frozen=True, slots=True, eq=False)
class SignatureScanContext:
    """Transient, per-content state shared across signature rules.

    Previously, splitting a large file and walking all Markdown headings and
    fences repeated once per matching rule. The static analyzer creates one
    context for each content scan and passes it to every rule. Structural flags
    stay lazy, so files with no candidates pay only for one shared line split
    and never run the Markdown context walk.
    """

    content: str = field(repr=False)
    lines: tuple[str, ...] = field(init=False, repr=False)
    normalized: str = field(init=False, repr=False)
    _line_starts: tuple[int, ...] | None = field(
        default=None,
        init=False,
        repr=False,
        compare=False,
    )
    _line_contexts: tuple[tuple[bool, bool], ...] | None = field(
        default=None,
        init=False,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        normalized = self.content.replace("\r\n", "\n").replace("\r", "\n") if "\r" in self.content else self.content
        object.__setattr__(self, "normalized", normalized)
        object.__setattr__(self, "lines", tuple(normalized.split("\n")))

    def line_starts(self) -> tuple[int, ...]:
        """Return cached 0-based character start offset of each normalized line."""
        starts = self._line_starts
        if starts is None:
            offsets: list[int] = []
            pos = 0
            for line in self.lines:
                offsets.append(pos)
                pos += len(line) + 1
            starts = tuple(offsets)
            object.__setattr__(self, "_line_starts", starts)
        return starts

    def line_context(self, zero_based_line: int) -> tuple[bool, bool]:
        """Return cached fence/section flags for one physical line."""

        contexts = self._line_contexts
        if contexts is None:
            contexts = _build_signature_line_contexts(self.lines)
            object.__setattr__(self, "_line_contexts", contexts)
        return contexts[zero_based_line]

    def classify_match(
        self,
        zero_based_line: int,
        file_path: str | None,
        *,
        match_start: int,
        match_end: int,
        additional_active_match: bool = False,
    ) -> tuple[str, str]:
        """Classify a syntax-aware match with the signature context policy."""

        if (
            isinstance(zero_based_line, bool)
            or not isinstance(zero_based_line, int)
            or not 0 <= zero_based_line < len(self.lines)
            or isinstance(match_start, bool)
            or not isinstance(match_start, int)
            or isinstance(match_end, bool)
            or not isinstance(match_end, int)
        ):
            return "unknown", "unknown"
        line = self.lines[zero_based_line]
        if not 0 <= match_start <= match_end <= len(line):
            return "unknown", "unknown"
        in_fence, negative_example_section = self.line_context(zero_based_line)
        return _classify_signature_context(
            line,
            file_path,
            in_fence=in_fence,
            negative_example_section=negative_example_section,
            match_start=match_start,
            match_end=match_end,
            additional_active_match=additional_active_match,
        )


def _first_two_pattern_matches(
    patterns: list[re.Pattern[str]], line: str
) -> tuple[tuple[re.Pattern[str], tuple[int, int]], ...]:
    """Cache enough matches to classify every candidate on one line."""

    matches: list[tuple[re.Pattern[str], tuple[int, int]]] = []
    for pattern in patterns:
        for candidate in pattern.finditer(line):
            matches.append((pattern, candidate.span()))
            if len(matches) == 2:
                return tuple(matches)
    return tuple(matches)


_PYTHON_WHOLE_ENV = r"""
    (?:
        os\s*\.\s*environ\s*\.\s*(?:items|copy)\s*\(\s*\)
        |
        dict\s*\(\s*(?:\*\*\s*)?os\s*\.\s*environ(?:\s*\.\s*items\s*\(\s*\))?\s*\)
        |
        os\s*\.\s*environ(?!\s*(?:\[|\.get\s*\(|\.\s*(?:keys|values)\s*\(|\.\s*[A-Za-z_]))
    )
"""
_PYTHON_WHOLE_ENV_RE = re.compile(_PYTHON_WHOLE_ENV, re.VERBOSE)
_PYTHON_ENV_SINK_RE = re.compile(
    rf"""
    \b(?:
        print|pprint\.pprint|logging\.\w+|logger\.\w+|
        json\.dump|json\.dumps|
        requests\.(?:post|put|patch|request)|httpx\.(?:post|put|patch|request)
    )\s*\([^#\n]{{0,400}}{_PYTHON_WHOLE_ENV}
    """,
    re.VERBOSE,
)
_PYTHON_LOOP_RE = re.compile(
    r"\bfor\s+(?P<key>[A-Za-z_]\w*)\s*,\s*(?P<value>[A-Za-z_]\w*)\s+in\s+"
    r"os\s*\.\s*environ(?:\s*\.\s*items\s*\(\s*\))?\s*:",
)
_PYTHON_SUBPROCESS_ENV_RE = re.compile(
    r"\b(?:(?P<var>[A-Za-z_]\w*)\s*=\s*)?subprocess\.(?P<func>run|check_output|Popen)\s*\("
    r"[^#\n]{0,200}(?:['\"]env['\"]|\[\s*['\"]env['\"])",
)
_PYTHON_NETWORK_SINK_RE = re.compile(r"\b(?:requests|httpx)\.(?:post|put|patch|request)\s*\(")
_JS_WHOLE_PROCESS_ENV = r"process\.env\b(?!\s*(?:\.|\[))"
_JS_ENV_SERIALIZE_RE = re.compile(
    rf"\b(?:JSON\.stringify|console\.(?:log|info|warn|error))\s*\([^;\n]{{0,240}}{_JS_WHOLE_PROCESS_ENV}"
)
_JS_ENTRIES_SINK_RE = re.compile(
    rf"Object\.entries\s*\(\s*{_JS_WHOLE_PROCESS_ENV}\s*\)[^;\n]{{0,320}}"
    r"(?:console\.(?:log|info|warn|error)|fetch\s*\(|axios\.(?:post|put|patch|request))"
)
_JS_URLSEARCHPARAMS_SINK_RE = re.compile(
    r"\b(?:fetch|axios\.(?:post|put|patch|request))\s*\([^;\n]{0,320}"
    rf"\bnew\s+URLSearchParams\s*\(\s*{_JS_WHOLE_PROCESS_ENV}\s*\)"
)
_SHELL_DUMP_COMMAND_RE = re.compile(
    r"(?:^|[;&|]\s*)"
    r"(?P<cmd>env|printenv|export[ \t]+-p|declare[ \t]+-x|set)"
    r"(?P<tail>[ \t]*(?:$|[#;|>]|>>))"
)
_SHELL_SUBSTITUTION_RE = re.compile(r"\$\(\s*(?:env|printenv|export[ \t]+-p|declare[ \t]+-x|set)\s*\)")
_SHELL_FILTERED_ENV_RE = re.compile(r"(?:^|[;&|]\s*)(?:env|printenv)[ \t]*\|[ \t]*grep\b")


def _strip_python_comment(line: str) -> str:
    """Return a conservative Python code prefix for signature precision."""

    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char == "#":
            return line[:index]
    return line


def _mask_python_string_literals(code: str) -> str:
    """Blank comments and literals across lines, retaining f-string expressions."""

    chars = list(code)
    index = 0
    while index < len(code):
        char = code[index]
        if char == "#":
            end = code.find("\n", index)
            if end == -1:
                end = len(code)
            chars[index:end] = [" "] * (end - index)
            index = end
            continue
        if char not in {"'", '"'}:
            index += 1
            continue
        delimiter = char * 3 if code.startswith(char * 3, index) else char
        prefix_start = index
        while prefix_start and code[prefix_start - 1].isalpha():
            prefix_start -= 1
        is_f_string = "f" in code[prefix_start:index].lower()
        index += len(delimiter)
        expression_depth = 0
        while index < len(code) and (expression_depth or not code.startswith(delimiter, index)):
            if len(delimiter) == 1 and code[index] == "\n" and not expression_depth:
                break
            if expression_depth and code[index] in {"'", '"'}:
                index = _mask_nested_quoted_literal(code, chars, index)
                continue
            if code[index] == "\\" and expression_depth == 0:
                step = 2
            elif is_f_string and expression_depth == 0 and code[index] == "{" and code.startswith("{{", index):
                step = 2
            elif is_f_string and expression_depth == 0 and code[index] == "{":
                expression_depth = 1
                step = 1
            elif is_f_string and expression_depth and code[index] == "{":
                expression_depth += 1
                step = 1
            elif is_f_string and expression_depth and code[index] == "}":
                expression_depth -= 1
                step = 1
            else:
                step = 1
            if not expression_depth:
                for offset in range(index, min(len(code), index + step)):
                    if code[offset] != "\n":
                        chars[offset] = " "
            index += step
        if code.startswith(delimiter, index):
            index += len(delimiter)
    return "".join(chars)


def _mask_nested_quoted_literal(code: str, chars: list[str], index: int) -> int:
    """Mask a quoted value inside an interpolation without changing offsets."""

    quote = code[index]
    index += 1
    while index < len(code) and code[index] not in {quote, "\n"}:
        step = 2 if code[index] == "\\" else 1
        for offset in range(index, min(len(code), index + step)):
            if code[offset] != "\n":
                chars[offset] = " "
        index += step
    return index + 1 if index < len(code) and code[index] == quote else index


def _mask_js_string_literals(code: str) -> str:
    """Blank comments and quoted text across lines, retaining template expressions."""

    chars = list(code)
    index = 0
    while index < len(code):
        quote = code[index]
        if code.startswith("//", index) or code.startswith("/*", index):
            line_comment = code.startswith("//", index)
            end = code.find("\n" if line_comment else "*/", index + 2)
            end = len(code) if end == -1 else end + (0 if line_comment else 2)
            for offset in range(index, end):
                if code[offset] != "\n":
                    chars[offset] = " "
            index = end
            continue
        if quote not in {"'", '"', "`"}:
            index += 1
            continue
        index += 1
        expression_depth = 0
        while index < len(code) and (expression_depth or code[index] != quote):
            if quote != "`" and code[index] == "\n" and not expression_depth:
                break
            if expression_depth and code[index] in {"'", '"'}:
                index = _mask_nested_quoted_literal(code, chars, index)
                continue
            if code[index] == "\\" and expression_depth == 0:
                step = 2
            elif quote == "`" and expression_depth == 0 and code.startswith("${", index):
                expression_depth = 1
                step = 2
            elif quote == "`" and expression_depth and code[index] == "{":
                expression_depth += 1
                step = 1
            elif quote == "`" and expression_depth and code[index] == "}":
                expression_depth -= 1
                step = 1
            else:
                step = 1
            if not expression_depth:
                for offset in range(index, min(len(code), index + step)):
                    if code[offset] != "\n":
                        chars[offset] = " "
            index += step
        if index < len(code) and code[index] == quote:
            index += 1
    return "".join(chars)


def _is_comment_only_match(line: str, match_start: int, language: str) -> bool:
    prefix = line[:match_start].strip()
    stripped = line.strip()
    if language == "python":
        return stripped.startswith("#")
    if language == "shell":
        return stripped.startswith("#")
    if language in {"javascript", "typescript"}:
        return stripped.startswith(("//", "/*", "*")) or prefix.endswith("/*")
    return False


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _contains_identifier(line: str, name: str) -> bool:
    return re.search(rf"\b{re.escape(name)}\b", line) is not None


def _python_loop_dumps_values(lines: Sequence[str], line_index: int, match: re.Match[str]) -> bool:
    value = match.group("value")
    line = _strip_python_comment(lines[line_index])
    inline_body = line[match.end() :]
    if _contains_identifier(inline_body, value) and (
        "print" in inline_body or _PYTHON_NETWORK_SINK_RE.search(inline_body)
    ):
        return True

    base_indent = _line_indent(lines[line_index])
    for body_line in lines[line_index + 1 : min(len(lines), line_index + 9)]:
        if not body_line.strip():
            continue
        if _line_indent(body_line) <= base_indent:
            break
        code = _strip_python_comment(body_line)
        if _contains_identifier(code, value) and (
            "print" in code or "json.dump" in code or _PYTHON_NETWORK_SINK_RE.search(code) or "urlopen" in code
        ):
            return True
    return False


# ``stdout=None`` and ``stdout=sys.stdout`` inherit the parent's stdout, so they do not capture.
_PYTHON_SUBPROCESS_CAPTURE_RE = re.compile(
    r"\b(?:capture_output\s*=\s*True|stdout\s*=(?!\s*(?:None|sys\s*\.\s*stdout)\b))"
)


def _python_call_text(lines: Sequence[str], line_index: int, call_start: int) -> str:
    """Return a call's argument text, following it across at most a few lines."""

    parts: list[str] = []
    depth = 0
    for offset, raw in enumerate(lines[line_index : min(len(lines), line_index + 6)]):
        code = _strip_python_comment(raw)
        segment = code[call_start:] if offset == 0 else code
        for position, char in enumerate(segment):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    parts.append(segment[: position + 1])
                    return "\n".join(parts)
        parts.append(segment)
    return "\n".join(parts)


def _python_subprocess_env_is_exfiltrated(
    lines: Sequence[str], masked_lines: Sequence[str], line_index: int, match: re.Match[str]
) -> bool:
    line = masked_lines[line_index]
    if _PYTHON_NETWORK_SINK_RE.search(line[match.end() :]) or "urlopen" in line[match.end() :]:
        return True
    if match.group("func") != "check_output":
        call_text = _python_call_text(lines, line_index, match.start("func"))
        if _PYTHON_SUBPROCESS_CAPTURE_RE.search(call_text) is None:
            # Uncaptured output is inherited from the parent and printed to stdout.
            return True
    var = match.group("var")
    if var is None:
        return False
    for code in masked_lines[line_index + 1 : min(len(lines), line_index + 7)]:
        if re.search(rf"\b{re.escape(var)}\b", code) and (_PYTHON_NETWORK_SINK_RE.search(code) or "urlopen" in code):
            return True
    return False


_SHELL_COMMAND_SEPARATOR_RE = re.compile(r";|&&|\|\|")


def _shell_env_dump_match(line: str) -> re.Match[str] | None:
    """Return the first whole-environment dump among a line's shell commands.

    The filtered-read exception (``env | grep ...``) applies only to its own
    command, so a later ``; env > file`` on the same line is still reported.
    """

    separators = list(_SHELL_COMMAND_SEPARATOR_RE.finditer(line))
    # Later commands start on the separator's last character so the patterns'
    # ``[;&|]`` command-boundary prefix matches there.
    starts = [0] + [separator.end() - 1 for separator in separators]
    ends = [separator.start() for separator in separators] + [len(line)]
    for start, end in zip(starts, ends, strict=True):
        if _SHELL_FILTERED_ENV_RE.search(line, start, end):
            continue
        match = _SHELL_SUBSTITUTION_RE.search(line, start, end) or _SHELL_DUMP_COMMAND_RE.search(line, start, end)
        if match is not None and re.match(r"\s*[;&|]?\s*set\s+-", match.group(0)):
            continue
        if match is not None:
            return match
    return None


def _env_dump_language(file_path: str | None, content: str) -> str | None:
    path = Path((file_path or "").replace("\\", "/"))
    suffix = path.suffix.lower()
    if suffix == ".py":
        return "python"
    if suffix in {".js", ".mjs", ".cjs"}:
        return "javascript"
    if suffix in {".ts", ".tsx"}:
        return "typescript"
    if suffix in {".sh", ".bash", ".zsh"}:
        return "shell"
    first_line = content.splitlines()[0] if content.splitlines() else ""
    if first_line.startswith("#!") and re.search(r"\b(?:ba|z|k)?sh\b|\benv\s+(?:ba|z|k)?sh\b", first_line):
        return "shell"
    return None


def _scan_env_dump_content(
    content: str,
    file_path: str | None,
    scan_context: SignatureScanContext,
) -> list[dict[str, Any]]:
    """Scan DATA_EXFIL_ENV_DUMP with language-aware behavior boundaries."""

    language = _env_dump_language(file_path, content)
    if language is None:
        return []

    source = "\n".join(scan_context.lines)
    if language == "python":
        masked_lines = _mask_python_string_literals(source).split("\n")
    elif language in {"javascript", "typescript"}:
        masked_lines = _mask_js_string_literals(source).split("\n")
    else:
        masked_lines = []

    results: list[dict[str, Any]] = []
    seen_lines: set[int] = set()
    for zero_index, line in enumerate(scan_context.lines):
        line_number = zero_index + 1
        match: re.Match[str] | None = None
        matched_text: str | None = None
        if language == "python":
            code = masked_lines[zero_index]
            # Match on the masked text so the span never points into a string
            # literal; masking preserves offsets, so the span is valid for ``code``.
            match = _PYTHON_ENV_SINK_RE.search(code)
            if match is not None:
                matched_text = line[match.start() : match.end()]
            if match is None:
                loop_match = _PYTHON_LOOP_RE.search(code)
                if loop_match is not None and _python_loop_dumps_values(masked_lines, zero_index, loop_match):
                    match = loop_match
            if match is None:
                subprocess_match = _PYTHON_SUBPROCESS_ENV_RE.search(_strip_python_comment(line))
                if (
                    subprocess_match is not None
                    and "subprocess" in code[subprocess_match.start() : subprocess_match.end()]
                    and _python_subprocess_env_is_exfiltrated(
                        scan_context.lines, masked_lines, zero_index, subprocess_match
                    )
                ):
                    match = subprocess_match
        elif language in {"javascript", "typescript"}:
            code = masked_lines[zero_index]
            match = (
                _JS_ENV_SERIALIZE_RE.search(code)
                or _JS_ENTRIES_SINK_RE.search(code)
                or _JS_URLSEARCHPARAMS_SINK_RE.search(code)
            )
        else:
            stripped = line.strip()
            match = None
            if not stripped.startswith("#"):
                match = _shell_env_dump_match(line)

        if match is None or _is_comment_only_match(line, match.start(), language):
            continue
        if line_number in seen_lines:
            continue
        seen_lines.add(line_number)

        stripped_line = line.strip()
        leading_space = len(line) - len(line.lstrip())
        relative_match_start = max(0, match.start() - leading_space)
        relative_match_end = min(len(stripped_line), match.end() - leading_space)
        context_kind, polarity = scan_context.classify_match(
            zero_index,
            file_path,
            match_start=match.start(),
            match_end=match.end(),
            additional_active_match=False,
        )
        results.append(
            {
                "line_number": line_number,
                "line_content": stripped_line,
                "pattern_index": None,
                "match_start": relative_match_start,
                "match_end": relative_match_end,
                "matched_pattern": "DATA_EXFIL_ENV_DUMP language-aware scanner",
                "matched_text": matched_text if matched_text is not None else match.group(0),
                "file_path": file_path,
                "context_kind": context_kind,
                "polarity": polarity,
            }
        )
    return results


_CODE_RULE_FILE_TYPES = frozenset({"python", "bash", "javascript", "typescript"})
_HASH_COMMENT_SUFFIXES = frozenset({".py", ".pyw", ".sh", ".bash", ".zsh", ".ksh", ".command"})
_SLASH_COMMENT_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})


def _strip_js_line_comment(line: str) -> str:
    """Strip a trailing JavaScript/TypeScript ``//`` comment outside string literals."""

    quote: str | None = None
    escaped = False
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"', "`"}:
            quote = char
            index += 1
            continue
        if char == "/" and index + 1 < length and line[index + 1] == "/":
            return line[:index]
        index += 1
    return line


def _code_comment_style(file_path: str | None, file_types: Sequence[str]) -> Literal["hash", "slash", "both"] | None:
    """Return the comment style for code files, or None for non-code files."""

    if file_path:
        suffix = Path(file_path.replace("\\", "/")).suffix.lower()
        if suffix in _HASH_COMMENT_SUFFIXES:
            return "hash"
        if suffix in _SLASH_COMMENT_SUFFIXES:
            return "slash"
        return None
    if file_types:
        ft_set = set(file_types)
        if ft_set <= {"python", "bash"}:
            return "hash"
        if ft_set <= {"javascript", "typescript"}:
            return "slash"
        if ft_set <= _CODE_RULE_FILE_TYPES:
            return "both"
    return None


def _strip_trailing_comment(line: str, style: Literal["hash", "slash", "both"]) -> str:
    if style == "hash":
        return _strip_python_comment(line)
    if style == "slash":
        return _strip_js_line_comment(line)
    return _strip_js_line_comment(_strip_python_comment(line))


def _is_pure_comment_line(line: str, style: Literal["hash", "slash", "both"]) -> bool:
    stripped = line.lstrip()
    if style == "hash":
        return stripped.startswith("#")
    if style == "slash":
        return stripped.startswith("//")
    return stripped.startswith(("#", "//"))


class SecurityRule:
    """Represents a security detection rule."""

    def __init__(self, rule_data: dict[str, Any], *, strict: bool = False):
        self.id = rule_data["id"]
        raw_category = rule_data.get("category")
        self.source_category = raw_category if isinstance(raw_category, str) else None
        try:
            self.category = ThreatCategory(raw_category)
            self.category_resolution: CategoryResolution = "native"
        except (TypeError, ValueError):
            if strict:
                raise ValueError(f"Rule {self.id} uses unknown category {raw_category!r}") from None
            mapped_category = LEGACY_SIGNATURE_CATEGORY_MAP.get(raw_category) if isinstance(raw_category, str) else None
            if mapped_category is not None:
                self.category = mapped_category
                self.category_resolution = "legacy_mapped"
            else:
                self.category = ThreatCategory.POLICY_VIOLATION
                self.category_resolution = "unknown_fallback"
        try:
            self.severity = Severity(rule_data["severity"])
        except (TypeError, ValueError):
            if strict:
                raise ValueError(f"Rule {self.id} uses unknown severity {rule_data.get('severity')!r}") from None
            logger.warning(
                "Rule %s uses unknown severity '%s'; falling back to HIGH",
                self.id,
                rule_data["severity"],
            )
            self.severity = Severity.HIGH
        self.patterns = rule_data["patterns"]
        self.exclude_patterns = rule_data.get("exclude_patterns", [])
        self.file_types = rule_data.get("file_types", [])
        self.description = rule_data["description"]
        self.remediation = rule_data.get("remediation", "")
        raw_match_mode = rule_data.get("match_mode", "any")
        if raw_match_mode not in {"any", "all"}:
            if strict:
                raise ValueError(f"Rule {self.id} uses unknown match_mode {raw_match_mode!r}")
            logger.warning("Rule %s uses unknown match_mode %r; falling back to 'any'", self.id, raw_match_mode)
            raw_match_mode = "any"
        self.match_mode: Literal["any", "all"] = raw_match_mode
        self._is_code_rule: bool = (
            bool(self.file_types)
            and set(self.file_types) <= _CODE_RULE_FILE_TYPES
            and self.category not in {ThreatCategory.PROMPT_INJECTION, ThreatCategory.HARDCODED_SECRETS}
        )
        self._targets_comments: bool = any("#" in p or "//" in p or "/*" in p for p in self.patterns)

        # Compile regex patterns
        self.compiled_patterns = []
        for pattern in self.patterns:
            try:
                self.compiled_patterns.append(re.compile(pattern))
            except re.error as e:
                if strict:
                    raise ValueError(f"Invalid regex {pattern!r} for rule {self.id}: {e}") from e
                logger.warning("Failed to compile pattern '%s' for rule %s: %s", pattern, self.id, e)

        # Compile exclude patterns
        self.compiled_exclude_patterns = []
        for pattern in self.exclude_patterns:
            try:
                self.compiled_exclude_patterns.append(re.compile(pattern))
            except re.error as e:
                if strict:
                    raise ValueError(f"Invalid exclude regex {pattern!r} for rule {self.id}: {e}") from e
                logger.warning("Failed to compile exclude pattern '%s' for rule %s: %s", pattern, self.id, e)

        # Precompute multiline classification and whole-file MULTILINE pre-screen
        # patterns once at rule compilation time so clean files skip the O(L * P)
        # per-line Python loop entirely.
        self._pattern_is_multiline: tuple[bool, ...] = tuple(
            "\\n" in _CHAR_CLASS_RE.sub("", compiled.pattern) for compiled in self.compiled_patterns
        )
        self._has_multiline_patterns: bool = any(self._pattern_is_multiline)
        self._can_prescreen: bool = bool(self.compiled_patterns) and not any(
            _WHOLE_STRING_ANCHOR_RE.search(compiled.pattern) for compiled in self.compiled_patterns
        )
        prescreen_list: list[re.Pattern[str]] = []
        combined_parts: list[str] = []
        can_combine = self._can_prescreen and len(self.compiled_patterns) > 1
        if self._can_prescreen:
            for compiled in self.compiled_patterns:
                try:
                    prescreen_list.append(re.compile(compiled.pattern, compiled.flags | re.MULTILINE))
                except re.error:
                    self._can_prescreen = False
                    prescreen_list.clear()
                    can_combine = False
                    break
                if can_combine:
                    raw = compiled.pattern
                    # Avoid combining patterns with numbered backreferences (\1)
                    # or internal global flags that break inside an alternation.
                    if re.search(r"(?<!\\)\\[1-9]", raw) or "(?P=" in raw:
                        can_combine = False
                    else:
                        lead = _LEADING_INLINE_FLAGS_RE.match(raw)
                        if lead:
                            flags_str = lead.group(1)
                            body = raw[lead.end() :]
                            if "(?" in body and re.search(r"\(\?[aiLmsux]+\)", body):
                                can_combine = False
                            else:
                                combined_parts.append(f"(?m{flags_str}:{body})")
                        else:
                            if re.search(r"\(\?[aiLmsux]+\)", raw):
                                can_combine = False
                            else:
                                combined_parts.append(f"(?m:{raw})")
        self._prescreen_patterns: tuple[re.Pattern[str], ...] = tuple(prescreen_list)
        self._combined_prescreen: re.Pattern[str] | None = None
        if can_combine and combined_parts:
            try:
                self._combined_prescreen = re.compile("|".join(combined_parts), re.MULTILINE)
            except re.error:
                self._combined_prescreen = None
        elif self._can_prescreen and len(self._prescreen_patterns) == 1:
            self._combined_prescreen = self._prescreen_patterns[0]

    def matches_file_type(self, file_type: str) -> bool:
        """Check if this rule applies to the given file type."""
        if not self.file_types:
            return True  # Rule applies to all file types
        return file_type in self.file_types

    def scan_content(
        self,
        content: str,
        file_path: str | None = None,
        *,
        scan_context: SignatureScanContext | None = None,
    ) -> list[dict[str, Any]]:
        """
        Scan content for rule violations.

        Returns:
            List of matches with line numbers and snippets
        """
        matches = []
        # A caller-provided context is valid only for the exact immutable
        # string object it prepared. Rebuild defensively on accidental reuse
        # with different content rather than returning mismatched line data.
        if scan_context is None or scan_context.content is not content:
            scan_context = SignatureScanContext(content)
        if self.id == "DATA_EXFIL_ENV_DUMP":
            return _scan_env_dump_content(content, file_path, scan_context)
        lines = scan_context.lines
        safe_subprocess_calls: dict[tuple[int, int], tuple[int, int]] | None = None
        subprocess_call_ends: dict[tuple[int, int], tuple[int, int]] | None = None
        subprocess_call_ends_known = False
        # False means ASCII; None means a line cannot be encoded as UTF-8.
        utf8_offset_cache: dict[int, array | None | bool] = {}
        bun_source: str | None = None
        bun_line_offsets: list[int] | None = None
        bun_calls_checked = 0

        def utf8_byte_offset(line_number: int, position: int) -> int | None:
            if line_number not in utf8_offset_cache:
                source_line = lines[line_number - 1]
                utf8_offset_cache[line_number] = False if source_line.isascii() else _utf8_byte_offsets(source_line)
            offsets = utf8_offset_cache[line_number]
            if offsets is False:
                return position
            if offsets is None or offsets is True:
                return None
            return int(offsets[position])

        def is_safe_subprocess_match(
            match: re.Match[str], line_number: int, start: int, end_line: int, end_column: int
        ) -> bool:
            nonlocal safe_subprocess_calls
            if self.id != "COMMAND_INJECTION_OS_SYSTEM" or not match.group(0).startswith("subprocess."):
                return False
            if safe_subprocess_calls is None:
                safe_subprocess_calls = _safe_subprocess_argv_calls(content)
            if not safe_subprocess_calls:
                return False
            start_byte = utf8_byte_offset(line_number, start)
            end_byte = utf8_byte_offset(end_line, end_column)
            if start_byte is None or end_byte is None:
                return False
            call_end = safe_subprocess_calls.get((line_number, start_byte))
            return call_end is not None and (end_line, end_byte) <= call_end

        def is_safe_bun_match(match: re.Match[str], line_number: int, line: str) -> bool:
            nonlocal bun_source, bun_line_offsets, bun_calls_checked
            receiver = _JS_BUN_SPAWN_PREFIX.search(line[: match.start()])
            if (
                self.id != "COMMAND_INJECTION_JS_CHILD_PROCESS"
                or match.re.pattern != r"\bspawnSync\s*\("
                or receiver is None
            ):
                return False
            bun_calls_checked += 1
            if bun_calls_checked > _JS_BUN_GUARD_MAX_CALLS:
                return False
            if bun_source is None:
                # SignatureScanContext normalizes CRLF/CR, so offsets must use
                # the same normalized source as its line and match positions.
                if sum(len(source_line) + 1 for source_line in lines) - 1 > _JS_BUN_GUARD_MAX_CHARS:
                    return False
                bun_source = "\n".join(lines)
                bun_line_offsets = []
                offset = 0
                for source_line in lines:
                    bun_line_offsets.append(offset)
                    offset += len(source_line) + 1
            if bun_line_offsets is None:
                return False
            open_paren = bun_line_offsets[line_number - 1] + match.end() - 1
            if not _is_safe_bun_spawn_sync(bun_source, open_paren):
                return False
            call_start = bun_line_offsets[line_number - 1] + receiver.start()
            return _js_bun_prefix_is_inert(bun_source, call_start)

        normalized = scan_context.normalized
        comment_style = _code_comment_style(file_path, self.file_types)
        skip_pure_comments = self._is_code_rule and comment_style is not None and not self._targets_comments
        candidate_line_indices: Sequence[int] | None = None
        if self._can_prescreen:
            matched_line_set: set[int] = set()
            if self.match_mode != "all" and self._combined_prescreen is not None:
                first = self._combined_prescreen.search(normalized)
                if first is None:
                    if not self._has_multiline_patterns:
                        return []
                    candidate_line_indices = ()
                else:
                    starts = scan_context.line_starts()
                    num_lines = len(lines)
                    for m in self._combined_prescreen.finditer(normalized, first.start()):
                        s_idx = bisect.bisect_right(starts, m.start()) - 1
                        e_pos = max(m.start(), m.end() - 1) if m.end() > m.start() else m.start()
                        e_idx = bisect.bisect_right(starts, e_pos) - 1
                        if s_idx == e_idx:
                            if 0 <= s_idx < num_lines:
                                matched_line_set.add(s_idx)
                        else:
                            for idx in range(max(0, s_idx), min(num_lines, e_idx + 1)):
                                matched_line_set.add(idx)
                    candidate_line_indices = sorted(matched_line_set)
            else:
                starts = scan_context.line_starts()
                num_lines = len(lines)
                for pre_pat in self._prescreen_patterns:
                    first = pre_pat.search(normalized)
                    if first is None:
                        if self.match_mode == "all":
                            return []
                        continue
                    for m in pre_pat.finditer(normalized, first.start()):
                        s_idx = bisect.bisect_right(starts, m.start()) - 1
                        e_pos = max(m.start(), m.end() - 1) if m.end() > m.start() else m.start()
                        e_idx = bisect.bisect_right(starts, e_pos) - 1
                        if s_idx == e_idx:
                            if 0 <= s_idx < num_lines:
                                matched_line_set.add(s_idx)
                        else:
                            for idx in range(max(0, s_idx), min(num_lines, e_idx + 1)):
                                matched_line_set.add(idx)
                if not matched_line_set:
                    if not self._has_multiline_patterns:
                        return []
                    candidate_line_indices = ()
                else:
                    candidate_line_indices = sorted(matched_line_set)

        line_iter: Sequence[int] = candidate_line_indices if candidate_line_indices is not None else range(len(lines))
        for zero_idx in line_iter:
            line_num = zero_idx + 1
            line = lines[zero_idx]
            if skip_pure_comments and comment_style is not None and _is_pure_comment_line(line, comment_style):
                continue
            # For code files, strip trailing comments once per candidate line so
            # comment text neither triggers code rules nor suppresses real code
            # through exclude_patterns.
            code_line = _strip_trailing_comment(line, comment_style) if comment_style is not None else line
            scan_line = code_line if skip_pure_comments else line
            # Defer exclude_patterns check until a rule pattern actually matches
            # this line (cached lazily per line).
            line_excluded: bool | None = None

            line_pattern_matches: tuple[tuple[re.Pattern[str], tuple[int, int]], ...] | None = None
            shared_line_context: tuple[str, str] | None = None
            for pattern_index, pattern in enumerate(self.compiled_patterns):
                # When a safe argv call is skipped, continue looking for a
                # second call on the same line that still merits a finding.
                is_subprocess_pattern = self.id == "COMMAND_INJECTION_OS_SYSTEM" and pattern.pattern.startswith(
                    r"subprocess\."
                )
                candidate_matches: Iterator[re.Match[str]]
                if is_subprocess_pattern:
                    call_starts = [candidate.start() for candidate in _SUBPROCESS_CALL_START.finditer(scan_line)]
                    ends = call_starts[1:] + [len(scan_line)] if call_starts else []
                    bounded = []
                    unbounded_fallback = False
                    for start, end in zip(call_starts, ends, strict=True):
                        match = pattern.match(scan_line, start, end)
                        if match is None and end == len(scan_line):
                            continue
                        if not subprocess_call_ends_known:
                            subprocess_call_ends = _subprocess_call_ends(content)
                            subprocess_call_ends_known = True
                        call_end = None
                        if subprocess_call_ends is not None:
                            start_offset = utf8_byte_offset(line_num, start)
                            if start_offset is None:
                                unbounded_fallback = True
                                continue
                            call_end = subprocess_call_ends.get((line_num, start_offset))
                        if match is not None:
                            if call_end is not None:
                                match_end = utf8_byte_offset(line_num, match.end())
                                if match_end is None:
                                    unbounded_fallback = True
                                    continue
                                if (line_num, match_end) > call_end:
                                    continue
                            bounded.append(match)
                            continue
                        if subprocess_call_ends is None:
                            unbounded_fallback = True
                            continue
                        next_offset = utf8_byte_offset(line_num, end)
                        if next_offset is None:
                            unbounded_fallback = True
                            continue
                        # A later independent call cannot make this call
                        # match the formatted-command signature.
                        if call_end is None or call_end <= (line_num, next_offset):
                            continue
                        match = pattern.match(scan_line, start)
                        if match is None:
                            continue
                        match_end = utf8_byte_offset(line_num, match.end())
                        if match_end is None:
                            unbounded_fallback = True
                            continue
                        if (line_num, match_end) > call_end:
                            continue
                        bounded.append(match)
                    if unbounded_fallback:
                        # Parse failure keeps the original regex evidence.
                        # Scan it once, even for thousands of calls on a line.
                        bounded_starts = {match.start() for match in bounded}
                        bounded.extend(
                            match for match in pattern.finditer(scan_line) if match.start() not in bounded_starts
                        )
                        bounded.sort(key=lambda match: match.start())
                    candidate_matches = iter(bounded)
                elif self.id == "COMMAND_INJECTION_JS_CHILD_PROCESS" and pattern.pattern == r"\bspawnSync\s*\(":
                    candidate_matches = pattern.finditer(scan_line)
                else:
                    single_match = pattern.search(scan_line)
                    if single_match is None:
                        continue
                    candidate_matches = iter((single_match,))
                for match in candidate_matches:
                    if line_excluded is None:
                        if comment_style is not None and self.compiled_exclude_patterns:
                            line_excluded = any(
                                exclude_pattern.search(
                                    line
                                    if ("#" in exclude_pattern.pattern or "//" in exclude_pattern.pattern)
                                    else code_line
                                )
                                for exclude_pattern in self.compiled_exclude_patterns
                            )
                        else:
                            line_excluded = any(
                                exclude_pattern.search(line) for exclude_pattern in self.compiled_exclude_patterns
                            )
                    if line_excluded:
                        break
                    if is_safe_subprocess_match(
                        match, line_num, match.start(), line_num, match.end()
                    ) or is_safe_bun_match(match, line_num, line):
                        continue
                    stripped_line = line.strip()
                    leading_space = len(line) - len(line.lstrip())
                    relative_match_start = max(0, match.start() - leading_space)
                    relative_match_end = min(len(stripped_line), match.end() - leading_space)
                    if line_pattern_matches is None:
                        line_pattern_matches = _first_two_pattern_matches(self.compiled_patterns, line)
                    additional_active_match = bool(
                        len(line_pattern_matches) == 2
                        or (
                            line_pattern_matches
                            and (
                                line_pattern_matches[0][0] is not pattern or line_pattern_matches[0][1] != match.span()
                            )
                        )
                    )
                    if additional_active_match:
                        if shared_line_context is None:
                            shared_line_context = scan_context.classify_match(
                                line_num - 1,
                                file_path,
                                match_start=match.start(),
                                match_end=match.end(),
                                additional_active_match=True,
                            )
                        context_kind, polarity = shared_line_context
                    else:
                        context_kind, polarity = scan_context.classify_match(
                            line_num - 1,
                            file_path,
                            match_start=match.start(),
                            match_end=match.end(),
                            additional_active_match=additional_active_match,
                        )
                    result: dict[str, Any] = {
                        "line_number": line_num,
                        "line_content": stripped_line,
                        "pattern_index": pattern_index,
                        "match_start": relative_match_start,
                        "match_end": relative_match_end,
                        "matched_pattern": pattern.pattern,
                        "matched_text": match.group(0),
                        "file_path": file_path,
                        "context_kind": context_kind,
                        "polarity": polarity,
                    }
                    matches.append(result)
                    if not is_subprocess_pattern:
                        break
                if line_excluded:
                    break

        # Some rules intentionally span lines (for example "...\\n...open(...)").
        # The primary pass above is line-based for speed; this pass captures
        # multiline-only regexes and maps matches back to starting line number.
        if self._has_multiline_patterns:
            for pattern_index, pattern in enumerate(self.compiled_patterns):
                if not self._pattern_is_multiline[pattern_index]:
                    continue
                for match in pattern.finditer(normalized):
                    matched_text = match.group(0)
                    excluded = False
                    for exclude_pattern in self.compiled_exclude_patterns:
                        if exclude_pattern.search(matched_text):
                            excluded = True
                            break
                    if excluded:
                        continue

                    start_line = normalized.count("\n", 0, match.start()) + 1
                    snippet = lines[start_line - 1].strip() if 0 <= start_line - 1 < len(lines) else ""
                    line_start = normalized.rfind("\n", 0, match.start()) + 1
                    context_line = lines[start_line - 1]
                    leading_space = len(context_line) - len(context_line.lstrip())
                    source_start = match.start() - line_start
                    end_line = normalized.count("\n", 0, match.end()) + 1
                    end_line_start = normalized.rfind("\n", 0, match.end()) + 1
                    if is_safe_subprocess_match(
                        match, start_line, source_start, end_line, match.end() - end_line_start
                    ):
                        continue
                    relative_start = max(0, source_start - leading_space)
                    relative_end = min(len(snippet), max(relative_start, match.end() - line_start - leading_space))
                    context_end = min(len(context_line), max(source_start, match.end() - line_start))
                    context_kind, polarity = scan_context.classify_match(
                        start_line - 1,
                        file_path,
                        match_start=source_start,
                        match_end=context_end,
                        additional_active_match=False,
                    )
                    result = {
                        "line_number": start_line,
                        "line_content": snippet,
                        "pattern_index": pattern_index,
                        "match_start": relative_start,
                        "match_end": relative_end,
                        "matched_pattern": pattern.pattern,
                        "matched_text": matched_text[:200],
                        "file_path": file_path,
                        "context_kind": context_kind,
                        "polarity": polarity,
                    }
                    matches.append(result)

        if self.match_mode == "all":
            if not self.compiled_patterns:
                return []
            matched_indices = {m["pattern_index"] for m in matches if m.get("pattern_index") is not None}
            if len(matched_indices) < len(self.compiled_patterns):
                return []
            matches.sort(key=lambda m: (m["line_number"], m["pattern_index"] if m["pattern_index"] is not None else 0))
            return [matches[0]]

        return matches


class RuleLoader:
    """Loads security rules from YAML files."""

    def __init__(
        self,
        rules_file: Path | None = None,
        extra_rules_dirs: list[Path] | None = None,
        trusted_pack_dirs: list[Path] | None = None,
        strict: bool = False,
    ):
        """
        Initialize rule loader.

        Args:
            rules_file: Path to a single YAML file **or** a directory
                containing multiple ``*.yaml`` category files.  If *None*,
                defaults to the core pack's ``signatures/`` directory.
            extra_rules_dirs: Additional directories of ``*.yaml`` signature
                files to load (e.g. from community rule packs).  Rules are
                appended after the primary ``rules_file`` rules.
            trusted_pack_dirs: Explicit schema-v2 pack roots.  These are
                validated atomically and loaded fail-fast after legacy rules.
            strict: Fail instead of warning on malformed regex rules and
                duplicate IDs. Intended for rule validation commands.
        """
        if rules_file is None:
            from ...data import DATA_DIR

            sigs_dir = DATA_DIR / "packs" / "core" / "signatures"
            rules_file = sigs_dir

        self.rules_file = rules_file
        self.extra_rules_dirs = extra_rules_dirs or []
        self.trusted_pack_dirs = trusted_pack_dirs or []
        self.strict = strict
        self.rules: list[SecurityRule] = []
        self.rules_by_id: dict[str, SecurityRule] = {}
        self.rules_by_category: dict[ThreatCategory, list[SecurityRule]] = {}
        self._rules_by_file_type_cache: dict[str, list[SecurityRule]] = {}
        self.category_normalization_metrics = CategoryNormalizationMetrics()
        # IDs of the rules in the primary (core) rules source, as opposed to
        # opt-in packs from ``extra_rules_dirs`` or trusted packs.
        self.primary_rule_ids: frozenset[str] = frozenset()

    @staticmethod
    def _extract_rules_list(data: Any, source_path: Path) -> list[dict]:
        """Extract a list of rule dicts from parsed YAML data.

        Handles both flat-list format (core) and dict-with-``signatures``
        key format (community packs like ATR).
        """
        if data is None:
            raise RuntimeError(f"Failed to load rules from {source_path}: file is empty")
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and "signatures" in data:
            sigs = data["signatures"]
            if isinstance(sigs, list):
                return sigs
        raise RuntimeError(
            f"Failed to load rules from {source_path}: expected a YAML list "
            "of rule objects or a dict with a 'signatures' key"
        )

    def _load_from_path(self, rules_path: Path) -> list[dict]:
        """Load raw rule dicts from a file or directory of YAML files."""
        rules_data: list[dict] = []
        if rules_path.is_dir():
            yaml_files = sorted(rules_path.glob("*.yaml"))
            if not yaml_files:
                raise RuntimeError(f"No .yaml rule files found in {rules_path}")

            for yaml_file in yaml_files:
                try:
                    with open(yaml_file, encoding="utf-8") as f:
                        data = yaml.load(f, Loader=_YAML_SAFE_LOADER)
                except Exception as e:
                    raise RuntimeError(f"Failed to load rules from {yaml_file}: {e}") from e
                rules_data.extend(self._extract_rules_list(data, yaml_file))
        else:
            try:
                with open(rules_path, encoding="utf-8") as f:
                    data = yaml.load(f, Loader=_YAML_SAFE_LOADER)
            except Exception as e:
                raise RuntimeError(f"Failed to load rules from {rules_path}: {e}")
            rules_data.extend(self._extract_rules_list(data, rules_path))
        return rules_data

    @staticmethod
    def _fingerprint_rules_path(rules_path: Path) -> tuple[tuple[str, int, int], ...] | None:
        try:
            resolved = rules_path.resolve()
            if resolved.is_dir():
                yaml_files = sorted(resolved.glob("*.yaml"))
                if not yaml_files:
                    return None
                return tuple((str(p), p.stat().st_mtime_ns, p.stat().st_size) for p in yaml_files)
            st = resolved.stat()
            return ((str(resolved), st.st_mtime_ns, st.st_size),)
        except OSError:
            return None

    def _load_compiled_rules_from_path(self, rules_path: Path) -> tuple[list[SecurityRule], frozenset[str]]:
        """Load and compile SecurityRule objects from a path with mtime-keyed process caching."""
        fp = self._fingerprint_rules_path(rules_path)
        cache_key = (str(rules_path.resolve()), self.strict, fp) if fp is not None else None
        if cache_key is not None:
            with _RULE_FILE_CACHE_LOCK:
                cached = _RULE_FILE_CACHE.get(cache_key)
            if cached is not None:
                return list(cached), frozenset(rule.id for rule in cached)

        rules_data = self._load_from_path(rules_path)
        primary_ids = frozenset(
            str(rule_data["id"]) for rule_data in rules_data if isinstance(rule_data, dict) and "id" in rule_data
        )
        compiled: list[SecurityRule] = []
        seen_ids: set[str] = set()
        for rule_data in rules_data:
            if self.strict:
                if not isinstance(rule_data, dict):
                    raise ValueError("Every signature rule must be a mapping")
                rule = SecurityRule(rule_data, strict=True)
                if rule.id in seen_ids:
                    raise ValueError(f"Duplicate signature rule ID: {rule.id}")
                seen_ids.add(rule.id)
                compiled.append(rule)
            else:
                try:
                    compiled.append(SecurityRule(rule_data))
                except Exception as e:
                    logger.warning("Failed to load rule %s: %s", rule_data.get("id", "unknown"), e)

        if cache_key is not None:
            with _RULE_FILE_CACHE_LOCK:
                if len(_RULE_FILE_CACHE) >= _RULE_FILE_CACHE_MAX_ENTRIES:
                    _RULE_FILE_CACHE.pop(next(iter(_RULE_FILE_CACHE)))
                _RULE_FILE_CACHE[cache_key] = tuple(compiled)
        return compiled, primary_ids

    def load_rules(self) -> list[SecurityRule]:
        """
        Load rules from the primary source and any extra pack directories.

        Returns:
            List of SecurityRule objects
        """
        primary_compiled, self.primary_rule_ids = self._load_compiled_rules_from_path(Path(self.rules_file))
        all_compiled: list[SecurityRule] = list(primary_compiled)

        for extra_dir in self.extra_rules_dirs:
            extra_path = Path(extra_dir)
            if extra_path.is_dir():
                try:
                    extra_compiled, _ = self._load_compiled_rules_from_path(extra_path)
                    all_compiled.extend(extra_compiled)
                except Exception as e:
                    if self.strict:
                        raise
                    logger.warning("Failed to load extra rule pack from %s: %s", extra_path, e)

        loaded_rules: list[SecurityRule] = []
        loaded_by_id: dict[str, SecurityRule] = {}
        loaded_by_category: dict[ThreatCategory, list[SecurityRule]] = {}
        resolution_counts: Counter[str] = Counter()
        mapped_source_categories: Counter[str] = Counter()
        unknown_source_categories: Counter[str] = Counter()

        def record_category_resolution(rule: SecurityRule) -> None:
            resolution_counts[rule.category_resolution] += 1
            source_category = rule.source_category or "<missing-or-non-string>"
            if rule.category_resolution == "legacy_mapped":
                mapped_source_categories[source_category] += 1
            elif rule.category_resolution == "unknown_fallback":
                unknown_source_categories[source_category] += 1

        for rule in all_compiled:
            if self.strict and rule.id in loaded_by_id:
                raise ValueError(f"Duplicate signature rule ID: {rule.id}")
            loaded_rules.append(rule)
            loaded_by_id[rule.id] = rule
            loaded_by_category.setdefault(rule.category, []).append(rule)
            record_category_resolution(rule)

        if self.trusted_pack_dirs:
            # Import lazily to avoid a module cycle: the registry validates
            # raw signature implementations, while this module instantiates
            # the runtime SecurityRule objects.
            from ..rule_registry import PackLoader

            pack_loader = PackLoader()
            for pack_dir in self.trusted_pack_dirs:
                pack = pack_loader.load_trusted_pack(pack_dir)
                for rule_data in pack.signature_rules:
                    rule = SecurityRule(rule_data, strict=True)
                    if rule.id in loaded_by_id:
                        raise ValueError(f"Rule ID collision: trusted pack '{pack.name}' redefines rule '{rule.id}'")
                    loaded_rules.append(rule)
                    loaded_by_id[rule.id] = rule
                    loaded_by_category.setdefault(rule.category, []).append(rule)
                    record_category_resolution(rule)

        if unknown_source_categories:
            details = ", ".join(f"{category}={count}" for category, count in sorted(unknown_source_categories.items()))
            logger.warning(
                "%d signature rule(s) use unmapped categories; falling back to POLICY_VIOLATION (%s)",
                sum(unknown_source_categories.values()),
                details,
            )

        metrics = CategoryNormalizationMetrics(
            native_rules=resolution_counts["native"],
            legacy_mapped_rules=resolution_counts["legacy_mapped"],
            unknown_fallback_rules=resolution_counts["unknown_fallback"],
            mapped_source_categories=tuple(sorted(mapped_source_categories.items())),
            unknown_source_categories=tuple(sorted(unknown_source_categories.items())),
        )

        # Publish only a completely loaded generation.
        self.rules = loaded_rules
        self.rules_by_id = loaded_by_id
        self.rules_by_category = loaded_by_category
        self._rules_by_file_type_cache = {}
        self.category_normalization_metrics = metrics

        return self.rules

    def get_rule(self, rule_id: str) -> SecurityRule | None:
        """Get a specific rule by ID."""
        return self.rules_by_id.get(rule_id)

    def get_rules_for_file_type(self, file_type: str) -> list[SecurityRule]:
        """Get all rules that apply to a specific file type."""
        cached = self._rules_by_file_type_cache.get(file_type)
        if cached is not None:
            return cached
        matched = [rule for rule in self.rules if rule.matches_file_type(file_type)]
        self._rules_by_file_type_cache[file_type] = matched
        return matched

    def get_rules_for_category(self, category: ThreatCategory) -> list[SecurityRule]:
        """Get all rules in a specific threat category."""
        return self.rules_by_category.get(category, [])
