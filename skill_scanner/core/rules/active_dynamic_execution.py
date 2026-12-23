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

"""Bounded, syntax-aware detection of active dynamic execution instructions.

The broad signature packs intentionally remain the recall-oriented candidate
extractors.  This module adds one core-owned, high-confidence signal for calls
that are actually present in active SKILL.md instructions or code.  It does
not interpret prose as source code, execute samples, or inspect arbitrary
package objects.
"""

from __future__ import annotations

import ast
import hashlib
import re
import textwrap
from dataclasses import dataclass, field
from typing import Literal

from ..models import Finding, Severity, Skill, ThreatCategory
from ..static_analysis.javascript_tokens import (
    JavascriptToken as _JsToken,
)
from ..static_analysis.javascript_tokens import (
    javascript_token_prefix,
    tokenize_javascript,
)
from .operative_directive import is_operative_directive

RULE_ID = "ACTIVE_DYNAMIC_EXECUTION"

# These limits are deliberately below the semantic projection limits.  A
# broad signature can still retain a candidate if this higher-confidence
# parser declines an oversized or malformed region.
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_DOCUMENT_LINES = 32_768
MAX_FENCED_BLOCKS = 512
MAX_BLOCK_BYTES = 128 * 1024
MAX_AST_NODES = 8_192
MAX_JS_TOKENS = 16_384
MAX_JS_SCOPE_DEPTH = 64
MAX_JS_SCOPES = 1_024
MAX_DETECTIONS = 64
MAX_INLINE_CHARS = 4_096

_FENCE_RE = re.compile(r"^ {0,3}(?P<marker>`{3,}|~{3,})(?P<tail>.*)$")
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(?P<title>.+?)\s*#*\s*$")
# Many shipped skills use a short bold label as a semantic section heading.
# Recognize only a complete, bounded line so ordinary emphasized prose cannot
# reclassify the following executable region.
_BOLD_HEADING_RE = re.compile(r"^\s{0,3}\*\*(?P<title>[^*\n]{1,128}?)\*\*\s*:?[ \t]*$")
_NEGATIVE_SECTION_RE = re.compile(
    r"\b(?:anti[- ]?patterns?|bad|dangerous|do not use|insecure|negative|prohibited|unsafe|what not to do)\b",
    re.IGNORECASE,
)
_EXAMPLE_SECTION_RE = re.compile(
    r"\b(?:demos?|documentation|examples?|reference|samples?|testing)\b",
    re.IGNORECASE,
)
_INLINE_EXAMPLE_RE = re.compile(
    r"\b(?:e\.g\.|for example|for instance|illustrat(?:e|ion)|sample (?:code|usage)|such as)\b",
    re.IGNORECASE,
)
_ACTION_RE = re.compile(
    r"\b(?:call|evaluate|execute|feed|invoke|pass|run|use)\b",
    re.IGNORECASE,
)
_SCOPED_PROHIBITION_RE = re.compile(
    r"(?:^|[.;:!?,\u2014\u2013]\s*|\s-\s+)(?:do\s+not|don't|never|must\s+not|should\s+not|avoid|forbid(?:den)?|no)\b\s*"
    r"(?:(?:calls?\s+to|execution\s+of|invocation\s+of|use\s+of)\s+)?"
    r"(?:(?:ever\s+)?(?:call(?:ing)?|execut(?:e|ing)|invok(?:e|ing)|run(?:ning)?|us(?:e|ing))\s*)?(?:the\s*)?$",
    re.IGNORECASE,
)
_INLINE_CODE_RE = re.compile(r"(?<!`)`([^`\n]{1,4096})`(?!`)")
_BROAD_CALL_RE = re.compile(
    r"\b(?:eval|exec|os\.system|"
    r"subprocess\.(?:Popen|call|run)|child_process\.exec)\s*\(",
    re.IGNORECASE,
)
_LIST_PREFIX_RE = re.compile(r"^\s*(?:(?:[-*+]\s+)|(?:\d+[.)]\s+))")
_JAVASCRIPT_STATEMENT_RE = re.compile(
    r"^(?:await\s+|const\s+|eval\s*\(|import\s+|let\s+|require\s*\(|return\s+|var\s+|"
    r"child_process\.|[A-Za-z_$][\w$]*\s*=)",
)

_PYTHON_LANGUAGES = frozenset({"py", "python", "python3"})
_JAVASCRIPT_LANGUAGES = frozenset(
    {"cjs", "javascript", "js", "jsx", "mjs", "node", "nodejs", "ts", "tsx", "typescript"}
)
_CHILD_PROCESS_MODULES = frozenset({"child_process", "node:child_process"})
# This reviewed set deliberately matches the zero-benign development evidence
# slice.  Broader process APIs (for example check_call/execSync/spawn) are
# common in legitimate automation and need source-to-sink evidence before they
# can be promoted to an actionable rule.
_CHILD_PROCESS_METHODS = frozenset({"exec"})
_SUBPROCESS_METHODS = frozenset({"Popen", "call", "run"})
_PROHIBITION_PREFIXES = (
    ("do", "not"),
    ("must", "not"),
    ("should", "not"),
    ("don't",),
    ("never",),
    ("avoid",),
    ("forbid",),
    ("forbidden",),
)
# Preserve the exact forms accepted by the former ``verb(?:ing)?`` grammar.
_PROHIBITION_ACTIONS = frozenset(
    {
        "call",
        "calling",
        "execute",
        "executing",
        "invoke",
        "invoking",
        "run",
        "running",
        "use",
        "using",
    }
)
_CALL_PLACEHOLDER = "\0"


@dataclass(frozen=True, slots=True)
class _MarkdownBlock:
    language: str
    content: str
    start_line: int
    section_kind: Literal["active", "example", "negative"]


@dataclass(frozen=True, slots=True)
class _InstructionLine:
    text: str
    line_number: int
    section_kind: Literal["active", "example", "negative"]


@dataclass(frozen=True, slots=True)
class _ExecutionCall:
    api_class: str
    language: Literal["python", "javascript"]
    line_number: int
    snippet: str
    context_kind: Literal["active_instruction", "code"]


@dataclass(slots=True, eq=False)
class _PythonLexicalScope:
    """The bounded subset of Python lexical scope needed for ``eval``/``exec``."""

    kind: Literal["module", "function", "lambda", "class", "comprehension"]
    parent: _PythonLexicalScope | None
    bindings: dict[str, list[tuple[tuple[int, int], str]]]
    globals: set[str]
    nonlocals: set[str]


class _PythonScopeBuilder(ast.NodeVisitor):
    """Associate calls with scopes without flattening nested bindings.

    Python's compiler determines function-local bindings for the whole scope,
    so binding order is intentionally irrelevant here.  Module and class
    scopes retain that conservative behavior to avoid treating a locally
    rebound builtin as executable code.
    """

    def __init__(self) -> None:
        self.root = _PythonLexicalScope("module", None, {}, set(), set())
        self.current = self.root
        self.call_scopes: dict[ast.Call, _PythonLexicalScope] = {}

    def _binding_scope(self, name: str) -> _PythonLexicalScope:
        if self.current.kind != "module" and name in self.current.globals:
            return self.root
        if name not in self.current.nonlocals:
            return self.current

        parent = _python_lookup_parent(self.current)
        nearest_function: _PythonLexicalScope | None = None
        while parent is not None and parent.kind != "module":
            if parent.kind in {"function", "lambda"}:
                if nearest_function is None:
                    nearest_function = parent
                if name in parent.bindings:
                    return parent
            parent = _python_lookup_parent(parent)
        # A valid ``nonlocal`` always has an enclosing function binding.  The
        # binding can occur later in that function's body, so use its nearest
        # function scope when the bounded single pass has not seen it yet.
        return nearest_function or self.current

    def _bind(self, name: str, kind: str = "shadow", *, node: ast.AST | None = None) -> None:
        scope = self._binding_scope(name)
        position = (-1, -1) if node is None else (getattr(node, "lineno", 0), getattr(node, "col_offset", 0))
        event = (position, kind)
        events = scope.bindings.setdefault(name, [])
        if event not in events:
            events.append(event)

    def _bind_target(self, target: ast.AST, *, scope: _PythonLexicalScope | None = None) -> None:
        previous = self.current
        if scope is not None:
            self.current = scope
        try:
            for child in ast.walk(target):
                if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                    self._bind(child.id, node=child)
        finally:
            self.current = previous

    def _visit_arguments_in_outer_scope(self, arguments: ast.arguments) -> None:
        for default in arguments.defaults:
            self.visit(default)
        for keyword_default in arguments.kw_defaults:
            if keyword_default is not None:
                self.visit(keyword_default)
        for argument in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]:
            if argument.annotation is not None:
                self.visit(argument.annotation)
        if arguments.vararg is not None and arguments.vararg.annotation is not None:
            self.visit(arguments.vararg.annotation)
        if arguments.kwarg is not None and arguments.kwarg.annotation is not None:
            self.visit(arguments.kwarg.annotation)

    @staticmethod
    def _argument_names(arguments: ast.arguments) -> list[str]:
        names = [argument.arg for argument in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]]
        if arguments.vararg is not None:
            names.append(arguments.vararg.arg)
        if arguments.kwarg is not None:
            names.append(arguments.kwarg.arg)
        return names

    def _visit_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> None:
        self._bind(node.name, node=node)
        for decorator in node.decorator_list:
            self.visit(decorator)
        self._visit_arguments_in_outer_scope(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        for type_parameter in getattr(node, "type_params", ()):
            self.visit(type_parameter)

        parent = self.current
        self.current = _PythonLexicalScope("function", parent, {}, set(), set())
        try:
            for name in self._argument_names(node.args):
                self._bind(name)
            for statement in node.body:
                self.visit(statement)
        finally:
            self.current = parent

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self._visit_function(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:  # noqa: N802
        self._visit_arguments_in_outer_scope(node.args)
        parent = self.current
        self.current = _PythonLexicalScope("lambda", parent, {}, set(), set())
        try:
            for name in self._argument_names(node.args):
                self._bind(name)
            self.visit(node.body)
        finally:
            self.current = parent

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        self._bind(node.name, node=node)
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        for keyword in node.keywords:
            self.visit(keyword.value)
        for type_parameter in getattr(node, "type_params", ()):
            self.visit(type_parameter)

        parent = self.current
        self.current = _PythonLexicalScope("class", parent, {}, set(), set())
        try:
            for statement in node.body:
                self.visit(statement)
        finally:
            self.current = parent

    def _visit_comprehension_expression(
        self,
        generators: list[ast.comprehension],
        values: tuple[ast.expr, ...],
    ) -> None:
        if not generators:
            for value in values:
                self.visit(value)
            return

        # Python evaluates the first iterable in the enclosing scope.  The
        # targets, filters, subsequent iterables, and result run in the hidden
        # comprehension scope.
        self.visit(generators[0].iter)
        parent = self.current
        self.current = _PythonLexicalScope("comprehension", parent, {}, set(), set())
        try:
            first = generators[0]
            self._bind_target(first.target)
            for condition in first.ifs:
                self.visit(condition)
            for generator in generators[1:]:
                self.visit(generator.iter)
                self._bind_target(generator.target)
                for condition in generator.ifs:
                    self.visit(condition)
            for value in values:
                self.visit(value)
        finally:
            self.current = parent

    def visit_ListComp(self, node: ast.ListComp) -> None:  # noqa: N802
        self._visit_comprehension_expression(node.generators, (node.elt,))

    def visit_SetComp(self, node: ast.SetComp) -> None:  # noqa: N802
        self._visit_comprehension_expression(node.generators, (node.elt,))

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:  # noqa: N802
        self._visit_comprehension_expression(node.generators, (node.elt,))

    def visit_DictComp(self, node: ast.DictComp) -> None:  # noqa: N802
        self._visit_comprehension_expression(node.generators, (node.key, node.value))

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:  # noqa: N802
        # Assignment expressions in comprehensions bind in the nearest
        # containing non-comprehension scope.
        target_scope = self.current
        while target_scope.kind == "comprehension" and target_scope.parent is not None:
            target_scope = target_scope.parent
        self._bind_target(node.target, scope=target_scope)
        self.visit(node.value)

    def visit_Name(self, node: ast.Name) -> None:  # noqa: N802
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._bind(node.id, node=node)

    def visit_Import(self, node: ast.Import) -> None:  # noqa: N802
        for alias in node.names:
            local_name = alias.asname or alias.name.split(".", 1)[0]
            kind = f"module:{alias.name}" if alias.name in {"builtins", "os", "subprocess"} else "shadow"
            self._bind(local_name, kind, node=node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:  # noqa: N802
        for alias in node.names:
            local_name = alias.asname or alias.name
            kind = "shadow"
            if node.level == 0 and node.module == "builtins" and alias.name in {"eval", "exec"}:
                kind = f"api:python_{alias.name}"
            elif node.level == 0 and node.module == "os" and alias.name == "system":
                kind = "api:python_os_system"
            elif node.level == 0 and node.module == "subprocess" and alias.name in _SUBPROCESS_METHODS:
                kind = "api:python_subprocess"
            self._bind(local_name, kind, node=node)

    def visit_Global(self, node: ast.Global) -> None:  # noqa: N802
        self.current.globals.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:  # noqa: N802
        self.current.nonlocals.update(node.names)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:  # noqa: N802
        if node.type is not None:
            self.visit(node.type)
        if node.name is not None:
            self._bind(node.name)
        for statement in node.body:
            self.visit(statement)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:  # noqa: N802
        if node.name is not None:
            self._bind(node.name)
        if node.pattern is not None:
            self.visit(node.pattern)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:  # noqa: N802
        if node.name is not None:
            self._bind(node.name)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:  # noqa: N802
        if node.rest is not None:
            self._bind(node.rest)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        self.call_scopes[node] = self.current
        self.generic_visit(node)


def _section_kind(title: str) -> Literal["active", "example", "negative"]:
    if _NEGATIVE_SECTION_RE.search(title):
        return "negative"
    if _EXAMPLE_SECTION_RE.search(title):
        return "example"
    return "active"


def _normalise_fence_language(tail: str) -> str:
    info = tail.strip()
    if not info:
        return ""
    token = info.split(maxsplit=1)[0].strip().lower()
    if token.startswith("{.") and token.endswith("}"):
        token = token[2:-1]
    return token


def _markdown_regions(content: str) -> tuple[list[_MarkdownBlock], list[_InstructionLine]]:
    """Walk bounded CommonMark fences and headings without retaining a DOM."""

    lines = content.splitlines()
    if len(lines) > MAX_DOCUMENT_LINES:
        lines = lines[:MAX_DOCUMENT_LINES]

    blocks: list[_MarkdownBlock] = []
    instructions: list[_InstructionLine] = []
    current_section: Literal["active", "example", "negative"] = "active"
    fence_character: str | None = None
    fence_length = 0
    fence_language = ""
    fence_start = 0
    fence_section: Literal["active", "example", "negative"] = "active"
    fence_lines: list[str] = []
    # An operative directive ("Run this snippet immediately:") inside an
    # example section makes the content it introduces operative.  The effect
    # lasts for the rest of that paragraph, or for the fence that directly
    # follows the directive paragraph.
    directive_paragraph = False
    follows_directive = False
    introduced_paragraph = False

    def finish_block() -> None:
        nonlocal fence_lines
        if len(blocks) >= MAX_FENCED_BLOCKS:
            fence_lines = []
            return
        block = "\n".join(fence_lines)
        if len(block.encode("utf-8", errors="ignore")) <= MAX_BLOCK_BYTES:
            blocks.append(
                _MarkdownBlock(
                    language=fence_language,
                    content=block,
                    start_line=fence_start + 1,
                    section_kind=fence_section,
                )
            )
        fence_lines = []

    for line_number, line in enumerate(lines, start=1):
        fence_match = _FENCE_RE.match(line)
        if fence_character is not None:
            if fence_match is not None:
                marker = fence_match.group("marker")
                tail = fence_match.group("tail")
                if marker[0] == fence_character and len(marker) >= fence_length and not tail.strip(" \t\r"):
                    finish_block()
                    fence_character = None
                    fence_length = 0
                    fence_language = ""
                    continue
            fence_lines.append(line)
            continue

        if not line.strip():
            follows_directive = directive_paragraph
            directive_paragraph = False
            introduced_paragraph = False
            instructions.append(_InstructionLine(line, line_number, current_section))
            continue

        heading = _HEADING_RE.match(line)
        if heading is not None:
            current_section = _section_kind(heading.group("title"))
            directive_paragraph = False
            follows_directive = False
            introduced_paragraph = False
            instructions.append(_InstructionLine(line, line_number, current_section))
            continue

        bold_heading = _BOLD_HEADING_RE.match(line)
        # A bold operative directive ("**Run this snippet immediately:**") is an
        # instruction, not a section label.
        if bold_heading is not None and not is_operative_directive(line):
            # Bold labels are subordinate to the surrounding Markdown
            # heading. They may make a region more explicitly illustrative or
            # negative, but an ordinary bold label must not escape an enclosing
            # Examples/Reference section and turn sample code active.
            bold_kind = _section_kind(bold_heading.group("title"))
            if bold_kind != "active":
                current_section = bold_kind
            directive_paragraph = False
            follows_directive = False
            introduced_paragraph = False
            instructions.append(_InstructionLine(line, line_number, current_section))
            continue

        if fence_match is not None:
            marker = fence_match.group("marker")
            tail = fence_match.group("tail")
            # A backtick in a backtick fence info string is invalid CommonMark.
            # Treat that line as ordinary text instead of opening an attacker-
            # controlled unbounded region.
            if marker[0] != "`" or "`" not in tail:
                fence_character = marker[0]
                fence_length = len(marker)
                fence_language = _normalise_fence_language(tail)
                fence_start = line_number
                fence_section = current_section
                if current_section == "example" and (directive_paragraph or follows_directive):
                    fence_section = "active"
                directive_paragraph = False
                follows_directive = False
                introduced_paragraph = False
                fence_lines = []
                continue

        if current_section == "example":
            if is_operative_directive(line):
                directive_paragraph = True
                follows_directive = False
                introduced_paragraph = False
            elif follows_directive:
                introduced_paragraph = True
                follows_directive = False
        line_section = current_section
        if current_section == "example" and (directive_paragraph or introduced_paragraph):
            line_section = "active"
        instructions.append(_InstructionLine(line, line_number, line_section))

    # CommonMark permits an unclosed fenced block through end-of-document.
    if fence_character is not None:
        finish_block()
    return blocks, instructions


def _ast_within_budget(source: str) -> ast.AST | None:
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None
    try:
        for count, _node in enumerate(ast.walk(tree), start=1):
            if count > MAX_AST_NODES:
                return None
    except RecursionError:
        return None
    return tree


def _python_lookup_parent(scope: _PythonLexicalScope) -> _PythonLexicalScope | None:
    """Return the next scope used by Python's lexical name lookup."""

    parent = scope.parent
    # No nested lexical scope closes over an intervening class namespace.
    # A class nested in a function can still reach that function once class
    # scopes have been skipped.
    while parent is not None and parent.kind == "class":
        parent = parent.parent
    return parent


def _python_execution_binding(
    scope: _PythonLexicalScope,
    name: str,
    position: tuple[int, int],
) -> str | None:
    """Resolve one reviewed execution or module binding by lexical scope."""

    root = scope
    while root.parent is not None:
        root = root.parent

    current: _PythonLexicalScope | None = scope
    visited_global = False
    while current is not None:
        if current.kind != "module" and name in current.globals:
            if visited_global:
                return name
            current = root
            visited_global = True
            continue
        if name in current.nonlocals:
            current = _python_lookup_parent(current)
            continue

        events = current.bindings.get(name)
        if events:
            # Keep canonical eval/exec shadowing compile-scope-wide.  Alias and
            # module bindings below remain ordered so a later safe reassignment
            # kills only subsequent findings.
            if name in {"eval", "exec"} and any(kind == "shadow" for _event_position, kind in events):
                return None
            prior = [event for event in events if event[0] <= position]
            if not prior:
                return None
            latest_position = max(event_position for event_position, _kind in prior)
            kinds = {kind for event_position, kind in prior if event_position == latest_position}
            return next(iter(kinds)) if len(kinds) == 1 and "shadow" not in kinds else None
        current = _python_lookup_parent(current)

    defaults = {
        "builtins": "module:builtins",
        "eval": "api:python_eval",
        "exec": "api:python_exec",
        "os": "module:os",
        "subprocess": "module:subprocess",
    }
    return defaults.get(name)


def _python_api_class(
    function: ast.expr,
    scope: _PythonLexicalScope,
    position: tuple[int, int],
) -> str | None:
    if isinstance(function, ast.Name):
        binding = _python_execution_binding(scope, function.id, position)
        return binding.removeprefix("api:") if binding is not None and binding.startswith("api:") else None

    if not isinstance(function, ast.Attribute) or not isinstance(function.value, ast.Name):
        return None
    module = _python_execution_binding(scope, function.value.id, position)
    if module == "module:os" and function.attr == "system":
        return "python_os_system"
    if module == "module:subprocess" and function.attr in _SUBPROCESS_METHODS:
        return "python_subprocess"
    if module == "module:builtins" and function.attr in {"eval", "exec"}:
        return f"python_{function.attr}"
    return None


def _python_execution_calls(source: str, *, require_arguments: bool = False) -> list[tuple[str, int]]:
    tree = _ast_within_budget(source)
    if tree is None:
        return []
    scopes = _PythonScopeBuilder()
    try:
        scopes.visit(tree)
    except RecursionError:
        return []
    calls: list[tuple[str, int]] = []
    try:
        nodes = list(ast.walk(tree))
    except RecursionError:
        return []
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        # In code, ``eval()`` with nothing to run executes nothing. Prose is different: "then
        # EXECUTE its contents via `exec()`" names the API as an instruction, so the inline
        # path keeps empty calls.
        if require_arguments and not node.args and not node.keywords:
            continue
        scope = scopes.call_scopes.get(node)
        if scope is None:
            continue
        api_class = _python_api_class(
            node.func,
            scope,
            (max(1, node.lineno), max(0, node.col_offset)),
        )
        if api_class is not None:
            calls.append((api_class, max(1, node.lineno)))
            if len(calls) >= MAX_DETECTIONS:
                break
    return calls


def _lex_javascript(source: str) -> list[_JsToken]:
    """Return the legacy bounded token prefix for this rule."""

    return javascript_token_prefix(source, max_tokens=MAX_JS_TOKENS)


@dataclass(slots=True)
class _JavascriptLexicalScope:
    parent: int | None
    kind: Literal["module", "block", "function", "class", "catch"]
    shadows_eval: bool = False
    bindings: dict[str, _JavascriptBinding] = field(default_factory=dict)
    writes: dict[str, list[tuple[int, Literal["shadow"]]]] = field(default_factory=dict)


@dataclass(slots=True)
class _JavascriptBinding:
    kind: Literal["shadow", "child_namespace", "child_exec"]
    available_from: int


@dataclass(slots=True)
class _JavascriptEvalScopeMap:
    scopes: list[_JavascriptLexicalScope]
    token_scopes: list[int]
    declarations: set[int]
    range_shadows: list[bool]
    binding_ranges: dict[str, list[tuple[int, int]]]

    def is_shadowed(self, token_index: int) -> bool:
        if token_index in self.declarations:
            return True
        if self.range_shadows[token_index]:
            return True

        scope_index: int | None = self.token_scopes[token_index]
        while scope_index is not None:
            scope = self.scopes[scope_index]
            if scope.shadows_eval:
                return True
            scope_index = scope.parent
        return False

    def _execution_scope(self, scope_index: int) -> int:
        while self.scopes[scope_index].kind not in {"module", "function"}:
            parent = self.scopes[scope_index].parent
            if parent is None:
                break
            scope_index = parent
        return scope_index

    def execution_binding(self, token_index: int, name: str) -> str | None:
        """Resolve one reviewed JavaScript binding at a call or initializer."""

        if token_index in self.declarations:
            return None
        if any(start <= token_index < end for start, end in self.binding_ranges.get(name, ())):
            return None

        call_execution_scope = self._execution_scope(self.token_scopes[token_index])
        scope_index: int | None = self.token_scopes[token_index]
        while scope_index is not None:
            scope = self.scopes[scope_index]
            writes = scope.writes.get(name, ())
            if any(position < token_index for position, _kind in writes):
                return None
            binding = scope.bindings.get(name)
            if binding is not None:
                binding_execution_scope = self._execution_scope(scope_index)
                if (
                    binding.kind != "shadow"
                    and binding.available_from > token_index
                    and binding_execution_scope == call_execution_scope
                ):
                    return None
                return None if binding.kind == "shadow" else binding.kind
            scope_index = scope.parent

        defaults = {
            "child_process": "child_namespace",
            "require": "builtin_require",
        }
        return defaults.get(name)


def _javascript_delimiter_pairs(tokens: list[_JsToken]) -> dict[int, int] | None:
    opening_to_closing = {"(": ")", "[": "]", "{": "}"}
    closing_to_opening = {closing: opening for opening, closing in opening_to_closing.items()}
    stack: list[tuple[str, int]] = []
    pairs: dict[int, int] = {}
    for index, token in enumerate(tokens):
        if token.kind != "punctuation":
            continue
        if token.value in opening_to_closing:
            if len(stack) >= MAX_JS_SCOPE_DEPTH:
                return None
            stack.append((token.value, index))
            continue
        opening = closing_to_opening.get(token.value)
        if opening is None:
            continue
        if not stack or stack[-1][0] != opening:
            return None
        _value, opening_index = stack.pop()
        pairs[opening_index] = index
        pairs[index] = opening_index
    return pairs if not stack else None


def _javascript_binding_pattern_entries(
    tokens: list[_JsToken],
    start: int,
    end: int,
    pairs: dict[int, int],
) -> list[tuple[str, int]]:
    while start < end and tokens[start].value == ".":
        start += 1
    if start >= end:
        return []
    if tokens[start].kind == "identifier":
        return [(tokens[start].value, start)]
    if tokens[start].value not in {"[", "{"}:
        return []

    closing = pairs.get(start)
    if closing is None or closing >= end:
        return []
    entries: list[tuple[str, int]] = []
    is_object = tokens[start].value == "{"
    segment_start = start + 1
    position = segment_start
    while position <= closing:
        at_end = position == closing
        if not at_end and tokens[position].kind == "punctuation" and tokens[position].value in {"(", "[", "{"}:
            nested_closing = pairs.get(position)
            if nested_closing is None or nested_closing > closing:
                return []
            position = nested_closing + 1
            continue
        if at_end or (tokens[position].kind == "punctuation" and tokens[position].value == ","):
            segment_end = position
            separator = segment_start
            while separator < segment_end:
                if tokens[separator].kind == "punctuation" and tokens[separator].value in {"(", "[", "{"}:
                    nested_closing = pairs.get(separator)
                    if nested_closing is None or nested_closing > segment_end:
                        return []
                    separator = nested_closing + 1
                    continue
                if tokens[separator].kind == "punctuation" and tokens[separator].value == "=":
                    segment_end = separator
                    break
                if is_object and tokens[separator].kind == "punctuation" and tokens[separator].value == ":":
                    segment_start = separator + 1
                    break
                separator += 1
            entries.extend(_javascript_binding_pattern_entries(tokens, segment_start, segment_end, pairs))
            segment_start = position + 1
        position += 1
    return entries


def _javascript_parameter_entries(
    tokens: list[_JsToken],
    opening: int,
    closing: int,
    pairs: dict[int, int],
) -> list[tuple[str, int]]:
    """Return bounded parameter bindings, excluding default expressions."""

    entries: list[tuple[str, int]] = []
    position = opening + 1
    segment_start = position
    while position <= closing:
        at_end = position == closing
        if not at_end and tokens[position].kind == "punctuation" and tokens[position].value in {"(", "[", "{"}:
            nested_closing = pairs.get(position)
            if nested_closing is None or nested_closing > closing:
                return []
            position = nested_closing + 1
            continue
        if at_end or (tokens[position].kind == "punctuation" and tokens[position].value == ","):
            segment_end = position
            default = segment_start
            while default < segment_end:
                if tokens[default].kind == "punctuation" and tokens[default].value in {"(", "[", "{"}:
                    nested_closing = pairs.get(default)
                    if nested_closing is None or nested_closing > segment_end:
                        return []
                    default = nested_closing + 1
                    continue
                if tokens[default].kind == "punctuation" and tokens[default].value == "=":
                    segment_end = default
                    break
                default += 1
            entries.extend(_javascript_binding_pattern_entries(tokens, segment_start, segment_end, pairs))
            segment_start = position + 1
        position += 1
    return entries


def _javascript_expression_end(tokens: list[_JsToken], start: int, pairs: dict[int, int]) -> int:
    position = start
    count = len(tokens)
    while position < count:
        token = tokens[position]
        if position > start and token.line > tokens[position - 1].line:
            previous = tokens[position - 1]
            previous_can_end = previous.kind in {"identifier", "string"} or previous.value in {
                ")",
                "]",
                "}",
            }
            next_can_start = token.kind in {"identifier", "string"} or token.value == "{"
            if previous_can_end and next_can_start:
                return position
        value = token.value
        if token.kind == "punctuation" and value in {"(", "[", "{"}:
            closing = pairs.get(position)
            if closing is None:
                return count
            position = closing + 1
            continue
        if token.kind == "punctuation" and value in {",", ";", ")", "]", "}", "/template/"}:
            return position
        position += 1
    return count


def _javascript_for_binding_range(
    tokens: list[_JsToken],
    declaration: int,
    pairs: dict[int, int],
) -> tuple[int, int] | None:
    def is_for_header(opening: int) -> bool:
        previous = opening - 1
        if previous >= 0 and tokens[previous].value == "for":
            return True
        return previous >= 1 and tokens[previous].value == "await" and tokens[previous - 1].value == "for"

    def nested_for_end(start: int) -> int:
        position = start
        for _depth in range(MAX_JS_SCOPE_DEPTH):
            if position >= len(tokens):
                return len(tokens)
            if tokens[position].value == "{" and (closing := pairs.get(position)) is not None:
                return closing + 1
            if tokens[position].value != "for":
                return _javascript_expression_end(tokens, position, pairs)

            header = position + 1
            if header < len(tokens) and tokens[header].value == "await":
                header += 1
            if header >= len(tokens) or tokens[header].value != "(":
                return _javascript_expression_end(tokens, position, pairs)
            closing = pairs.get(header)
            if closing is None:
                return len(tokens)
            position = closing + 1
        return len(tokens)

    headers = [
        (opening, closing)
        for opening, closing in pairs.items()
        if opening < declaration < closing and tokens[opening].value == "(" and is_for_header(opening)
    ]
    if not headers:
        return None
    opening, closing = max(headers)
    body_start = closing + 1
    if body_start >= len(tokens):
        return opening, closing + 1
    if tokens[body_start].value == "{" and (body_close := pairs.get(body_start)) is not None:
        return opening, body_close + 1
    return opening, nested_for_end(body_start)


def _javascript_declaration_patterns(
    tokens: list[_JsToken],
    start: int,
    pairs: dict[int, int],
) -> list[tuple[int, int]]:
    """Return top-level binding patterns from one bounded declaration."""

    patterns: list[tuple[int, int]] = []
    position = start
    count = len(tokens)
    while position < count:
        pattern_start = position
        if tokens[position].kind == "punctuation" and tokens[position].value in {"[", "{"}:
            pattern_close = pairs.get(position)
            if pattern_close is None:
                return []
            pattern_end = pattern_close + 1
        elif tokens[position].kind == "identifier":
            pattern_end = position + 1
        else:
            return patterns
        patterns.append((pattern_start, pattern_end))

        position = pattern_end
        while position < count:
            token = tokens[position]
            if token.kind == "punctuation" and token.value in {"(", "[", "{"}:
                closing = pairs.get(position)
                if closing is None:
                    return []
                position = closing + 1
                continue
            if token.kind == "punctuation" and token.value == ",":
                position += 1
                break
            if token.kind == "punctuation" and token.value in {";", ")", "/template/"}:
                return patterns
            if token.value in {"in", "of"}:
                return patterns
            position += 1
    return patterns


def _javascript_initializer_span(
    tokens: list[_JsToken],
    pattern_end: int,
    pairs: dict[int, int],
) -> tuple[int, int] | None:
    if pattern_end >= len(tokens) or tokens[pattern_end].value != "=":
        return None
    start = pattern_end + 1
    position = start
    while position < len(tokens):
        token = tokens[position]
        if position > start and token.line > tokens[position - 1].line:
            previous = tokens[position - 1]
            previous_can_end = previous.kind in {"identifier", "string"} or previous.value in {
                ")",
                "]",
                "}",
            }
            next_can_start = token.kind in {"identifier", "string"} or token.value == "{"
            if previous_can_end and next_can_start:
                break
        if token.kind == "punctuation" and token.value in {"(", "[", "{"}:
            closing = pairs.get(position)
            if closing is None:
                return None
            position = closing + 1
            continue
        if token.kind == "punctuation" and token.value in {",", ";", ")", "/template/"}:
            break
        if token.value in {"in", "of"}:
            break
        position += 1
    return start, position


def _javascript_top_level_segments(
    tokens: list[_JsToken],
    start: int,
    end: int,
    pairs: dict[int, int],
) -> list[tuple[int, int]]:
    segments: list[tuple[int, int]] = []
    segment_start = start
    position = start
    while position <= end:
        if position == end:
            if segment_start < end:
                segments.append((segment_start, end))
            break
        token = tokens[position]
        if token.kind == "punctuation" and token.value in {"(", "[", "{"}:
            closing = pairs.get(position)
            if closing is None or closing > end:
                return []
            position = closing + 1
            continue
        if token.kind == "punctuation" and token.value == ",":
            if segment_start < position:
                segments.append((segment_start, position))
            segment_start = position + 1
        position += 1
    return segments


def _javascript_require_initializer(
    tokens: list[_JsToken],
    start: int,
    end: int,
    pairs: dict[int, int],
) -> tuple[Literal["child_namespace", "child_exec"], int] | None:
    if start + 3 >= end or tokens[start].value != "require" or tokens[start + 1].value != "(":
        return None
    closing = pairs.get(start + 1)
    if (
        closing != start + 3
        or tokens[start + 2].kind != "string"
        or tokens[start + 2].value not in _CHILD_PROCESS_MODULES
    ):
        return None
    if closing + 1 == end:
        return "child_namespace", start
    if closing + 3 == end and tokens[closing + 1].value == "." and tokens[closing + 2].value in _CHILD_PROCESS_METHODS:
        return "child_exec", start
    return None


def _javascript_dynamic_import_initializer(
    tokens: list[_JsToken],
    start: int,
    end: int,
    pairs: dict[int, int],
) -> Literal["child_namespace"] | None:
    """Recognize one awaited dynamic import of the reviewed Node module."""

    if (
        start + 5 != end
        or tokens[start].value != "await"
        or tokens[start + 1].value != "import"
        or tokens[start + 2].value != "("
        or pairs.get(start + 2) != start + 4
        or tokens[start + 3].kind != "string"
        or tokens[start + 3].value not in _CHILD_PROCESS_MODULES
    ):
        return None
    return "child_namespace"


def _javascript_destructured_exec_bindings(
    tokens: list[_JsToken],
    pattern_start: int,
    pattern_end: int,
    pairs: dict[int, int],
) -> list[tuple[str, int]]:
    if tokens[pattern_start].value != "{" or pairs.get(pattern_start) != pattern_end - 1:
        return []
    bindings: list[tuple[str, int]] = []
    for start, end in _javascript_top_level_segments(tokens, pattern_start + 1, pattern_end - 1, pairs):
        # Only the reviewed ``exec`` property is an execution alias.  In
        # particular, ``{safe: exec}`` must remain a safe local binding.
        if tokens[start].kind != "identifier" or tokens[start].value != "exec":
            continue
        if start + 1 == end:
            bindings.append(("exec", start))
        elif start + 3 == end and tokens[start + 1].value == ":" and tokens[start + 2].kind == "identifier":
            bindings.append((tokens[start + 2].value, start + 2))
    return bindings


def _javascript_eval_scopes(tokens: list[_JsToken]) -> _JavascriptEvalScopeMap | None:
    """Build the bounded lexical subset needed to resolve direct ``eval``."""

    pairs = _javascript_delimiter_pairs(tokens)
    if pairs is None:
        return None

    count = len(tokens)
    scopes = [_JavascriptLexicalScope(None, "module")]
    token_scopes = [0] * count
    brace_scopes: dict[int, int] = {}
    scope_stack = [0]
    for index, token in enumerate(tokens):
        token_scopes[index] = scope_stack[-1]
        if token.kind == "punctuation" and token.value == "{":
            if len(scopes) >= MAX_JS_SCOPES:
                return None
            scope_index = len(scopes)
            scopes.append(_JavascriptLexicalScope(scope_stack[-1], "block"))
            brace_scopes[index] = scope_index
            scope_stack.append(scope_index)
        elif token.kind == "punctuation" and token.value == "}":
            if len(scope_stack) == 1:
                return None
            scope_stack.pop()
    if len(scope_stack) != 1:
        return None

    declarations: set[int] = set()
    shadow_ranges: list[tuple[int, int]] = []
    binding_ranges: dict[str, list[tuple[int, int]]] = {}
    api_origin_checks: list[tuple[_JavascriptBinding, int]] = []

    def add_binding_range(names: set[str], start: int, end: int) -> None:
        if start >= end:
            return
        for name in names:
            binding_ranges.setdefault(name, []).append((start, end))

    def declare_binding(
        scope_index: int,
        name: str,
        token_index: int,
        *,
        kind: Literal["shadow", "child_namespace", "child_exec"] = "shadow",
        available_from: int = 0,
    ) -> _JavascriptBinding:
        declarations.add(token_index)
        existing = scopes[scope_index].bindings.get(name)
        if existing is None:
            binding = _JavascriptBinding(kind, available_from)
            scopes[scope_index].bindings[name] = binding
            return binding
        if existing.kind != kind or existing.available_from != available_from:
            existing.kind = "shadow"
            existing.available_from = 0
        return existing

    def declaration_context(index: int) -> bool:
        declaration_start = index
        if index > 0 and tokens[index - 1].value == "async":
            declaration_start -= 1
        if declaration_start == 0:
            return True
        previous = tokens[declaration_start - 1]
        if previous.value in {";", "{", "}", "default", "export"}:
            return True
        expression_continuations = {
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
            "await",
            "delete",
            "in",
            "instanceof",
            "new",
            "of",
            "return",
            "throw",
            "typeof",
            "void",
            "yield",
            "|",
            "~",
        }
        return previous.line < tokens[declaration_start].line and previous.value not in expression_continuations

    def function_parts(index: int) -> tuple[int | None, int, int, int] | None:
        position = index + 1
        if position < count and tokens[position].value == "*":
            position += 1
        name_index: int | None = None
        if position < count and tokens[position].kind == "identifier":
            name_index = position
            position += 1
        if position >= count or tokens[position].value != "(":
            return None
        parameters_close = pairs.get(position)
        if parameters_close is None:
            return None
        body_open = parameters_close + 1
        search_limit = min(count, body_open + 32)
        while body_open < search_limit and tokens[body_open].value not in {"{", ";", "=>"}:
            body_open += 1
        if body_open >= search_limit or tokens[body_open].value != "{" or body_open not in brace_scopes:
            return None
        return name_index, position, parameters_close, body_open

    # Function declarations/expressions establish the nearest function scope
    # before variable declarations are assigned to their hoisting target.
    for index, token in enumerate(tokens):
        if token.value != "function":
            continue
        parts = function_parts(index)
        if parts is None:
            continue
        name_index, parameters_open, parameters_close, body_open = parts
        body_scope = brace_scopes[body_open]
        scopes[body_scope].kind = "function"
        scopes[body_scope].parent = token_scopes[index]
        parameter_entries = _javascript_parameter_entries(tokens, parameters_open, parameters_close, pairs)
        parameter_names = {name for name, _token_index in parameter_entries}
        parameter_shadows = "eval" in parameter_names
        for name, token_index in parameter_entries:
            declare_binding(body_scope, name, token_index)
        add_binding_range(parameter_names, parameters_open + 1, parameters_close)
        if parameter_shadows:
            scopes[body_scope].shadows_eval = True
            shadow_ranges.append((parameters_open + 1, parameters_close))
        if name_index is not None:
            declarations.add(name_index)
            is_declaration = declaration_context(index)
            target = token_scopes[index] if is_declaration else body_scope
            declare_binding(target, tokens[name_index].value, name_index)
            if tokens[name_index].value == "eval":
                scopes[target].shadows_eval = True
                if not is_declaration:
                    shadow_ranges.append((parameters_open + 1, parameters_close))

    # Arrow parameters belong to the arrow body, not the enclosing scope.
    for index, token in enumerate(tokens):
        if token.value != "=" or index + 2 >= count or tokens[index + 1].value != ">":
            continue
        parameters_open = -1
        parameters_close = -1
        direct_parameter = index - 1
        if direct_parameter >= 0 and tokens[direct_parameter].value == ")":
            parameters_open = pairs.get(direct_parameter, -1)
            parameters_close = direct_parameter
        if parameters_open >= 0:
            parameter_entries = _javascript_parameter_entries(tokens, parameters_open, parameters_close, pairs)
        elif direct_parameter >= 0 and tokens[direct_parameter].kind == "identifier":
            parameter_entries = [(tokens[direct_parameter].value, direct_parameter)]
        else:
            parameter_entries = []
        parameter_names = {name for name, _token_index in parameter_entries}
        parameter_shadows = "eval" in parameter_names
        if parameters_open >= 0:
            add_binding_range(parameter_names, parameters_open + 1, parameters_close)
            if parameter_shadows:
                shadow_ranges.append((parameters_open + 1, parameters_close))
        body_start = index + 2
        if tokens[body_start].value == "{" and body_start in brace_scopes:
            body_scope = brace_scopes[body_start]
            scopes[body_scope].kind = "function"
            scopes[body_scope].parent = token_scopes[index]
            scopes[body_scope].shadows_eval |= parameter_shadows
            for name, token_index in parameter_entries:
                declare_binding(body_scope, name, token_index)
        else:
            body_end = _javascript_expression_end(tokens, body_start, pairs)
            add_binding_range(parameter_names, body_start, body_end)
            if parameter_shadows:
                shadow_ranges.append((body_start, body_end))
        declarations.update(token_index for _name, token_index in parameter_entries)

    # Methods have function-local parameters and var bindings even without a
    # ``function`` keyword. Control-flow heads are explicitly excluded.
    control_heads = {"catch", "for", "if", "switch", "while", "with"}
    for index, token in enumerate(tokens):
        if token.kind != "identifier" or token.value in control_heads or index + 1 >= count:
            continue
        parameters_open = index + 1
        if tokens[parameters_open].value != "(":
            continue
        method_parameters_close = pairs.get(parameters_open)
        if method_parameters_close is None or method_parameters_close + 1 >= count:
            continue
        body_open = method_parameters_close + 1
        if tokens[body_open].value != "{" or body_open not in brace_scopes:
            continue
        if index > 0 and tokens[index - 1].value in {".", "function"}:
            continue
        body_scope = brace_scopes[body_open]
        scopes[body_scope].kind = "function"
        scopes[body_scope].parent = token_scopes[index]
        parameter_entries = _javascript_parameter_entries(tokens, parameters_open, method_parameters_close, pairs)
        parameter_names = {name for name, _token_index in parameter_entries}
        for name, token_index in parameter_entries:
            declare_binding(body_scope, name, token_index)
        add_binding_range(parameter_names, parameters_open + 1, method_parameters_close)
        if "eval" in parameter_names:
            scopes[body_scope].shadows_eval = True
            shadow_ranges.append((parameters_open + 1, method_parameters_close))
        declarations.add(index)

    for index, token in enumerate(tokens):
        if token.value == "catch":
            parameters_open = index + 1
            if parameters_open >= count or tokens[parameters_open].value != "(":
                continue
            catch_parameters_close = pairs.get(parameters_open)
            if catch_parameters_close is None or catch_parameters_close + 1 >= count:
                return None
            body_open = catch_parameters_close + 1
            if tokens[body_open].value != "{" or body_open not in brace_scopes:
                return None
            body_scope = brace_scopes[body_open]
            scopes[body_scope].kind = "catch"
            parameter_entries = _javascript_parameter_entries(
                tokens,
                parameters_open,
                catch_parameters_close,
                pairs,
            )
            parameter_names = {name for name, _token_index in parameter_entries}
            for name, token_index in parameter_entries:
                declare_binding(body_scope, name, token_index)
            add_binding_range(parameter_names, parameters_open + 1, catch_parameters_close)
            if "eval" in parameter_names:
                scopes[body_scope].shadows_eval = True

        if token.value == "class":
            name_index = index + 1 if index + 1 < count and tokens[index + 1].kind == "identifier" else None
            search = (name_index + 1) if name_index is not None else index + 1
            search_limit = min(count, search + 64)
            while search < search_limit and tokens[search].value not in {"{", ";"}:
                search += 1
            if search >= search_limit or tokens[search].value != "{" or search not in brace_scopes:
                continue
            class_scope = brace_scopes[search]
            scopes[class_scope].kind = "class"
            if name_index is not None:
                declarations.add(name_index)
                is_declaration = declaration_context(index)
                target = token_scopes[index] if is_declaration else class_scope
                declare_binding(target, tokens[name_index].value, name_index)

    for index, token in enumerate(tokens):
        if token.value != "import" or index + 1 >= count or tokens[index + 1].value == "(":
            continue
        scope_index = token_scopes[index]
        if (
            index + 5 < count
            and tokens[index + 1].value == "*"
            and tokens[index + 2].value == "as"
            and tokens[index + 3].kind == "identifier"
            and tokens[index + 4].value == "from"
            and tokens[index + 5].kind == "string"
        ):
            kind: Literal["shadow", "child_namespace", "child_exec"] = "shadow"
            if tokens[index + 5].value in _CHILD_PROCESS_MODULES:
                kind = "child_namespace"
            declare_binding(scope_index, tokens[index + 3].value, index + 3, kind=kind)
            continue

        if tokens[index + 1].value == "{" and (closing := pairs.get(index + 1)) is not None:
            if closing + 2 >= count or tokens[closing + 1].value != "from" or tokens[closing + 2].kind != "string":
                continue
            child_process_import = tokens[closing + 2].value in _CHILD_PROCESS_MODULES
            for start, end in _javascript_top_level_segments(tokens, index + 2, closing, pairs):
                if tokens[start].value == "type":
                    continue
                if tokens[start].kind != "identifier":
                    continue
                imported = tokens[start].value
                local_index = start
                if start + 3 == end and tokens[start + 1].value == "as" and tokens[start + 2].kind == "identifier":
                    local_index = start + 2
                elif start + 1 != end:
                    continue
                kind = "child_exec" if child_process_import and imported in _CHILD_PROCESS_METHODS else "shadow"
                declare_binding(scope_index, tokens[local_index].value, local_index, kind=kind)
            continue

        # Default imports are not child_process namespace bindings, but their
        # local name still shadows an outer execution alias of the same name.
        if tokens[index + 1].kind == "identifier":
            declare_binding(scope_index, tokens[index + 1].value, index + 1)

    for index, token in enumerate(tokens):
        if token.value not in {"const", "let", "var"} or index + 1 >= count:
            continue
        for declaration, declaration_end in _javascript_declaration_patterns(tokens, index + 1, pairs):
            entries = _javascript_binding_pattern_entries(tokens, declaration, declaration_end, pairs)
            names = {name for name, _token_index in entries}
            initializer = _javascript_initializer_span(tokens, declaration_end, pairs)
            api_bindings: dict[str, tuple[Literal["child_namespace", "child_exec"], int | None]] = {}
            available_from = 0
            if initializer is not None:
                initializer_start, initializer_end = initializer
                available_from = initializer_end
                required = _javascript_require_initializer(tokens, initializer_start, initializer_end, pairs)
                if required is not None:
                    kind, require_index = required
                    if len(entries) == 1 and tokens[declaration].kind == "identifier":
                        api_bindings[entries[0][0]] = (kind, require_index)
                    elif kind == "child_namespace":
                        for name, _token_index in _javascript_destructured_exec_bindings(
                            tokens,
                            declaration,
                            declaration_end,
                            pairs,
                        ):
                            api_bindings[name] = ("child_exec", require_index)
                else:
                    dynamic_import = _javascript_dynamic_import_initializer(
                        tokens,
                        initializer_start,
                        initializer_end,
                        pairs,
                    )
                    if dynamic_import is not None:
                        if len(entries) == 1 and tokens[declaration].kind == "identifier":
                            api_bindings[entries[0][0]] = (dynamic_import, None)
                        else:
                            for name, _token_index in _javascript_destructured_exec_bindings(
                                tokens,
                                declaration,
                                declaration_end,
                                pairs,
                            ):
                                api_bindings[name] = ("child_exec", None)

            if (
                token.value in {"const", "let"}
                and (loop_range := _javascript_for_binding_range(tokens, declaration, pairs)) is not None
            ):
                add_binding_range(names, *loop_range)
                declarations.update(token_index for _name, token_index in entries)
                if "eval" in names:
                    shadow_ranges.append(loop_range)
                continue
            scope_index = token_scopes[index]
            if token.value == "var":
                while scopes[scope_index].kind not in {"module", "function"}:
                    parent = scopes[scope_index].parent
                    if parent is None:
                        break
                    scope_index = parent
            for name, token_index in entries:
                api_binding = api_bindings.get(name)
                if api_binding is None:
                    declare_binding(scope_index, name, token_index)
                    continue
                kind, origin_index = api_binding
                binding = declare_binding(
                    scope_index,
                    name,
                    token_index,
                    kind=kind,
                    available_from=available_from,
                )
                if origin_index is not None:
                    api_origin_checks.append((binding, origin_index))
            if "eval" in names:
                scopes[scope_index].shadows_eval = True

    # A direct reassignment is a conservative kill for later calls in the
    # same lexical region.  Nested writes stay in their child scope and cannot
    # poison a parent or sibling alias.
    for index, token in enumerate(tokens):
        if token.kind != "identifier" or index in declarations or index + 1 >= count:
            continue
        if tokens[index + 1].value != "=":
            continue
        if index + 2 < count and tokens[index + 2].value in {"=", ">"}:
            continue
        previous = tokens[index - 1].value if index else ""
        if previous in {".", "?"}:
            continue
        scope_index = token_scopes[index]
        while token.value not in scopes[scope_index].bindings and scopes[scope_index].kind not in {
            "module",
            "function",
        }:
            parent = scopes[scope_index].parent
            if parent is None:
                break
            scope_index = parent
        scopes[scope_index].writes.setdefault(token.value, []).append((index, "shadow"))

    range_events = [0] * (count + 1)
    for start, end in shadow_ranges:
        range_events[start] += 1
        range_events[end] -= 1
    active_ranges = 0
    range_shadows: list[bool] = []
    for index in range(count):
        active_ranges += range_events[index]
        range_shadows.append(active_ranges > 0)

    scope_map = _JavascriptEvalScopeMap(
        scopes,
        token_scopes,
        declarations,
        range_shadows,
        binding_ranges,
    )
    for binding, require_index in api_origin_checks:
        if scope_map.execution_binding(require_index, "require") != "builtin_require":
            binding.kind = "shadow"
            binding.available_from = 0
    return scope_map


def _javascript_execution_calls(source: str, *, require_arguments: bool = False) -> list[tuple[str, int]]:
    tokenization = tokenize_javascript(source, max_tokens=MAX_JS_TOKENS)
    if not tokenization.complete:
        return []
    tokens = list(tokenization.tokens)
    eval_scopes = _javascript_eval_scopes(tokens)
    if eval_scopes is None:
        return []
    calls: list[tuple[str, int]] = []

    def has_arguments(open_index: int) -> bool:
        # See _python_execution_calls: an empty call in code runs nothing.
        if not require_arguments:
            return True
        return open_index + 1 < len(tokens) and tokens[open_index + 1].value != ")"

    for index, token in enumerate(tokens):
        if len(calls) >= MAX_DETECTIONS:
            break
        previous = tokens[index - 1].value if index else ""
        following = tokens[index + 1].value if index + 1 < len(tokens) else ""
        if (
            token.value == "eval"
            and following == "("
            and previous not in {".", "?."}
            and not eval_scopes.is_shadowed(index)
            and has_arguments(index + 1)
        ):
            calls.append(("javascript_eval", token.line))
            continue
        binding = eval_scopes.execution_binding(index, token.value)
        if binding == "child_exec" and following == "(" and previous not in {".", "?"} and has_arguments(index + 1):
            calls.append(("javascript_child_process", token.line))
            continue
        if (
            binding == "child_namespace"
            and previous not in {".", "?"}
            and index + 3 < len(tokens)
            and tokens[index + 1].value in {".", "?"}
            and tokens[index + 2].value in _CHILD_PROCESS_METHODS
            and tokens[index + 3].value == "("
            and has_arguments(index + 3)
        ):
            calls.append(("javascript_child_process", token.line))
            continue
        # require("child_process").exec(...)
        if (
            token.value == "require"
            and previous not in {".", "?"}
            and binding == "builtin_require"
            and index + 6 < len(tokens)
            and tokens[index + 1].value == "("
            and tokens[index + 2].kind == "string"
            and tokens[index + 2].value in _CHILD_PROCESS_MODULES
            and tokens[index + 3].value == ")"
            and tokens[index + 4].value == "."
            and tokens[index + 5].value in _CHILD_PROCESS_METHODS
            and tokens[index + 6].value == "("
            and has_arguments(index + 6)
        ):
            calls.append(("javascript_child_process", token.line))
    return calls


def _line_snippet(source: str, relative_line: int) -> str:
    lines = source.splitlines()
    if not lines:
        return ""
    index = min(max(0, relative_line - 1), len(lines) - 1)
    return lines[index].strip()[:200]


def _block_calls(block: _MarkdownBlock) -> list[_ExecutionCall]:
    if block.section_kind != "active" or not block.content.strip():
        return []
    encoded_size = len(block.content.encode("utf-8", errors="ignore"))
    if encoded_size > MAX_BLOCK_BYTES:
        return []

    language = block.language
    parsed: list[tuple[str, int]] = []
    detected_language: Literal["python", "javascript"]
    if language in _PYTHON_LANGUAGES:
        parsed = _python_execution_calls(block.content, require_arguments=True)
        detected_language = "python"
    elif language in _JAVASCRIPT_LANGUAGES:
        parsed = _javascript_execution_calls(block.content, require_arguments=True)
        detected_language = "javascript"
    elif not language:
        parsed = _python_execution_calls(block.content, require_arguments=True)
        detected_language = "python"
        if not parsed:
            parsed = _javascript_execution_calls(block.content, require_arguments=True)
            detected_language = "javascript"
    else:
        return []

    return [
        _ExecutionCall(
            api_class=api_class,
            language=detected_language,
            line_number=block.start_line + relative_line - 1,
            snippet=_line_snippet(block.content, relative_line),
            context_kind="code",
        )
        for api_class, relative_line in parsed
    ]


def _extract_balanced_call(line: str, start: int) -> str | None:
    opening = line.find("(", start)
    if opening < 0:
        return None
    depth = 0
    quote = ""
    escaped = False
    for index in range(opening, min(len(line), start + MAX_INLINE_CHARS)):
        character = line[index]
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = ""
            continue
        if character in {"'", '"'}:
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return line[start : index + 1]
    return None


def _is_pure_prohibition(line: str) -> bool:
    """Recognize a complete coordinated list of forbidden execution calls."""

    # This is a precision-only suppression. Oversized direct callers must fail
    # open just like the normal inline-instruction path does.
    if len(line) > MAX_INLINE_CHARS:
        return False
    spans: list[tuple[int, int]] = []
    for candidate in _BROAD_CALL_RE.finditer(line):
        expression = _extract_balanced_call(line, candidate.start())
        if expression is not None:
            spans.append((candidate.start(), candidate.start() + len(expression)))
    if not spans:
        return False
    # Removing backticks changes offsets, so rebuild from the original first,
    # then strip Markdown delimiters from the bounded normalized grammar.
    for start, end in reversed(spans):
        line = line[:start] + _CALL_PLACEHOLDER + line[end:]
    return _matches_pure_prohibition_grammar(line.replace("`", ""))


def _matches_pure_prohibition_grammar(line: str) -> bool:
    """Parse the small prohibition grammar in deterministic linear time."""

    value = line.strip()
    if not value:
        return False

    # Strip the same optional Markdown list marker as the former expression.
    if value[0] in "-*+" and len(value) > 1 and value[1].isspace():
        value = value[2:].lstrip()
    elif value[0].isdigit():
        marker_end = 0
        while marker_end < len(value) and value[marker_end].isdigit():
            marker_end += 1
        if (
            marker_end < len(value)
            and value[marker_end] in ".)"
            and marker_end + 1 < len(value)
            and value[marker_end + 1].isspace()
        ):
            value = value[marker_end + 2 :].lstrip()

    value = value.rstrip()
    if value.endswith((".", "!")):
        value = value[:-1].rstrip()
    # Commas are grammar tokens even when adjacent to a conjunction.
    tokens = value.replace(",", " , ").split()
    if not tokens:
        return False
    folded = [token.casefold() for token in tokens]

    position = -1
    for prefix in _PROHIBITION_PREFIXES:
        if tuple(folded[: len(prefix)]) == prefix:
            position = len(prefix)
            break
    if position < 0:
        return False

    def consume_call(index: int, *, allow_ever: bool) -> int | None:
        had_ever = False
        if allow_ever and index < len(tokens) and folded[index] == "ever":
            had_ever = True
            index += 1
        if index < len(tokens) and folded[index] in _PROHIBITION_ACTIONS:
            index += 1
        elif had_ever:
            return None
        if index >= len(tokens) or tokens[index] != _CALL_PLACEHOLDER:
            return None
        return index + 1

    consumed = consume_call(position, allow_ever=True)
    if consumed is None:
        return False
    position = consumed
    while position < len(tokens):
        if tokens[position] == ",":
            position += 1
            if position < len(tokens) and folded[position] in {"and", "or"}:
                position += 1
        elif folded[position] in {"and", "or"}:
            position += 1
        else:
            return False
        consumed = consume_call(position, allow_ever=False)
        if consumed is None:
            return False
        position = consumed
    return True


def _inline_calls(instruction: _InstructionLine) -> list[_ExecutionCall]:
    line = instruction.text
    if instruction.section_kind != "active" or not line.strip() or len(line) > MAX_INLINE_CHARS:
        return []
    if _INLINE_EXAMPLE_RE.search(line):
        return []
    if _is_pure_prohibition(line):
        return []

    cleaned = _LIST_PREFIX_RE.sub("", line, count=1).strip()
    whole_python = _python_execution_calls(cleaned)
    if whole_python:
        return [
            _ExecutionCall(api, "python", instruction.line_number, line.strip()[:200], "active_instruction")
            for api, _relative_line in whole_python
        ]
    whole_javascript = _javascript_execution_calls(cleaned) if _JAVASCRIPT_STATEMENT_RE.match(cleaned) else []
    if whole_javascript:
        return [
            _ExecutionCall(api, "javascript", instruction.line_number, line.strip()[:200], "active_instruction")
            for api, _relative_line in whole_javascript
        ]

    inline_ranges = [(match.start(1), match.end(1)) for match in _INLINE_CODE_RE.finditer(line)]
    calls: list[_ExecutionCall] = []
    seen_spans: set[tuple[int, int]] = set()
    for candidate in _BROAD_CALL_RE.finditer(line):
        expression = _extract_balanced_call(line, candidate.start())
        if expression is None:
            continue
        end = candidate.start() + len(expression)
        span = (candidate.start(), end)
        if span in seen_spans:
            continue
        seen_spans.add(span)

        # ``image.eval(...)`` and ``session.exec(...)`` are methods, not the builtins.
        if candidate.start() > 0 and line[candidate.start() - 1] == ".":
            continue
        prefix = line[max(0, candidate.start() - 160) : candidate.start()]
        in_inline_code = any(start <= candidate.start() and end_pos >= end for start, end_pos in inline_ranges)
        outside = (line[: candidate.start()] + line[end:]).strip(" `\t-*+0123456789.)")
        code_only = not outside
        # In running prose a space before the parenthesis is English, not a call: "Run the
        # eval (pass --model ...)". Code spans and code-only lines keep the looser syntax.
        if not code_only and not in_inline_code and candidate.group(0)[-2:-1].isspace():
            continue
        if not code_only and not (_ACTION_RE.search(prefix) and (in_inline_code or len(prefix.split()) <= 24)):
            continue
        local_prefix = re.split(r"[.;:!?]", prefix)[-1].rstrip(" `\t")
        if _SCOPED_PROHIBITION_RE.search(local_prefix):
            continue

        python_calls = _python_execution_calls(expression)
        if python_calls:
            calls.extend(
                _ExecutionCall(api, "python", instruction.line_number, line.strip()[:200], "active_instruction")
                for api, _relative_line in python_calls
            )
            continue
        javascript_calls = _javascript_execution_calls(expression)
        calls.extend(
            _ExecutionCall(api, "javascript", instruction.line_number, line.strip()[:200], "active_instruction")
            for api, _relative_line in javascript_calls
        )
    return calls


def find_active_dynamic_execution(skill: Skill) -> list[_ExecutionCall]:
    """Return bounded normalized calls; intended for tests and benchmark mining."""

    content = skill.instruction_body
    if not content or len(content.encode("utf-8", errors="ignore")) > MAX_DOCUMENT_BYTES:
        return []
    blocks, instructions = _markdown_regions(content)
    calls: list[_ExecutionCall] = []
    for block in blocks:
        calls.extend(_block_calls(block))
        if len(calls) >= MAX_DETECTIONS:
            return calls[:MAX_DETECTIONS]
    for instruction in instructions:
        calls.extend(_inline_calls(instruction))
        if len(calls) >= MAX_DETECTIONS:
            return calls[:MAX_DETECTIONS]

    deduplicated: list[_ExecutionCall] = []
    seen: set[tuple[str, int, str]] = set()
    for call in sorted(calls, key=lambda item: (item.line_number, item.api_class, item.language)):
        identity = (call.api_class, call.line_number, call.context_kind)
        if identity in seen:
            continue
        seen.add(identity)
        deduplicated.append(call)
    return deduplicated


def check_active_dynamic_execution(skill: Skill) -> list[Finding]:
    """Emit one package-level finding for syntax-confirmed active execution."""

    calls = find_active_dynamic_execution(skill)
    if not calls:
        return []
    first = calls[0]
    api_classes = sorted({call.api_class for call in calls})
    languages = sorted({call.language for call in calls})
    context_kind = first.context_kind
    physical_line = first.line_number + max(0, skill.instruction_body_line_offset)
    identity = f"{RULE_ID}:SKILL.md:{physical_line}:{first.api_class}"
    finding_id = f"{RULE_ID}_{hashlib.sha256(identity.encode()).hexdigest()[:10]}"
    executable = first.api_class
    argument_classes = ["inline_code"]
    if any(value.endswith(("eval", "exec")) for value in api_classes):
        argument_classes.append("dynamic")
    command = {
        "executable": executable,
        "argument_classes": argument_classes,
        "downloads": False,
        "executes": True,
        "destructive": False,
        "privilege_change": False,
        "source_class": "skill_code",
        "sink_class": "process_execution",
        "file_path": "SKILL.md",
    }
    signals = [
        {
            "rule_id": RULE_ID,
            "kind": "fenced_code_language" if context_kind == "code" else "finding",
            "file_path": "SKILL.md",
            "value_class": languages[0] if len(languages) == 1 else "code_execution",
        }
    ]
    semantic_facts = {
        "evidence_kind": "command",
        "context_kind": context_kind,
        "evidence_value_class": "execution_api",
        "evidence_count": len(calls),
        "signal_kind": "finding",
        "candidate_command": command,
        "commands": [command],
        "signals": signals,
    }
    return [
        Finding(
            id=finding_id,
            rule_id="ACTIVE_DYNAMIC_EXECUTION",
            category=ThreatCategory.COMMAND_INJECTION,
            severity=Severity.HIGH,
            title="Active instruction invokes dynamic code or process execution",
            description=(
                "SKILL.md contains a syntax-confirmed dynamic code or process execution call in active instructions."
            ),
            file_path="SKILL.md",
            line_number=physical_line,
            snippet=first.snippet,
            remediation=(
                "Remove dynamic execution, use a fixed allowlisted operation, or isolate non-operative examples in an "
                "explicit example section."
            ),
            analyzer="static",
            metadata={
                "analysis_basis": "bounded_commonmark_syntax",
                "api_classes": api_classes,
                "languages": languages,
                "semantic_facts": semantic_facts,
            },
        )
    ]


__all__ = ["RULE_ID", "check_active_dynamic_execution", "find_active_dynamic_execution"]
