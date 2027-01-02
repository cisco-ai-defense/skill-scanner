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

"""Find the method calls made on a variable that holds a socket.

``s.connect(...)`` is a network connection only while ``s`` is a socket. The
name can be a database module later in the file, or in another function, so each
function is followed on its own and an assignment of something else ends the
socket. Where the code can take several paths, a name that is a socket on any of
them counts as one.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterable, Iterator

_Function = ast.FunctionDef | ast.AsyncFunctionDef
_NEW_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
# With more names than this, a name that is ever a socket counts as one everywhere.
_MAX_TRACKED_NAMES = 200


def named_socket_calls(tree: ast.AST, is_socket: Callable[[ast.AST], bool]) -> list[ast.Call]:
    """Return ``name.method(...)`` calls on names that hold a socket, in source order.

    ``is_socket`` tells whether an expression creates one.
    """
    functions = [node for node in ast.walk(tree) if isinstance(node, _Function)]
    every_name = _socket_names(tree.body if isinstance(tree, ast.Module) else [], is_socket)
    for function in functions:
        every_name |= _socket_names(function.body, is_socket)
    if not every_name:
        return []
    try:
        if len(every_name) > _MAX_TRACKED_NAMES:
            raise RecursionError
        calls = list(_SocketFlow(tree, functions, is_socket).calls)
    except RecursionError:
        calls = [node for node in ast.walk(tree) if _receiver(node) in every_name]  # type: ignore[misc]
    return sorted(calls, key=lambda call: (call.lineno, call.col_offset))


class _SocketFlow:
    def __init__(self, tree: ast.AST, functions: list[_Function], is_socket: Callable[[ast.AST], bool]) -> None:
        self.calls: dict[ast.Call, None] = {}  # Without duplicates: a loop condition is read twice
        self._is_socket = is_socket
        # A function can set these for the rest of the file at any time.
        self._shared: set[str] = set()
        for function in functions:
            self._shared |= _declared_outside(function) & _socket_names(function.body, is_socket)
        self._scope(getattr(tree, "body", []), set(self._shared), set())

    def _scope(self, body: list[ast.stmt], live: set[str], enclosing: set[str]) -> None:
        nested: list[_Function] = []
        self._block(body, live, nested)
        # A nested function can run whenever a name of this scope is a socket.
        base = enclosing | self._shared
        visible = base | _socket_names(body, self._is_socket, base)
        for function in nested:
            own = (_parameters(function.args) | _stored_names(function.body)) - _declared_outside(function)
            self._scope(function.body, visible - own, visible - own)

    def _block(self, body: Iterable[ast.stmt], live: set[str], nested: list[_Function]) -> set[str]:
        """Follow statements from the names in ``live`` and return those that hold a socket afterwards."""
        for statement in body:
            live = self._statement(statement, live, nested)
        return live

    def _statement(self, statement: ast.stmt, live: set[str], nested: list[_Function]) -> set[str]:
        for child in ast.iter_child_nodes(statement):
            if isinstance(child, ast.expr):
                self._expression(child, live)
                live = live | _walrus_sockets(child, self._is_socket, live)
        if isinstance(statement, _Function):
            for default in (*statement.args.defaults, *filter(None, statement.args.kw_defaults)):
                self._expression(default, live)
            nested.append(statement)
            return self._without(live, {statement.name})
        if isinstance(statement, ast.ClassDef):
            self._block(statement.body, set(live), nested)
            return self._without(live, {statement.name})
        if isinstance(statement, ast.If):
            after: set[str] = set()
            # ``elif`` nests, so a long chain is followed in a loop.
            branch: ast.If | None = statement
            while branch is not None:
                after |= self._block(branch.body, set(live), nested)
                rest = branch.orelse
                branch = rest[0] if len(rest) == 1 and isinstance(rest[0], ast.If) else None
                if branch is None:
                    after |= self._block(rest, set(live), nested)
                else:
                    self._expression(branch.test, live)
                    live = live | _walrus_sockets(branch.test, self._is_socket, live)
            return after
        if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
            # What one round binds is there in the next one.
            entry = live | _socket_names(statement.body, self._is_socket, live)
            if isinstance(statement, ast.While):
                self._expression(statement.test, entry)
            else:
                entry = self._without(entry, _stored_names([statement.target]))
            after = live | self._block(statement.body, entry, nested)
            return after | self._block(statement.orelse, set(after), nested)
        if isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                self._expression(item.context_expr, live)
                if item.optional_vars is not None:
                    live = self._bind([item.optional_vars], item.context_expr, live)
            return self._block(statement.body, live, nested)
        if isinstance(statement, (ast.Try, ast.TryStar)):
            failed = live | _socket_names(statement.body, self._is_socket, live)
            after = self._block(statement.orelse, self._block(statement.body, set(live), nested), nested)
            for handler in statement.handlers:
                after |= self._block(handler.body, self._without(failed, {handler.name or ""}), nested)
            return self._block(statement.finalbody, after | failed if statement.finalbody else after, nested)
        if isinstance(statement, ast.Match):
            after = set()
            subject_is_socket = self._holds_socket(statement.subject, live)
            for case in statement.cases:
                entry = self._without(live, _stored_names([case.pattern]))
                if subject_is_socket:
                    captured = _whole_subject_names(case.pattern)
                    entry |= captured
                    live = live | captured  # Also when the guard fails
                if case.guard is not None:
                    self._expression(case.guard, entry)
                    entry = entry | _walrus_sockets(case.guard, self._is_socket, entry)
                after |= self._block(case.body, entry, nested)
            return after | live
        if isinstance(statement, ast.Assign):
            return self._bind(statement.targets, statement.value, live)
        if isinstance(statement, ast.AnnAssign):
            return self._bind([statement.target], statement.value, live) if statement.value else live
        return self._without(live, _stored_names([statement])) | _socket_names([statement], self._is_socket, live)

    def _bind(self, targets: list[ast.expr], value: ast.expr, live: set[str]) -> set[str]:
        walrus = _walrus_sockets(value, self._is_socket, live)
        holds_socket = self._holds_socket(value, live | walrus)
        live = self._without(live, _stored_names(targets))
        if holds_socket:
            live |= {target.id for target in targets if isinstance(target, ast.Name)}
        return live | walrus

    def _holds_socket(self, value: ast.expr, live: set[str]) -> bool:
        while isinstance(value, ast.NamedExpr):
            value = value.value
        return self._is_socket(value) or (isinstance(value, ast.Name) and value.id in live)

    def _without(self, live: set[str], names: set[str]) -> set[str]:
        return live - (names - self._shared)

    def _expression(self, expression: ast.expr, live: set[str]) -> None:
        pending: list[tuple[ast.AST, frozenset[str]]] = [(expression, frozenset())]
        live = live | _walrus_sockets(expression, self._is_socket, live)
        first_iterables: set[ast.AST] = set()
        while pending:
            node, hidden = pending.pop()
            if isinstance(node, ast.Lambda):
                hidden |= _parameters(node.args)
            elif isinstance(node, _COMPREHENSIONS):
                # The first iterable is evaluated outside the comprehension. Reading it
                # inside as well would double the work with every nested one.
                first_iterables.add(node.generators[0].iter)
                pending.append((node.generators[0].iter, hidden))
                hidden |= _stored_names([generator.target for generator in node.generators])
            receiver = _receiver(node)
            if receiver in live and receiver not in hidden:
                self.calls[node] = None  # type: ignore[index]
            pending.extend((child, hidden) for child in ast.iter_child_nodes(node) if child not in first_iterables)


def _receiver(node: ast.AST) -> str | None:
    """The name whose method is called, if ``node`` is such a call."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
        return node.func.value.id
    return None


def _same_scope(nodes: Iterable[ast.AST]) -> Iterator[ast.AST]:
    """Walk ``nodes`` without entering the functions, classes and lambdas in them."""
    pending = list(nodes)
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, (*_NEW_SCOPES, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(node))


def _unwrap_named_expr(expr: ast.expr) -> ast.expr:
    while isinstance(expr, ast.NamedExpr):
        expr = expr.value
    return expr


def _socket_names(
    nodes: Iterable[ast.AST],
    is_socket: Callable[[ast.AST], bool],
    seed: Iterable[str] = (),
) -> set[str]:
    """Every name that these statements bind to a socket (directly or via alias)."""
    names: set[str] = set()
    aliases: dict[str, set[str]] = {}

    def record(value: ast.expr, targets: Iterable[str]) -> None:
        target_list = list(targets)
        if not target_list:
            return
        unwrapped = _unwrap_named_expr(value)
        if is_socket(unwrapped):
            names.update(target_list)
        elif isinstance(unwrapped, ast.Name):
            aliases.setdefault(unwrapped.id, set()).update(target_list)

    for node in _same_scope(nodes):
        if isinstance(node, ast.Assign):
            record(node.value, (target.id for target in node.targets if isinstance(target, ast.Name)))
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            if isinstance(node.target, ast.Name):
                record(node.value, (node.target.id,))
        elif isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
            record(node.context_expr, (node.optional_vars.id,))
        elif isinstance(node, ast.Match):
            captured: set[str] = set()
            for case in node.cases:
                captured |= _whole_subject_names(case.pattern)
            record(node.subject, captured)
        elif isinstance(node, ast.ClassDef):
            names |= _socket_names(node.body, is_socket, names | set(seed))

    if aliases:
        frontier = list(names | set(seed))
        visited = set(frontier)
        while frontier:
            src = frontier.pop()
            for dst in aliases.get(src, ()):
                names.add(dst)
                if dst not in visited:
                    visited.add(dst)
                    frontier.append(dst)
    return names


def _walrus_sockets(
    expression: ast.expr,
    is_socket: Callable[[ast.AST], bool],
    live: Iterable[str] = (),
) -> set[str]:
    walrus_nodes = [node for node in _same_scope([expression]) if isinstance(node, ast.NamedExpr)]
    if not walrus_nodes:
        return set()
    known = set(live)
    found: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in walrus_nodes:
            target = node.target.id
            if target in found:
                continue
            val = _unwrap_named_expr(node.value)
            if is_socket(val) or (isinstance(val, ast.Name) and val.id in known):
                found.add(target)
                known.add(target)
                changed = True
    return found


def _stored_names(nodes: Iterable[ast.AST]) -> set[str]:
    """Every name that these nodes bind or delete."""
    names: set[str] = set()
    for node in _same_scope(nodes):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(alias.asname or alias.name.partition(".")[0] for alias in node.names)
        elif isinstance(node, (*_NEW_SCOPES, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            names.update({node.name} if node.name else ())
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
    return names


def _whole_subject_names(pattern: ast.pattern) -> set[str]:
    """Names that a ``case`` pattern binds to the matched object itself."""
    names: set[str] = set()
    pending = [pattern]
    while pending:
        part = pending.pop()
        if isinstance(part, ast.MatchAs):
            names.update({part.name} if part.name else ())
            pending.extend([part.pattern] if part.pattern else ())
        elif isinstance(part, ast.MatchOr):
            pending.extend(part.patterns)
    return names


def _declared_outside(function: _Function) -> set[str]:
    """Names the function declares ``global`` or ``nonlocal``."""
    return {
        name
        for node in _same_scope(function.body)
        if isinstance(node, (ast.Global, ast.Nonlocal))
        for name in node.names
    }


def _parameters(arguments: ast.arguments) -> set[str]:
    extra = filter(None, (arguments.vararg, arguments.kwarg))
    return {item.arg for item in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs, *extra)}
