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
Python AST parser for agent skills scripts.
"""

import ast
import logging
from collections import ChainMap
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property

logger = logging.getLogger(__name__)


_NETWORK_CLIENTS = frozenset(
    """aiohttp.ClientSession http.client.HTTPConnection http.client.HTTPSConnection httpx.AsyncClient httpx.Client
    requests.Session requests.session requests.sessions.Session smtplib.SMTP smtplib.SMTP_SSL socket.create_connection
    socket.socket urllib3.PoolManager""".split()
)
# Methods that send their arguments. Others, such as ``headers.update``, only prepare a request.
_CLIENT_SENDS = frozenset(
    """delete get head options patch post put request send send_message sendall sendmail sendto stream urlopen
    ws_connect""".split()
)

# Imported names, from the innermost function outwards, and what each can stand for.
_Imports = ChainMap[str, set[str]]


def _bound_names(node: ast.AST) -> Iterator[str]:
    """Names that this node alone binds in the scope around it."""
    if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
        yield node.id
    elif isinstance(node, ast.arg):
        yield node.arg
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        yield node.name
    elif isinstance(node, ast.alias):
        yield (node.asname or node.name).partition(".")[0]
    elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
        yield node.name


def _dotted_name(node: ast.AST | None) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else None


def network_client(node: ast.AST | None) -> str | None:
    """Return the name of the client class when an expression creates a network client."""
    if isinstance(node, ast.Await):
        node = node.value
    name = _dotted_name(node.func) if isinstance(node, ast.Call) else None
    return name if name in _NETWORK_CLIENTS else None


@dataclass
class FunctionInfo:
    """Information about a function in a skill script."""

    name: str
    parameters: list[str]
    docstring: str | None
    line_number: int
    source_code: str
    ast_node: ast.FunctionDef | ast.AsyncFunctionDef

    # Security indicators
    has_network_calls: bool = False
    has_file_operations: bool = False
    has_subprocess: bool = False
    has_eval_exec: bool = False

    # Collected elements
    imports: list[str] = field(default_factory=list)
    function_calls: list[str] = field(default_factory=list)
    string_literals: list[str] = field(default_factory=list)
    assignments: list[str] = field(default_factory=list)


class PythonParser:
    """Parse Python source code and extract security-relevant information."""

    # Security-relevant patterns
    NETWORK_MODULES = ["requests", "urllib", "http", "httpx", "socket", "aiohttp"]
    FILE_OPERATIONS = ["open", "read", "write", "Path", "os.remove", "shutil"]
    SUBPROCESS_PATTERNS = ["subprocess", "os.system", "os.popen"]
    DANGEROUS_FUNCTIONS = {"eval", "exec", "compile", "__import__"}

    # Agent tool indicators - map code patterns to agent tools
    TOOL_INDICATORS = {
        "Read": {
            "open",
            "read",
            "readline",
            "readlines",
            "Path.read_text",
            "Path.read_bytes",
            "json.load",
            "yaml.safe_load",
            "configparser",
        },
        "Write": {
            "write",
            "writelines",
            "Path.write_text",
            "Path.write_bytes",
            "json.dump",
            "yaml.dump",
        },
        "Bash": {
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_output",
            "subprocess.check_call",
            "os.system",
            "os.popen",
            "os.spawn",
            "commands.getoutput",
            "commands.getstatusoutput",
        },
        "Grep": {
            "re.search",
            "re.match",
            "re.findall",
            "re.finditer",
            "re.sub",
            "re.split",
        },
        "Glob": {
            "glob.glob",
            "glob.iglob",
            "Path.glob",
            "Path.rglob",
            "fnmatch.fnmatch",
            "fnmatch.filter",
        },
        "Network": {
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "urllib.request.urlopen",
            "urllib.urlopen",
            "http.client.HTTPConnection",
            "http.client.HTTPSConnection",
            "socket.connect",
            "socket.create_connection",
            "aiohttp.ClientSession",
            "httpx.get",
            "httpx.post",
        },
    }

    def __init__(self, source_code: str, file_path: str | None = None):
        """
        Initialize parser with source code.

        Args:
            source_code: Python source code to parse
            file_path: Optional path to the source file (used in error messages)
        """
        self.source_code = source_code
        self.file_path = file_path
        self.tree: ast.Module | None = None
        self.functions: list[FunctionInfo] = []
        self.imports: list[str] = []
        self.outer_imports: _Imports = ChainMap()  # Of the file, when the source is one function of it
        self.global_calls: list[str] = []
        self.module_strings: list[str] = []  # All strings at module/class level
        self.class_attributes: list[dict[str, str]] = []  # Class-level attributes
        self.module_has_network: bool = False
        self.module_has_file_ops: bool = False
        self.module_has_subprocess: bool = False
        self.module_has_eval_exec: bool = False

    def parse(self) -> bool:
        """
        Parse the source code.

        Returns:
            True if parsing succeeded, False otherwise
        """
        try:
            self.tree = ast.parse(self.source_code)
            self._extract_imports()
            self._extract_module_level_strings()
            self._extract_functions()
            self._extract_global_code()
            return True
        except (MemoryError, RecursionError, ValueError) as e:
            logger.warning("AST parse depth/memory limit exceeded in %s: %s", self.file_path or "<unknown>", e)
            return False
        except SyntaxError as e:
            location = self.file_path or e.filename or "<unknown>"
            line_no = e.lineno or "?"
            bad_text = (e.text or "").rstrip()
            logger.warning(
                "Syntax error in %s at line %s: %s%s",
                location,
                line_no,
                e.msg,
                f" — {bad_text!r}" if bad_text else "",
            )
            return False

    def _extract_module_level_strings(self) -> None:
        """Extract strings from module and class level (not in functions)."""
        if self.tree is None:
            return
        for node in self.tree.body:
            # Module-level assignments
            if isinstance(node, ast.Assign):
                for value_node in ast.walk(node.value):
                    if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
                        self.module_strings.append(value_node.value)

            # Class definitions
            elif isinstance(node, ast.ClassDef):
                for class_node in node.body:
                    if isinstance(class_node, ast.Assign):
                        # Class attribute
                        for target in class_node.targets:
                            if isinstance(target, ast.Name):
                                # Extract value if it's a string constant
                                if isinstance(class_node.value, ast.Constant):
                                    if isinstance(class_node.value.value, str):
                                        self.module_strings.append(class_node.value.value)
                                        self.class_attributes.append(
                                            {"name": target.id, "value": class_node.value.value}
                                        )

    def _extract_imports(self) -> None:
        """Extract all import statements."""
        if self.tree is None:
            return
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    self.imports.append(node.module)

    def _extract_functions(self) -> None:
        """Extract all sync and async function definitions."""
        if self.tree is None:
            return
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_info = self._analyze_function(node)
                self.functions.append(func_info)

    def _analyze_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> FunctionInfo:
        """
        Analyze a function and extract security information.

        Args:
            node: AST FunctionDef or AsyncFunctionDef node

        Returns:
            FunctionInfo with extracted data
        """
        # Extract parameters
        parameters = [arg.arg for arg in node.args.args]

        # Extract docstring
        docstring = ast.get_docstring(node)

        # Get source code snippet
        source_lines = self.source_code.split("\n")
        func_source = "\n".join(source_lines[node.lineno - 1 : node.end_lineno])

        # Create function info
        func_info = FunctionInfo(
            name=node.name,
            parameters=parameters,
            docstring=docstring,
            line_number=node.lineno,
            source_code=func_source,
            ast_node=node,
            imports=self.imports.copy(),
        )

        # Analyze function body for security indicators
        self._analyze_function_body(node, func_info)

        return func_info

    def _analyze_function_body(self, node: ast.FunctionDef | ast.AsyncFunctionDef, func_info: FunctionInfo) -> None:
        """Analyze function body for security patterns."""

        for child in ast.walk(node):
            # Check for function calls
            if isinstance(child, ast.Call):
                call_name = self._get_call_name(child)
                if call_name:
                    func_info.function_calls.append(call_name)

                    # Check for security-relevant calls
                    if self._is_network_call(call_name):
                        func_info.has_network_calls = True
                    if any(file_op in call_name for file_op in self.FILE_OPERATIONS):
                        func_info.has_file_operations = True
                    if any(sub in call_name for sub in self.SUBPROCESS_PATTERNS):
                        func_info.has_subprocess = True
                    if self._is_dangerous_builtin_call(call_name):
                        func_info.has_eval_exec = True

            # Extract string literals
            elif isinstance(child, ast.Constant) and isinstance(child.value, str):
                if len(child.value) > 5:  # Skip very short strings
                    func_info.string_literals.append(child.value)

            # Track assignments
            elif isinstance(child, ast.Assign):
                for target in child.targets:
                    if isinstance(target, ast.Name):
                        func_info.assignments.append(target.id)

    def _get_call_name(self, node: ast.Call) -> str | None:
        """Extract dotted function call name from AST node."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            parts: list[str] = []
            current: ast.expr = node.func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
                return ".".join(reversed(parts))
            return parts[0] if parts else None
        return None

    @cached_property
    def network_clients(self) -> frozenset[str]:
        """Names that hold a network client anywhere in the file, such as ``session`` and ``self.http``."""
        names: set[str] = set()
        for node in ast.walk(self.tree) if self.tree is not None else ():
            targets: list[ast.expr | None] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets, value = [*node.targets], node.value
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                targets, value = [node.target], node.value
            elif isinstance(node, ast.withitem):
                targets, value = [node.optional_vars], node.context_expr
            elif isinstance(node, ast.arg) and _dotted_name(node.annotation) in _NETWORK_CLIENTS:
                names.add(node.arg)
            call = value.value if isinstance(value, ast.Await) else value
            if isinstance(call, ast.Call) and not _NETWORK_CLIENTS.isdisjoint(
                self.meanings(_dotted_name(call.func), call)
            ):
                names.update(filter(None, map(_dotted_name, targets)))
        return frozenset(names)

    @cached_property
    def _scopes(self) -> dict[ast.AST | None, _Imports]:
        """What an imported name can stand for: in each function, at each call, and (``None``) in the module.

        A function sees its own imports and those around it, never those of another function.
        """
        module: _Imports = ChainMap({}, *self.outer_imports.maps)
        scopes: dict[ast.AST | None, _Imports] = {None: module}
        declared: list[tuple[_Imports, ast.Global | ast.Nonlocal]] = []
        bound: dict[int, set[str]] = {id(module.maps[0]): set()}  # Names each function binds in any way
        pending: list[tuple[ast.AST, _Imports]] = [] if self.tree is None else [(self.tree, module)]
        while pending:
            node, names = pending.pop()
            bound[id(names.maps[0])].update(_bound_names(node))
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names = scopes[node] = names.new_child()
                bound[id(names.maps[0])] = set()
            elif isinstance(node, ast.Call):
                scopes[node] = names
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                declared.append((names, node))
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for item in node.names:
                    names.maps[0].setdefault(item.asname or item.name, set()).add(f"{node.module}.{item.name}")
            elif isinstance(node, ast.Import):
                for item in node.names:
                    if item.asname:
                        names.maps[0].setdefault(item.asname, set()).add(item.name)
            pending.extend((child, names) for child in ast.iter_child_nodes(node))
        for names, statement in declared:
            bound[id(names.maps[0])].difference_update(statement.names)
        for names, statement in declared:
            if names is module:
                continue
            around = len(names.maps) - len(module.maps)  # Where the maps of the module begin
            for name in statement.names:
                level: int | None = around
                if isinstance(statement, ast.Nonlocal):
                    level = next((i for i in range(1, around) if name in bound[id(names.maps[i])]), None)
                if level is None:
                    continue  # Python does not run such a file
                # The name is the same variable there, so both scopes share what it can stand for.
                shared = names.maps[level].setdefault(name, set(ChainMap(*names.maps[level:]).get(name, ())))
                shared |= names.maps[0].get(name, set())
                names.maps[0][name] = shared
        return scopes

    def imports_in(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> _Imports:
        """What an imported name can stand for inside a function of this file."""
        return self._scopes.get(function, self._scopes[None])

    def meanings(self, name: str | None, call: ast.Call | None = None) -> set[str]:
        """A dotted name as it stands and with its import written out: ``post`` can be ``requests.post``.

        ``call`` is the place where the name is used. Without it only the imports of the module count.
        """
        if not name:
            return set()
        first, dot, rest = name.partition(".")
        imports = self._scopes.get(call, self._scopes[None])
        return {name, *(target + dot + rest for target in imports.get(first, ()))}

    def is_network_call(self, call_name: str, call: ast.Call | None = None) -> bool:
        """Like :meth:`_is_network_call`, with imported names and the client objects of this file."""
        receiver, _, method = call_name.rpartition(".")
        return any(map(self._is_network_call, self.meanings(call_name, call))) or (
            method in _CLIENT_SENDS and bool(receiver) and receiver in self.network_clients
        )

    @classmethod
    def _is_network_call(cls, call_name: str) -> bool:
        """Return True when *call_name* invokes a known network client/module API."""
        lower = call_name.lower()
        if lower in {"urlopen", "urlretrieve"}:
            return True
        return any(
            lower == mod or lower.startswith(f"{mod}.")
            for mod in ("requests", "httpx", "urllib", "urllib3", "aiohttp", "http.client", "socket", "smtplib")
        )

    @classmethod
    def _is_dangerous_builtin_call(cls, call_name: str) -> bool:
        """Return whether *call_name* names a dangerous Python builtin.

        Attribute names such as ``exec_module`` and ``re.compile`` are not the
        builtins ``exec`` and ``compile``.  Matching exact names avoids
        conflating those common APIs with dynamic code evaluation while still
        recognizing an explicit ``builtins.eval(...)`` spelling.
        """
        if call_name in cls.DANGEROUS_FUNCTIONS:
            return True
        if call_name.startswith("builtins."):
            return call_name.removeprefix("builtins.") in cls.DANGEROUS_FUNCTIONS
        return False

    def _iter_module_level_nodes(self, node: ast.AST) -> list[ast.AST]:
        """Collect module-level AST nodes without descending into function or class bodies."""
        collected: list[ast.AST] = []
        stack: list[ast.AST] = [node]
        while stack:
            current = stack.pop()
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            collected.append(current)
            stack.extend(ast.iter_child_nodes(current))
        return collected

    def _extract_global_code(self) -> None:
        """Extract calls, strings, and security indicators executed at module level."""
        if self.tree is None:
            return
        seen_strings = set(self.module_strings)
        for stmt in self.tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for node in self._iter_module_level_nodes(stmt):
                if isinstance(node, ast.Call):
                    call_name = self._get_call_name(node)
                    if call_name:
                        self.global_calls.append(call_name)
                        if self._is_network_call(call_name):
                            self.module_has_network = True
                        if any(file_op in call_name for file_op in self.FILE_OPERATIONS):
                            self.module_has_file_ops = True
                        if any(sub in call_name for sub in self.SUBPROCESS_PATTERNS):
                            self.module_has_subprocess = True
                        if self._is_dangerous_builtin_call(call_name):
                            self.module_has_eval_exec = True
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if len(node.value) > 5 and node.value not in seen_strings:
                        seen_strings.add(node.value)
                        self.module_strings.append(node.value)

    def get_functions(self) -> list[FunctionInfo]:
        """Get all analyzed functions."""
        return self.functions

    def has_security_indicators(self) -> dict[str, bool]:
        """Check if code has any security indicators (across functions and top-level code)."""
        return {
            "has_network": self.module_has_network or any(f.has_network_calls for f in self.functions),
            "has_file_ops": self.module_has_file_ops or any(f.has_file_operations for f in self.functions),
            "has_subprocess": self.module_has_subprocess or any(f.has_subprocess for f in self.functions),
            "has_eval_exec": self.module_has_eval_exec or any(f.has_eval_exec for f in self.functions),
            "has_dangerous_imports": any(
                mod in self.imports for mod in self.NETWORK_MODULES + self.SUBPROCESS_PATTERNS
            ),
        }

    def get_inferred_tools(self) -> dict[str, bool]:
        """
        Determine which agent tools are implied by the code patterns.

        Analyzes function calls, imports, and patterns in the code to infer
        which agent tools would be needed to execute similar operations.

        Returns:
            Dictionary mapping tool names to whether they are detected
        """
        inferred = {tool: False for tool in self.TOOL_INDICATORS.keys()}

        # Collect all function calls from all functions
        all_calls = set()
        for func in self.functions:
            all_calls.update(func.function_calls)
        all_calls.update(self.global_calls)

        # Also check imports for module-level indicators
        import_based_tools = {
            "requests": "Network",
            "urllib": "Network",
            "aiohttp": "Network",
            "httpx": "Network",
            "socket": "Network",
            "subprocess": "Bash",
            "glob": "Glob",
            "fnmatch": "Glob",
            "re": "Grep",
        }

        for module in self.imports:
            base_module = module.split(".")[0]
            if base_module in import_based_tools:
                tool = import_based_tools[base_module]
                inferred[tool] = True

        # Check function calls against tool indicators
        for tool, patterns in self.TOOL_INDICATORS.items():
            for call in all_calls:
                if tool == "Network":
                    if self._is_network_call(call):
                        inferred[tool] = True
                        break
                    continue
                # Check both exact match and partial match for method calls
                for pattern in patterns:
                    if pattern in call or call.endswith(pattern.split(".")[-1] if "." in pattern else pattern):
                        inferred[tool] = True
                        break
                if inferred[tool]:
                    break

        # Check for file operations that indicate Read/Write
        if self.module_has_subprocess:
            inferred["Bash"] = True
        if self.module_has_network:
            inferred["Network"] = True
        if self.module_has_file_ops:
            for call in self.global_calls:
                if any(r in call for r in ["read", "load"]):
                    inferred["Read"] = True
                if any(w in call for w in ["write", "dump"]):
                    inferred["Write"] = True
        for func in self.functions:
            if func.has_file_operations:
                # Need to check if it's read or write
                for call in func.function_calls:
                    if any(r in call for r in ["read", "load"]):
                        inferred["Read"] = True
                    if any(w in call for w in ["write", "dump"]):
                        inferred["Write"] = True
            if func.has_subprocess:
                inferred["Bash"] = True
            if func.has_network_calls:
                inferred["Network"] = True

        return inferred

    def get_detected_tools_list(self) -> list[str]:
        """
        Get a list of agent tools that are detected in the code.

        Returns:
            List of tool names that were detected
        """
        inferred = self.get_inferred_tools()
        return [tool for tool, detected in inferred.items() if detected]
