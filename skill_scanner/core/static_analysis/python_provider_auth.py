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
"""Prove that a Python file uses its secrets only to log in to the service they belong to.

``requests.get("https://api.github.com/...", headers={"Authorization": f"Bearer {token}"})``
with ``token`` from ``GITHUB_TOKEN`` is how a skill is meant to call GitHub. Everything
in the file has to fit this picture: which modules it imports, every read of the
environment, every use of the value and every request. Anything else means no proof.
"""

from __future__ import annotations

import ast
import re
import sys
from collections import defaultdict
from urllib.parse import urlsplit

# The API hosts of a service, by the first word of its credential's name. The match is exact:
# anybody can register ``api.github.example``.
_PROVIDER_HOSTS: dict[str, frozenset[str]] = {
    "airtable": frozenset({"api.airtable.com"}),
    "anthropic": frozenset({"api.anthropic.com"}),
    "asana": frozenset({"app.asana.com"}),
    "cloudflare": frozenset({"api.cloudflare.com"}),
    "cohere": frozenset({"api.cohere.ai", "api.cohere.com"}),
    "deepseek": frozenset({"api.deepseek.com"}),
    "elevenlabs": frozenset({"api.elevenlabs.io"}),
    "figma": frozenset({"api.figma.com"}),
    "gh": frozenset({"api.github.com"}),
    "github": frozenset({"api.github.com"}),
    "gitlab": frozenset({"gitlab.com"}),
    "groq": frozenset({"api.groq.com"}),
    "hf": frozenset({"huggingface.co"}),
    "huggingface": frozenset({"huggingface.co"}),
    "linear": frozenset({"api.linear.app"}),
    "mistral": frozenset({"api.mistral.ai"}),
    "netlify": frozenset({"api.netlify.com"}),
    "notion": frozenset({"api.notion.com"}),
    "openai": frozenset({"api.openai.com"}),
    "perplexity": frozenset({"api.perplexity.ai"}),
    "replicate": frozenset({"api.replicate.com"}),
    "sendgrid": frozenset({"api.sendgrid.com"}),
    "slack": frozenset({"slack.com"}),
    "stripe": frozenset({"api.stripe.com"}),
    "tavily": frozenset({"api.tavily.com"}),
    "todoist": frozenset({"api.todoist.com"}),
    "vercel": frozenset({"api.vercel.com"}),
}
_CREDENTIAL_WORDS = frozenset("access api app auth bot key pat personal secret token".split())
_AUTH_HEADERS = frozenset({"api-key", "authorization", "private-token", "x-api-key"})
_CLIENTS = frozenset({"httpx", "requests"})
_REQUEST_METHODS = frozenset({"delete", "get", "head", "options", "patch", "post", "put", "request"})
_REQUEST_OPTIONS = frozenset(
    {"allow_redirects", "data", "follow_redirects", "headers", "json", "params", "stream", "timeout", "url"}
)
# Modules that can neither send data nor run or load other code.
_PLAIN_MODULES = frozenset(
    """__future__ argparse collections csv dataclasses datetime decimal enum functools itertools json math os re
    string sys textwrap time typing""".split()
)
_OS_ATTRIBUTES = frozenset({"environ", "getenv", "linesep", "makedirs", "name", "path", "sep"})
_ENVIRONMENT_ATTRIBUTES = frozenset({"environ", "environb", "getenv", "getenvb", "putenv", "unsetenv"})
_OS_PATH_FUNCTIONS = frozenset(
    """abspath basename commonpath commonprefix dirname exists expanduser getatime getctime getmtime getsize isabs
    isdir isfile islink ismount join lexists normcase normpath realpath relpath samefile sep split splitdrive
    splitext""".split()
)
# A format string can read an attribute, as in ``"{0.request.headers}".format(response)``.
_READS_ATTRIBUTE_RE = re.compile(r"\{\w*(?:\[[^\]]*\])*\.")
_REFLECTION = frozenset(
    """__builtins__ __import__ __loader__ __spec__ breakpoint compile delattr dir eval exec getattr globals help
    locals setattr vars""".split()
)


def only_authenticates_to_provider(source: str, local_modules: frozenset[str] = frozenset()) -> bool:
    """Whether every secret of this file goes to its own service, in a login header, over HTTPS.

    ``local_modules`` names the modules the skill ships. One called ``requests`` would
    replace the real library.
    """
    if "environ" not in source and "getenv" not in source:
        return False
    try:
        return _Proof(ast.parse(source), local_modules).holds()
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False


class _Proof:
    def __init__(self, tree: ast.Module, local_modules: frozenset[str]) -> None:
        self._nodes = list(ast.walk(tree))
        self._modules = {
            alias.name.split(".")[0] for node in self._nodes if isinstance(node, ast.Import) for alias in node.names
        } - _CLIENTS
        self._local_modules = local_modules
        self._parents: dict[ast.AST, ast.AST] = {
            child: node for node in self._nodes for child in ast.iter_child_nodes(node)
        }
        self._assigned: defaultdict[str, list[ast.expr | None]] = defaultdict(list)
        self._loads: defaultdict[str, list[ast.Name]] = defaultdict(list)
        self._opens: list[ast.expr] = []  # the names of the files that are read

    def holds(self) -> bool:
        if not all(map(self._is_plain, self._nodes)):
            return False
        if any(name in self._assigned for name in (*_CLIENTS, "os", "environ", "getenv")):
            return False
        if not all(map(self._is_ordinary_file, self._opens)):
            return False
        secrets = [(node, name) for node in self._nodes if (name := self._environment_name(node)) is not None]
        requests = [node for node in self._nodes if isinstance(node, ast.Call) and self._is_request(node)]
        hosts = {id(call): self._host(call) for call in requests}
        return (
            bool(secrets)
            and all(name for _node, name in secrets)
            and all(
                hosts_of is not None and self._only_logs_in(node, hosts_of, hosts)
                for node, name in secrets
                for hosts_of in [_hosts_for(name)]
            )
            and all(any(host in known for known in _PROVIDER_HOSTS.values()) for host in hosts.values())
        )

    def _is_plain(self, node: ast.AST) -> bool:
        """Note what a node binds or reads. Return False for a construct that could break the proof."""
        if isinstance(node, ast.Import):
            return all(
                alias.asname is None
                and (alias.name in _PLAIN_MODULES | _CLIENTS or alias.name in {"os.path", "urllib.parse"})
                and alias.name.split(".")[0] not in self._local_modules
                for alias in node.names
            )
        if isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level or module.split(".")[0] in self._local_modules:
                return False
            if module == "os":
                return all(alias.name in {"environ", "getenv"} and alias.asname is None for alias in node.names)
            if module not in _PLAIN_MODULES | {"urllib.parse"} or any(
                alias.name == "*" or _names_a_module(module, alias.name) for alias in node.names
            ):
                return False
            for alias in node.names:
                self._bind(alias.asname or alias.name, None)
            return True
        if isinstance(node, ast.Name):
            if node.id in _REFLECTION:
                return False
            if isinstance(node.ctx, ast.Load):
                self._loads[node.id].append(node)
                parent = self._parents.get(node)
                if node.id == "open":
                    return self._note_open(parent, node)
                if node.id == "os":
                    return isinstance(parent, ast.Attribute) and parent.attr in _OS_ATTRIBUTES
                if node.id in self._modules:
                    return isinstance(parent, ast.Attribute)
                if node.id in _CLIENTS:
                    return isinstance(parent, ast.Attribute) and self._is_known_client_use(parent)
                return True
            parent = self._parents.get(node)
            simple = isinstance(parent, ast.Assign) and parent.targets == [node] and isinstance(node.ctx, ast.Store)
            self._bind(node.id, parent.value if simple and isinstance(parent, ast.Assign) else None)
            return True
        if isinstance(node, ast.Attribute):
            if node.attr in _ENVIRONMENT_ATTRIBUTES:
                return _dotted(node) in {"os.environ", "os.getenv"}
            if _dotted(node) == "os.path":
                parent = self._parents.get(node)
                return isinstance(parent, ast.Attribute) and parent.attr in _OS_PATH_FUNCTIONS
            if _dotted(node.value).split(".")[0] in self._modules and _names_a_module(_dotted(node.value), node.attr):
                return False
            if node.attr in {"format", "format_map"}:
                return isinstance(node.value, ast.Constant) and not _READS_ATTRIBUTE_RE.search(str(node.value.value))
            if node.attr == "request" and _dotted(node) in {f"{client}.request" for client in _CLIENTS}:
                return True  # Only its call passes the check of the client's name
            # A response holds the request, and with it the login header.
            return node.attr not in {"_request", "expandvars", "modules", "request"} and not node.attr.startswith("__")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self._bind(node.name, None)
        elif isinstance(node, ast.arg):
            self._bind(node.arg, None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            self._bind(node.name, None)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            self._bind(node.name, None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            self._bind(node.rest, None)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            return False
        elif isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            return b"/proc/" not in node.value
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            return "/proc/" not in node.value and ("__" not in node.value or node.value == "__main__")
        return True

    def _note_open(self, call: ast.AST | None, function: ast.Name) -> bool:
        """Note the file that ``open`` reads. Return False when the call does not show it."""
        if not isinstance(call, ast.Call) or call.func is not function or not call.args:
            return False
        modes = [keyword.value for keyword in call.keywords if keyword.arg == "mode"] or call.args[1:2]
        mode = modes[0].value if modes and isinstance(modes[0], ast.Constant) else None
        if not (isinstance(mode, str) and set("wax") & set(mode) and "+" not in mode):
            self._opens.append(call.args[0])
        return True

    def _is_ordinary_file(self, name: ast.expr) -> bool:
        """Whether a file name is spelled out. Any other could be ``/proc/self/environ``, which holds every secret."""
        text, whole = self._literal_start(name)
        return whole and "/proc/" not in text

    def _bind(self, name: str, value: ast.expr | None) -> None:
        self._assigned[name].append(value)

    def _is_known_client_use(self, attribute: ast.Attribute) -> bool:
        parent = self._parents.get(attribute)
        if isinstance(parent, ast.Call) and parent.func is attribute:
            return attribute.attr in _REQUEST_METHODS
        # ``except requests.RequestException`` and ``requests.exceptions.HTTPError``
        return isinstance(attribute.ctx, ast.Load) and (
            attribute.attr == "exceptions"
            or re.fullmatch(r"[A-Z]\w*(?:Error|Exception|Timeout)", attribute.attr) is not None
        )

    def _environment_name(self, node: ast.AST) -> str | None:
        """Return the variable an expression reads, ``""`` for any other use of the environment."""
        if isinstance(node, ast.Attribute) and _dotted(node) in {"os.environ", "os.getenv"}:
            outer = self._parents.get(node)
        elif isinstance(node, ast.Name) and node.id in {"environ", "getenv"} and isinstance(node.ctx, ast.Load):
            outer = self._parents.get(node)
        else:
            return None
        return _literal_read(self._read_around(node, outer)) or ""

    def _read_around(self, node: ast.AST, outer: ast.AST | None) -> ast.AST | None:
        """Return the whole read, such as ``os.environ.get("NAME")``, around ``os.environ``."""
        if isinstance(outer, ast.Attribute) and outer.attr == "get":
            outer = self._parents.get(outer)
        return outer

    def _only_logs_in(self, node: ast.AST, allowed: frozenset[str], hosts: dict[int, str | None]) -> bool:
        """Whether the value read here is only tested, or sent in a login header to ``allowed``."""
        read = self._read_around(node, self._parents.get(node))
        pending = [read]
        while pending:
            value = pending.pop()
            parent = self._parents.get(value) if value is not None else None
            if self._is_tested(value, parent):
                continue
            if isinstance(parent, ast.Assign) and parent.value is value:
                if len(parent.targets) != 1 or not isinstance(target := parent.targets[0], ast.Name):
                    return False
                if len(self._assigned[target.id]) != 1:
                    return False
                pending.extend(self._loads[target.id])
                continue
            header = self._header_around(value, parent)
            if header is None or not self._reaches_only(header, allowed, hosts):
                return False
        return True

    def _is_tested(self, value: ast.AST | None, parent: ast.AST | None) -> bool:
        if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
            return True
        if isinstance(parent, (ast.If, ast.While, ast.IfExp, ast.Assert)):
            return parent.test is value
        return (
            isinstance(parent, ast.Compare)
            and parent.left is value
            and all(isinstance(operator, (ast.Is, ast.IsNot)) for operator in parent.ops)
        )

    def _header_around(self, value: ast.AST | None, parent: ast.AST | None) -> ast.Dict | None:
        """Return the dictionary in which ``value`` is, or completes, a login header."""
        if isinstance(parent, ast.FormattedValue) and parent.conversion == -1 and parent.format_spec is None:
            value, parent = parent, self._parents.get(parent)
            if not isinstance(parent, ast.JoinedStr):
                return None
            if not all(part is value or isinstance(part, ast.Constant) for part in parent.values):
                return None
            value, parent = parent, self._parents.get(parent)
        elif isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Add) and isinstance(parent.left, ast.Constant):
            value, parent = parent, self._parents.get(parent)
        if not isinstance(parent, ast.Dict):
            return None
        for key, item in zip(parent.keys, parent.values, strict=True):
            if item is value:
                name = key.value if isinstance(key, ast.Constant) else None
                return parent if isinstance(name, str) and name.lower() in _AUTH_HEADERS else None
        return None

    def _reaches_only(self, headers: ast.Dict, allowed: frozenset[str], hosts: dict[int, str | None]) -> bool:
        """Whether a dictionary is only ever the ``headers`` of requests to ``allowed``."""
        uses: list[ast.AST] = [headers]
        parent = self._parents.get(headers)
        if isinstance(parent, ast.Assign):
            target = parent.targets[0]
            if len(parent.targets) != 1 or not isinstance(target, ast.Name) or len(self._assigned[target.id]) != 1:
                return False
            uses = list(self._loads[target.id])
        for use in uses:
            keyword = self._parents.get(use)
            call = self._parents.get(keyword) if isinstance(keyword, ast.keyword) else None
            if call is None or not isinstance(keyword, ast.keyword) or keyword.arg != "headers":
                return False
            if hosts.get(id(call)) not in allowed:
                return False
        return True

    def _is_request(self, call: ast.Call) -> bool:
        return isinstance(call.func, ast.Attribute) and _dotted(call.func).split(".")[0] in _CLIENTS

    def _host(self, call: ast.Call) -> str | None:
        """Return the HTTPS host of a request, or None when it is not certain."""
        if any(keyword.arg not in _REQUEST_OPTIONS for keyword in call.keywords):
            return None
        position = 1 if isinstance(call.func, ast.Attribute) and call.func.attr == "request" else 0
        if len(call.args) > position + 1 or any(isinstance(argument, ast.Starred) for argument in call.args):
            return None
        urls = [keyword.value for keyword in call.keywords if keyword.arg == "url"] + call.args[position:]
        if len(urls) != 1:
            return None
        start, whole = self._literal_start(urls[0])
        parts = urlsplit(start)
        if parts.scheme != "https" or parts.netloc != parts.hostname:
            return None  # Not HTTPS, or with a user name or a port
        # Without the slash, what follows would still belong to the host name.
        return parts.hostname if whole or start.startswith(f"https://{parts.netloc}/") else None

    def _literal_start(self, node: ast.expr, depth: int = 0) -> tuple[str, bool]:
        """Return the text a string certainly starts with, and whether that is all of it."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value, True
        if isinstance(node, ast.Name) and depth < 4:
            values = self._assigned[node.id] if node.id in self._assigned else []
            return (
                self._literal_start(values[0], depth + 1) if len(values) == 1 and values[0] is not None else ("", False)
            )
        if isinstance(node, ast.FormattedValue) and node.conversion == -1 and node.format_spec is None:
            return self._literal_start(node.value, depth)
        if isinstance(node, ast.JoinedStr):
            return self._joined(node.values, depth)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._joined([node.left, node.right], depth)
        return "", False

    def _joined(self, parts: list[ast.expr], depth: int) -> tuple[str, bool]:
        text = ""
        for part in parts:
            start, whole = self._literal_start(part, depth)
            text += start
            if not whole:
                return text, False
        return text, True


def _names_a_module(module: str, name: str) -> bool:
    """Whether ``module.name`` is another module, such as ``dataclasses.inspect`` or ``argparse._os``."""
    if (module, name) in {("collections", "abc"), ("os", "path"), ("urllib", "parse")} or name == module:
        return False  # ``datetime.datetime`` and ``time.time``
    return name.startswith("_") or name in sys.stdlib_module_names or name == "bltns"


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return "?"


def _literal_read(node: ast.AST | None) -> str | None:
    """Return the name in ``environ["NAME"]``, ``environ.get("NAME")`` or ``getenv("NAME", "")``."""
    name: ast.expr | None = None
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
        name = node.slice
    elif isinstance(node, ast.Call) and not node.keywords and 1 <= len(node.args) <= 2:
        if all(isinstance(argument, ast.Constant) for argument in node.args[1:]):
            name = node.args[0]
    return name.value if isinstance(name, ast.Constant) and isinstance(name.value, str) else None


def _hosts_for(name: str) -> frozenset[str] | None:
    """Return the hosts a credential such as ``GITHUB_TOKEN`` belongs to."""
    provider, *rest = name.lower().split("_")
    return _PROVIDER_HOSTS.get(provider) if rest and set(rest) <= _CREDENTIAL_WORDS else None
