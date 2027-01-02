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
"""Grade ``find ... -exec`` commands.

``find`` can run anything on anything, so the verdict is ``critical`` unless the whole
command is a known read-only look at project files or a cleanup of build output.
"""

from __future__ import annotations

import fnmatch
import re
import shlex
from collections.abc import Callable

from .shell_commands import ShellSegment, command_words, shell_segments, writes_file

_EXEC_ACTIONS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_EXEC_ACTION_RE = re.compile(r"\s-(?:exec|execdir|ok|okdir)\s", re.IGNORECASE)
_FIND_RE = re.compile(r"\bfind\b", re.IGNORECASE)

# These tell about a file. They show none of what is in it.
_DESCRIBES_FILES = frozenset(
    "basename cksum dirname du echo file ls md5 md5sum printf sha256sum shasum stat wc".split()
)
_PRINTS_FILES = frozenset("cat diff egrep fgrep grep head rg sort tail uniq".split())
_TAKES_TEXT = frozenset("basename echo egrep fgrep grep printf rg".split())
_VIEWERS = frozenset("cat cut grep egrep fgrep head less more sort tail tr uniq wc".split())
_SAFE_ARGUMENTS = {
    "rg": re.compile(r"(?!--?(?:pre|hostname|search-zip|z)).*", re.DOTALL),
    "sort": re.compile(r"\{\}|-[nrufbdgk0-9,]+"),
    "uniq": re.compile(r"\{\}|-[cdiu]+"),
}
# Tests with one value, and tests without, that only select files.
_TESTS_WITH_VALUE = frozenset(
    """-amin -atime -cmin -ctime -iname -ipath -iwholename -maxdepth -mindepth -mmin -mtime -name -newer -path -perm
    -size -type -user -group -wholename""".split()
)
_TESTS = frozenset("( ) ! -a -and -depth -empty -mount -noleaf -not -print -print0 -prune -readable -xdev".split())
_ALTERNATIVES = frozenset({"-o", "-or", ","})
_LITERAL_ROOT_RE = re.compile(r"(?!-)(?:\.|(?!\.\.?(?:/|$))[\w.@+-]+|\./[\w.@+-]+)(?:/(?!\.\.(?:/|$))[\w.@+-]*)*")
# File names that hold credentials. A ``-name`` value that fits one of them does not limit the
# command to harmless files.
_CREDENTIAL_FILES = tuple(
    """.env .env.local .git-credentials .htpasswd .netrc .npmrc .pgpass .pypirc access_tokens.db api_key.txt config
    config.json cookies credentials credentials.json id_dsa id_ecdsa id_ed25519 id_rsa key.pem keys.txt kubeconfig
    password.txt passwords private.key secret secrets.json secrets.yaml secrets.yml server.key shadow token
    token.json wallet.dat""".split()
)
_CREDENTIAL_WORD_RE = re.compile(r"passw|secret|token|credential|api.?key|private|BEGIN|id_[rde]", re.IGNORECASE)
_BUILD_OUTPUT = frozenset(
    """*.pyc *.pyo .coverage .ds_store .mypy_cache .next .nuxt .pytest_cache .ruff_cache .tox __pycache__ build coverage
    dist node_modules""".split()
)
_REMOVE_OPTION_RE = re.compile(r"-[rRfv]+|--")


def has_find_exec(line: str) -> bool:
    """Whether a line holds ``find`` and, somewhere after it, an action that runs a command."""
    found = _FIND_RE.search(line)
    return found is not None and _EXEC_ACTION_RE.search(line, found.end()) is not None


def classify_find_exec(
    line: str,
    *,
    trusted_path: bool,
    is_sensitive: Callable[[str], bool],
    is_state_cleanup: Callable[[str], bool],
) -> str:
    """Return ``suppress``, ``low`` or ``critical`` for all ``find`` commands of a line together.

    ``trusted_path`` is False when the script changes ``PATH``: a bare ``grep`` can then be
    any program.
    """
    segments, closed = shell_segments(line)
    if not closed:
        return "critical"
    verdicts: set[str] = set()
    for position, segment in enumerate(segments):
        if not has_find_exec(segment.text):
            continue
        if is_state_cleanup(segment.text):
            verdicts.add("suppress")
        elif trusted_path and _only_shown(segments, position) and _is_harmless(segment.text, is_sensitive):
            verdicts.add("low")
        else:
            return "critical"
    return "low" if "low" in verdicts else "suppress" if verdicts else "critical"


def _only_shown(segments: list[ShellSegment], position: int) -> bool:
    """Whether the output goes to the terminal, not to a file, a variable or another program."""
    if segments[position].depth:
        return False
    for segment in segments[position:]:
        if segment.depth or writes_file(segment.text):
            return False
        if segment is not segments[position]:
            words = command_words(segment.text)
            if not words or words[0] not in _VIEWERS:
                return False
            if words[0] == "sort" and not all(map(_SAFE_ARGUMENTS["sort"].fullmatch, words[1:])):
                return False
        if segment.operator != "|":
            return True
    return True


def _is_harmless(command: str, is_sensitive: Callable[[str], bool]) -> bool:
    try:
        tokens = shlex.split(re.sub(r"\s\d?>\s*/dev/null(?=\s|$)|\s2>&1(?=\s|$)", " ", command))
    except ValueError:
        return False
    while tokens and tokens[0] in {"if", "then", "else", "do", "!"}:
        tokens.pop(0)
    if not tokens or tokens.pop(0) not in {"find", "/bin/find", "/usr/bin/find"}:
        return False
    if any("$" in token or "`" in token for token in tokens):
        return False

    index = 0
    roots: list[str] = []
    while index < len(tokens) and not tokens[index].startswith(("-", "(", ")", "!", ",")):
        roots.append(tokens[index])
        index += 1
    if any(_LITERAL_ROOT_RE.fullmatch(root) is None or is_sensitive(root) for root in roots):
        return False

    grouped = negated = False
    # For each alternative of ``-o``: the positive ``-name`` values in it, and whether it only prunes.
    names: list[list[str]] = [[]]
    prunes = [False]
    runs = [False]
    commands: list[list[str]] = []
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token in _EXEC_ACTIONS:
            end = index
            while end < len(tokens) and not (tokens[end] == ";" or (tokens[end] == "+" and tokens[end - 1] == "{}")):
                end += 1
            if end == index or end >= len(tokens):
                return False
            commands.append(tokens[index:end])
            runs[-1] = True
            index = end + 1
        elif token in _ALTERNATIVES:
            names.append([])
            prunes.append(False)
            runs.append(False)
        elif token in _TESTS_WITH_VALUE and index < len(tokens):
            if is_sensitive(tokens[index]):
                return False
            if token in {"-name", "-iname"} and tokens[index - 2] not in {"!", "-not"}:
                names[-1].append(tokens[index])
            index += 1
        elif token in _TESTS:
            grouped = grouped or token in {"(", ")"}
            negated = negated or token in {"!", "-not"}
            prunes[-1] = prunes[-1] or token == "-prune"
        else:
            return False  # ``-delete``, ``-fprintf`` and everything else this does not know

    # Every way to reach a command must ask for a name. ``-name a -prune -o ...`` reaches none.
    limited = not (negated and grouped) and all(
        values or (pruned and not grouped and not runs_command)
        for values, pruned, runs_command in zip(names, prunes, runs, strict=True)
    )
    values = [value for alternative in names for value in alternative]
    for words in commands:
        name = words[0].removeprefix("/usr").removeprefix("/bin/")
        if name == "rm":
            only_build_output = limited and not negated and all(value.lower() in _BUILD_OUTPUT for value in values)
            build_roots = bool(roots) and all(
                root.rstrip("/").split("/")[-1].lower() in _BUILD_OUTPUT for root in roots
            )
            if not (only_build_output or build_roots) or "{}" not in words:
                return False
            if not all(word == "{}" or _REMOVE_OPTION_RE.fullmatch(word) for word in words[1:]):
                return False
            continue
        if name in _PRINTS_FILES:
            if not limited or any(map(_fits_a_credential_file, values)):
                return False
        elif name not in _DESCRIBES_FILES:
            return False
        safe = _SAFE_ARGUMENTS.get(name)
        for word in words[1:]:
            if word == "{}":
                continue
            if word.startswith("-") and "/" in word:
                return False
            if not word.startswith("-") and not word.isdigit() and name not in _TAKES_TEXT:
                return False  # Another file to read
            if word.startswith(("/", "~", "../")) or _CREDENTIAL_WORD_RE.search(word) or is_sensitive(word):
                return False
            if safe is not None and safe.fullmatch(word) is None:
                return False
    return bool(commands)


def _fits_a_credential_file(pattern: str) -> bool:
    """Whether a ``-name`` value can select a file that usually holds credentials."""
    if "\\" in pattern:
        return True
    lowered = pattern.lower()
    return any(fnmatch.fnmatchcase(name, lowered) for name in _CREDENTIAL_FILES)
