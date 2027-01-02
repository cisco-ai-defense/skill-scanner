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
command is a known read-only look at project files or a cleanup of build output. Looking
is ordinary (``suppress``). Cleaning up, and showing files that may hold anything, stays
visible (``low``).
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable

from .shell_commands import ShellSegment, command_words, shell_segments, split_words, writes_file

_EXEC_ACTIONS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_EXEC_ACTION_RE = re.compile(r"\s-(?:exec|execdir|ok|okdir)\s", re.IGNORECASE)
_FIND_RE = re.compile(r"\bfind\b", re.IGNORECASE)

# These tell about a file. They show none of what is in it.
_DESCRIBES_FILES = frozenset(
    """[ basename cksum dirname du echo file ls md5 md5sum printf readlink realpath sha1sum sha256sum sha512sum shasum
    stat test wc""".split()
)
_PRINTS_FILES = frozenset("cat diff egrep fgrep grep head rg sort tail uniq".split())
_TAKES_TEXT = frozenset("basename echo egrep fgrep grep printf rg".split())
_SEARCHES = frozenset("egrep fgrep grep rg".split())
# Options with a value in the next word that is no file.
_VALUE_OPTIONS = {
    "du": frozenset({"-d", "--max-depth"}),
    "head": frozenset({"-n", "-c", "--lines", "--bytes"}),
    "stat": frozenset({"-c", "-f", "--format", "--printf"}),
    "tail": frozenset({"-n", "-c", "--lines", "--bytes"}),
}
# The found file, or a file with a fixed name in the found directory.
_FOUND_RE = re.compile(r"\{\}(?:/(?!\.\.?(?:/|$))[\w.@+-]+)*")
_VIEWERS = frozenset("cat cut grep egrep fgrep head less more sort tail tr uniq wc".split())
_SAFE_ARGUMENTS = {
    "less": re.compile(r"-[EFIJMNRSXeimnq]+"),
    "more": re.compile(r"(?!)"),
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
# A looser test that only keeps a search visible.
_MAY_SEEK_CREDENTIALS_RE = re.compile(r"pass|pwd|secret|token|cred|key|priv|auth|begin|ssh|aws|id_", re.IGNORECASE)
_SEARCH_WORD_RE = re.compile(r"[A-Za-z]{3}")
_BUILD_OUTPUT = frozenset(
    """*.class *.egg-info *.log *.o *.pyc *.pyo *.swp *.temp *.tmp .cache .coverage .ds_store .eggs .mypy_cache .next
    .nuxt .parcel-cache .pytest_cache .ruff_cache .tox .turbo __pycache__ build coverage dist htmlcov
    node_modules""".split()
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
        elif (
            trusted_path
            and _only_shown(segments, position)
            and (verdict := _grade(segment.text, is_sensitive)) is not None
        ):
            verdicts.add(verdict)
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
            # ``sort -o``, ``less -o`` and the second name behind ``uniq`` are files to write.
            safe = _SAFE_ARGUMENTS.get(words[0])
            if safe is not None and not all(map(safe.fullmatch, words[1:])):
                return False
        if segment.operator != "|":
            return True
    return True


def _grade(command: str, is_sensitive: Callable[[str], bool]) -> str | None:
    """Return ``suppress`` or ``low`` for one ``find`` command that is known to be harmless, else None."""
    try:
        tokens = split_words(re.sub(r"\s\d?>\s*/dev/null(?=\s|$)|\s2>&1(?=\s|$)", " ", command))
    except ValueError:
        return None
    while tokens and tokens[0] in {"if", "then", "else", "do", "!"}:
        tokens.pop(0)
    if not tokens or tokens.pop(0) not in {"find", "/bin/find", "/usr/bin/find"}:
        return None
    if any("$" in token or "`" in token for token in tokens):
        return None

    index = 0
    roots: list[str] = []
    while index < len(tokens) and not tokens[index].startswith(("-", "(", ")", "!", ",")):
        roots.append(tokens[index])
        index += 1
    if any(_LITERAL_ROOT_RE.fullmatch(root) is None or is_sensitive(root) for root in roots):
        return None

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
                return None
            commands.append(tokens[index:end])
            runs[-1] = True
            index = end + 1
        elif token in _ALTERNATIVES:
            names.append([])
            prunes.append(False)
            runs.append(False)
        elif token in _TESTS_WITH_VALUE and index < len(tokens):
            if is_sensitive(tokens[index]):
                return None
            # ``find`` goes from left to right: a name behind the command does not limit it.
            if token in {"-name", "-iname"} and tokens[index - 2] not in {"!", "-not"} and not runs[-1]:
                names[-1].append(tokens[index])
            index += 1
        elif token in _TESTS:
            grouped = grouped or token in {"(", ")"}
            negated = negated or token in {"!", "-not"}
            prunes[-1] = prunes[-1] or token == "-prune"
        else:
            return None  # ``-delete``, ``-fprintf`` and everything else this does not know

    # Every way to reach a command must ask for a name. ``-name a -prune -o ...`` reaches none.
    limited = not (negated and grouped) and all(
        values or (pruned and not grouped and not runs_command)
        for values, pruned, runs_command in zip(names, prunes, runs, strict=True)
    )
    values = [value for alternative in names for value in alternative]
    verdict = "suppress"
    for words in commands:
        name = words[0].removeprefix("/usr").removeprefix("/bin/")
        if name == "rm":
            only_build_output = limited and not negated and all(value.lower() in _BUILD_OUTPUT for value in values)
            build_roots = bool(roots) and all(
                root.rstrip("/").split("/")[-1].lower() in _BUILD_OUTPUT for root in roots
            )
            if not (only_build_output or build_roots) or "{}" not in words:
                return None
            if not all(word == "{}" or _REMOVE_OPTION_RE.fullmatch(word) for word in words[1:]):
                return None
            verdict = "low"
            continue
        if name in _PRINTS_FILES:
            if any(map(_fits_a_credential_file, values)) and limited:
                return None
            seeks_credentials = name in _SEARCHES and any(map(_CREDENTIAL_WORD_RE.search, words[1:]))
            if seeks_credentials or (not limited and not _is_ordinary_search(name, words[1:])):
                verdict = "low"  # It may show any file of the project, or the place of a secret
        elif name not in _DESCRIBES_FILES:
            return None
        if not _reads_only_found_files(name, words[1:], is_sensitive):
            return None
    return verdict if commands else None


def _is_ordinary_search(name: str, arguments: list[str]) -> bool:
    """Whether ``grep`` looks for a word such as ``TODO`` that selects few lines and no credentials."""
    if name not in _SEARCHES:
        return False
    texts = [word for word in arguments if not word.startswith("-") and not _FOUND_RE.fullmatch(word)]
    inverts = any(re.fullmatch(r"-[A-Za-z]*[vf][A-Za-z]*|--(?:invert-match|file)(?:=.*)?", word) for word in arguments)
    return (
        bool(texts)
        and not inverts
        and all(_SEARCH_WORD_RE.search(text) and not _MAY_SEEK_CREDENTIALS_RE.search(text) for text in texts)
    )


def _reads_only_found_files(name: str, arguments: list[str], is_sensitive: Callable[[str], bool]) -> bool:
    """Whether every word is the found file, a harmless option or text."""
    safe = _SAFE_ARGUMENTS.get(name)
    values = _VALUE_OPTIONS.get(name, frozenset())
    previous = ""
    # The first word of ``grep`` is what it looks for. It can name a secret without opening one.
    wanted = next((word for word in arguments if not word.startswith("-")), None) if name in _SEARCHES else None
    for word in arguments:
        option, previous = previous, word
        if word is wanted and not word.startswith(("/", "~", "../")):
            continue
        if word == "/dev/null" or (_FOUND_RE.fullmatch(word) and not is_sensitive(word)):
            continue  # ``grep word {} /dev/null`` makes grep print the file name
        if option in values or (name in {"test", "["} and word in {"!", "]", "-a", "-o"}):
            continue
        if word.startswith("-") and "/" in word:
            return False
        if not word.startswith("-") and not word.isdigit() and name not in _TAKES_TEXT:
            return False  # Another file to read
        if word.startswith(("/", "~", "../")) or _CREDENTIAL_WORD_RE.search(word) or is_sensitive(word):
            return False
        if safe is not None and safe.fullmatch(word) is None:
            return False
    return True


def _fits_a_credential_file(pattern: str) -> bool:
    """Whether a ``-name`` value can select a file that usually holds credentials."""
    if "\\" in pattern:
        return True
    lowered = pattern.lower()
    return any(fnmatch.fnmatchcase(name, lowered) for name in _CREDENTIAL_FILES)
