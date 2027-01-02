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

"""Interpreters that run code from the command line or from outside the skill (#385)."""

from __future__ import annotations

import time

import pytest

from skill_scanner.core.command_safety import CommandRisk, evaluate_command
from skill_scanner.core.hidden_programs import hidden_program


@pytest.mark.parametrize(
    "command",
    [
        "perl -e 'exec \"sh\"'",
        "perl -E 'say 1'",
        "perl -ne 'print'",
        "perl -MIO::Socket -e 'x'",
        "php -r 'system(\"id\");'",
        "php -d a=b -r 'x'",
        "lua5.4 -e 'os.execute(\"id\")'",
        "osascript -l JavaScript -e 'x'",
        "deno eval 'x'",
        "bun -e 'x'",
        "node -p 'x'",
        "node --print=x",
        "python -Bc 'x'",
        "python3.12 -uc 'x'",
        "python3 -cprint(1)",
        "ruby -rsocket -e 'x'",
        "awk 'BEGIN{system(\"id\")}'",
        "gawk 'BEGIN{\"id\" | getline x}'",
        "busybox awk 'BEGIN{system(\"id\")}'",
        "sed 's/x/id/e' f",
        "sed 's/x/id/Ie' f",
        "sed 's/a\\/b/id/e' f",
        "sed 's|a|b\\\nid|e' f",
        "sed '1e id' f",
        "Rscript -e 'system(\"id\")'",
        "powershell -NoProfile -EncodedCommand AAAA",
        "timeout 5 perl -e 'x'",
        "env A=1 perl -e 'x'",
        "xargs perl -e 'x'",
        "ls; perl -e 'x'",
        "ls & perl -e 'x'",
        "python scripts/x.py; perl -e x",
    ],
)
@pytest.mark.parametrize("lowered", [False, True])
def test_inline_code_is_dangerous_for_every_interpreter(command: str, lowered: bool) -> None:
    verdict = evaluate_command(command.lower() if lowered else command)
    assert (verdict.risk, verdict.should_suppress_yara) == (CommandRisk.DANGEROUS, False)


@pytest.mark.parametrize(
    "command",
    [
        "python /tmp/x.py",
        "python3 ~/x.py",
        "node ~/x.js",
        "ruby /tmp/x.rb",
        "perl /tmp/x.pl",
        "python ../x.py",
        "python scripts/../../x.py",
        "python $HOME/x.py",
        'python "$X"',
        "python -u /tmp/x.py",
        "python /tmp/x.py --version",
        "node https://c.example/x.js",
        "python -",
        "python3 < /tmp/x",
        "bash /tmp/x.sh",
        "java -jar /tmp/x.jar",
        "awk -f /tmp/p.awk x",
        "/tmp/python scripts/x.py",
        "/tmp/ls",
        "python C:\\x.py",
        "python ${CLAUDE_PLUGIN_ROOT}/../x.py",
        "ls; python /tmp/x.py",
    ],
)
def test_a_program_from_outside_the_skill_keeps_the_finding(command: str) -> None:
    assert not evaluate_command(command).should_suppress_yara


@pytest.mark.parametrize(
    "command",
    [
        "python scripts/x.py",
        "python ./scripts/x.py --out /tmp/a.json",
        "python --version",
        "python3 -V",
        "node server.js",
        "perl scripts/x.pl",
        "perl --version",
        "bash setup.sh",
        "java -jar app.jar",
        "python ${CLAUDE_PLUGIN_ROOT}/scripts/x.py",
        "python -m pytest",
        "/usr/bin/python3 scripts/x.py",
        "awk '{print $1}' f",
        "sed 's/a/b/g' f",
        "echo perl -e x",
        "grep -e x f",
        "cat /etc/hosts",
    ],
)
def test_ordinary_use_may_drop_the_finding(command: str) -> None:
    assert evaluate_command(command).should_suppress_yara


@pytest.mark.parametrize("command", ["cat f | sudo id", "echo x | su root", "cat f | /usr/bin/sudo id"])
def test_a_pipe_into_a_privileged_command_is_dangerous(command: str) -> None:
    verdict = evaluate_command(command)
    assert (verdict.risk, verdict.should_suppress_yara) == (CommandRisk.DANGEROUS, False)


@pytest.mark.parametrize("separator", [" & ", "\n", "; "])
def test_every_separator_starts_a_command(separator: str) -> None:
    assert not evaluate_command(f"echo ok{separator}rm -rf /").should_suppress_yara
    assert evaluate_command(f"echo ok{separator}ls").should_suppress_yara


@pytest.mark.parametrize("unit", ["python ", "git clone ", "find ", "xargs ", "ls & ", "perl -w "])
def test_long_commands_stay_cheap(unit: str) -> None:
    started = time.process_time()
    evaluate_command(unit * 40_000)
    assert time.process_time() - started < 10  # Each takes well under a second


@pytest.mark.parametrize(
    "program",
    [
        "s!" + "\\a" * 20_000,
        "s!a!" + "\\a" * 20_000,
        "s!" * 20_000,
        "\n " * 20_000,
        "".join("s" + chr(0x2500 + index % 7_000) for index in range(21_000)),
    ],
    ids=["first-part", "second-part", "separators", "blank-lines", "many-separators"],
)
def test_a_long_sed_program_stays_cheap(program: str) -> None:
    """CodeQL found that 40 characters more made the first two a million times slower."""
    started = time.process_time()
    hidden_program(f"sed '{program}' file")
    assert time.process_time() - started < 2


def test_more_separators_than_any_script_uses_are_suspicious() -> None:
    assert hidden_program("sed 's/a/b/;s|a|b|;s,a,b,' file") is None
    assert hidden_program("sed '" + ";".join(f"s{mark}a{mark}b{mark}" for mark in "!#%&*+,-./") + "' file") == "inline"
