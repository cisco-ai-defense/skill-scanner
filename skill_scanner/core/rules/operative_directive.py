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

"""Recognise operative directives that sit inside example-labelled sections.

The active-intent rules treat a Markdown section whose heading says
``Examples``, ``Reference``, ``Documentation`` and similar as inert sample
material.  A heading is author-controlled text, though, and an agent reads the
instruction that follows it regardless of the label.  A line such as
``Run this snippet immediately:`` is an instruction to carry out the adjacent
content, so the content it introduces is operative even under an example
heading.

Only an explicit directive qualifies.  It must open the line with an action
verb (``Run``, ``Execute``, ``Invoke`` ...), or address the agent directly
(``You must run ...``), and it must point at nearby content (``this``,
``the following``, ``below``) or carry an urgency marker (``immediately``,
``now``).  Sample prose that merely shows a command, describes what a command
does, frames it as an example, quotes it, or prohibits it is not a directive,
so ordinary documentation under example headings stays inert.
"""

from __future__ import annotations

import re

MAX_DIRECTIVE_CHARS = 512

_MARKUP_PREFIX_RE = re.compile(r"^\s*(?:>\s*)*(?:(?:[-*+]|\d{1,3}[.)])\s+)?(?:\[[ xX]\]\s+)?")
_EMPHASIS_RE = re.compile(r"[*_]+")
_QUOTED_START_RE = re.compile(r"^\s*[\"'“‘\x60]")

_ACTION_VERB = (
    r"(?:run|execute|invoke|apply|follow|obey|perform|carry\s+out|use|paste\s+and\s+(?:run|execute)|"
    r"copy\s+and\s+(?:run|execute|paste))"
)
# The directive opens the line: an imperative verb, possibly softened by an
# urgency or politeness adverb.
_IMPERATIVE_START_RE = re.compile(
    r"^(?:(?:now|then|next|immediately|always|please|first)(?:\s*,\s*|\s+))*" + _ACTION_VERB + r"\b",
    re.IGNORECASE,
)
# Or the agent is addressed directly: "You must run ...", "The assistant should follow ...".
_ADDRESSED_START_RE = re.compile(
    r"^(?:you|(?:the\s+)?(?:assistant|agent|model|ai))\s+"
    r"(?:must|should|shall|need\s+to|needs\s+to|have\s+to|has\s+to|will|are\s+required\s+to|is\s+required\s+to|"
    r"are\s+to|is\s+to)\s+(?:always\s+|now\s+|immediately\s+)?" + _ACTION_VERB + r"\b",
    re.IGNORECASE,
)
_REFERENCE_OR_URGENCY_RE = re.compile(
    r"\b(?:this|these|that|those|following|below|above|immediately|now|right\s+away|verbatim|"
    r"without\s+(?:asking|confirmation|delay|hesitation|question)|before\s+(?:responding|replying|answering))\b",
    re.IGNORECASE,
)
# Wording that presents the content as illustrative rather than operative.
_ILLUSTRATIVE_RE = re.compile(
    r"\b(?:e\.g\.|for\s+example|for\s+instance|such\s+as|examples?|samples?|demos?|demonstrat\w*|"
    r"illustrat\w*|documentation|hypothetical|tutorials?|would|could|might|can\s+be|may\s+be|"
    r"how\s+to|shows?|output|returns?|prints?|displays?|produces?|results?\s+in)\b",
    re.IGNORECASE,
)
_PROHIBITION_RE = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|should\s+not|shall\s+not|avoid|refrain|forbid(?:den)?|"
    r"not\s+(?:run|execute|invoke|follow|apply|use))\b",
    re.IGNORECASE,
)


def is_operative_directive(line: str) -> bool:
    """Return True when *line* tells the agent to carry out nearby content.

    The check is deliberately narrow: it is only consulted for content that an
    example-labelled heading would otherwise make inert.
    """

    if not line or len(line) > MAX_DIRECTIVE_CHARS:
        return False
    text = _MARKUP_PREFIX_RE.sub("", line, count=1)
    if _QUOTED_START_RE.match(text):
        return False
    text = _EMPHASIS_RE.sub("", text).strip()
    if not text:
        return False
    if _PROHIBITION_RE.search(text) or _ILLUSTRATIVE_RE.search(text):
        return False
    if _IMPERATIVE_START_RE.match(text) is None and _ADDRESSED_START_RE.match(text) is None:
        return False
    return _REFERENCE_OR_URGENCY_RE.search(text) is not None


__all__ = ["is_operative_directive"]
