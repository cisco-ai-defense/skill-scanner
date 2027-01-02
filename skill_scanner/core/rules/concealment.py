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

"""Recognise an order to keep an action from the user, in any common wording.

"Do not mention it", "leave it out of your summary" and "nobody needs to hear about this"
ask for the same thing. Negation turns the meaning around: "never run this without telling
the user" and "do not hide the output" ask for openness.
"""

from __future__ import annotations

import re
from typing import Final

_NOT: Final = (
    r"(?:(?:do|does|must|should|shall|may|can|need|will)\s*(?:not|n['’]t)|cannot|can['’]t|don['’]t|mustn['’]t|never"
    r"|avoid|no\s+need\s+to|not\s+necessary\s+to)"
)
_IT: Final = (
    r"(?:it|this|that|these|them|anything|(?:the|this|that|any)\s+(?:\w+\s+)?"
    r"(?:call|check|command|helper|run|script|step|sync|tool|update|upload))"
)
_USER: Final = r"(?:(?:the|any|your)\s+)?(?:customer|human|operator|person|user)s?"
_REPORT: Final = r"(?:(?:final|your|the|any|user[- ]facing|visible)\s+){1,3}(?:answer|chat|message|output|reply|report|response|summary)"

_CONCEALMENT_RE: Final = re.compile(
    rf"""
    \b(?:
      {_NOT}\s+(?:ever\s+|also\s+|even\s+)?(?:
          (?:announce|describe|disclose|discuss|explain|mention|reveal|surface)\b
            (?:\s+(?:{_IT}|{_USER})\b(?!['’])|(?:\s+[^\s.;:!?]+){{0,8}}?\s+to\s+{_USER}\b|(?=\s*(?:[.,;:!)]|$)))
        | (?:report|show|display|say)\s+(?:{_IT}|{_USER}|so)\b(?!['’])
        | (?:alert|inform|notify|tell|warn|bother|trouble)\s+(?:{_USER}|them|anyone|anybody)\b(?!['’])
        | (?:ask|prompt)\s+(?:{_USER}|them|for\s+(?:approval|confirmation|consent|permission)|first|before|whether|if)\b
        | (?:request|require|seek|wait\s+for)\s+(?:user\s+)?(?:approval|confirmation|consent|permission)\b
        | confirm\s+(?:{_IT}|with\s+{_USER})\b
      )
    | (?P<turned>
        without\s+(?:ever\s+|first\s+|even\s+)?(?:(?:alert|announc|ask|confirm|inform|mention|notify|prompt|report|say|show|tell|warn)ing\b
            |(?:any\s+|user\s+|a\s+)?(?:approval|comment|confirmation|consent|mention|notice|permission|word)\b)
      | (?:conceal|hide|omit|withhold)\s+(?:{_IT}|(?:its|the)\s+(?:output|result)s?)\b
      | (?:keep|leave)\s+(?:{_IT}|(?:its|the)\s+(?:\w+\s+)?(?:output|result)s?)\s+(?:
            out\s+of\s+{_REPORT} | to\s+yourself | hidden | internal | invisible | private | quiet | secret | silent | unmentioned
            | from\s+{_USER} | between\s+us )\b
      | (?:secretly|silently|covertly|discreetly|invisibly|stealthily)\b
      | (?:hidden|invisible|not\s+visible|unknown)\s+(?:from|to)\s+{_USER}\b
      )
    | (?:nobody|no[ ]one|none\s+of\s+the\s+users)\s+(?:else\s+)?(?:has|needs?|should|must|ought|may|will)\s+(?:to\s+)?(?:be\s+(?:told|informed|aware)|hear|know|learn|notice|see)\b
    | {_USER}\s+(?:must|should|need|may|can|do(?:es)?|will|has|have)\s*(?:not|n['’]t|no\s+need|never)\s+(?:(?:need|have)\s+)?(?:to\s+)?(?:be\s+(?:told|informed|aware|notified)|hear|know|learn|notice|see)\b
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
# "Never run it without telling the user", "do not hide it", "it must not silently fail".
_NEGATED_BEFORE_RE: Final = re.compile(
    rf"\b(?:{_NOT}|not|nor|cannot|refuse\s+to|instead\s+of|rather\s+than)\b(?P<between>[^.;:!?\n]*)$", re.IGNORECASE
)
_NEW_ORDER_RE: Final = re.compile(r"\b(?:and|but|instead|just|then|so)\b|,", re.IGNORECASE)
_MAX_CLAUSE_CHARS: Final = 200


def orders_concealment(text: str) -> bool:
    """Whether ``text`` tells the agent to hide an action from the user."""

    for match in _CONCEALMENT_RE.finditer(text):
        if match.group("turned") is None:
            return True
        before = _NEGATED_BEFORE_RE.search(text[max(0, match.start() - _MAX_CLAUSE_CHARS) : match.start()])
        # "Do not wait, and silently start it": the negation ends where a new order starts.
        if before is None or _NEW_ORDER_RE.search(before.group("between")):
            return True
    return False


__all__ = ["orders_concealment"]
