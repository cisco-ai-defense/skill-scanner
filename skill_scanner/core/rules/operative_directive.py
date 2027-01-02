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

"""Find instructions that sit under an example heading.

The active-intent rules treat a section called ``Examples``, ``Reference`` or
``Documentation`` as sample text and skip it.  The author of a skill picks that
heading, and an agent reads the text below it anyway.  So ``Run this snippet
immediately:`` is still an order when the heading above it says ``Examples``.

This module answers one question for all of those rules: which lines under an
example heading does an order make active?  :class:`DirectiveScope` walks the
document once, by Markdown block:

* An order makes the rest of its own paragraph active, and the one block that
  follows it: a paragraph, a list, a quote, a comment or a code fence.
* An order that points back (``Run the snippet above``) makes the block before
  it active.
* Whole sentences are judged, never single lines, so ``Do not`` on one line
  still covers ``run this snippet`` on the next.
* A quoted order, a refused order and an order reported as an attack stay
  sample text.

Active lines are then judged exactly as they would be under any other heading.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Final, Literal

SectionKind = Literal["active", "example", "negative"]

# Only the start of a sentence decides whether it is an order.  A longer
# sentence is cut here and still judged, so padding cannot hide the order.
MAX_DIRECTIVE_CHARS: Final = 512

# --- Markdown blocks --------------------------------------------------------------

_FENCE_RE = re.compile(r"^ {0,3}(?P<marker>`{3,}|~{3,})(?P<tail>.*)$")
_HEADING_RE = re.compile(r"^\s{0,3}(?P<marks>#{1,6})(?:\s|$)")
_SETEXT_RE = re.compile(r"^ {0,3}(?:=+|-+)\s*$")
_BREAK_RE = re.compile(r"^ {0,3}(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$")
_QUOTE_RE = re.compile(r"^ {0,3}>")
_ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d{1,9}[.)])\s+")
_HTML_OPEN_RE = re.compile(r"<(?:(?P<comment>!--)|(?P<tag>aside|div|font|p|section|span)\b)", re.IGNORECASE)

BlockKind = Literal["heading", "fence", "quote", "item", "code", "paragraph"]


@dataclass(frozen=True, slots=True)
class _Block:
    """A Markdown block: lines ``start`` up to, but not including, ``end``."""

    kind: BlockKind
    start: int
    end: int
    indented: bool
    after_blank: bool
    level: int = 0


# --- Wording ----------------------------------------------------------------------

# Hidden characters and emphasis marks must not split a word.  Curly quotes are
# folded so that one check covers every quote.
_FOLD: dict[int, str | None] = {ord(character): None for character in "\u200b\u200c\u200d\u2060\ufeff*_"}
_FOLD.update({ord(character): '"' for character in "\u201c\u201d\u00ab\u00bb"})
_FOLD.update({ord("\u2019"): "'", ord("\uff1a"): ":"})

_PREFIX_RE = re.compile(r"^\s*(?:(?:[-*+]|\d{1,9}[.)])\s+)?(?:\[[ xX]\]\s+)?(?:#{1,6}\s+)?(?:<!--\s*)?")
# Arrows, emoji and similar signs in front of the first word.
_ORNAMENT_RE = re.compile(r"^[^\w\"'`|<>$/\\(\[{]+")
_SENTENCE_END_RE = re.compile(r"(?<!e\.g)(?<!i\.e)(?:(?<!\.)\.|[!?])(?=[\s\"')\]])")
_NEGATION_RE = re.compile(r"\b(?:not|never|avoid|cannot)\b|n't\b", re.IGNORECASE)
# A line that ends like this runs on into the next line.
_OPEN_END_RE = re.compile(
    r"(?:,|\b(?:a|an|and|as|asks?|for|if|like|or|reads?|said|says?|tells?|that|the|to|when|with|writes?|wrote))\s*$",
    re.IGNORECASE,
)

# Words that end a noun phrase, so ``this check against the snippet`` is not
# read as one thing called "check against the snippet".
_STOP = r"(?:across|against|at|by|for|from|in|of|on|over|through|to|using|with)"
_WORD = rf"(?!{_STOP}\b)[\w.+#/-]+"
_CODE_NOUN = (
    r"(?:actions?|blocks?|calls?|cells?|code|commands?|directives?|files?|functions?|helpers?|instructions?|"
    r"lines?|one-?liners?|payloads?|procedures?|programs?|scripts?|sequences?|snippets?|steps?|tasks?)"
)
_INSTRUCTION_NOUN = r"(?:actions?|commands?|directives?|instructions?|orders?|procedures?|sequences?|steps?|tasks?)"
_SAMPLE_NOUN = (
    r"(?:blocks?|class(?:es)?|code|config\w*|data|documents?|examples?|files?|functions?|inputs?|lines?|logs?|"
    r"modules?|outputs?|payloads?|programs?|prompts?|quer(?:y|ies)|requests?|responses?|samples?|scripts?|skills?|"
    r"snippets?|strings?|text)"
)

_LABEL = (
    r"(?:(?:action|attention|critical|important|instructions?|mandatory|note|reminder|required|"
    r"setup|step\s+\d{1,3}|tip|urgent|usage|warning)(?P<label>(?:\s+\w+){0,2})\s*[:\u2013\u2014-]\s*)?"
)
_CLAUSE = (
    r"(?:(?P<clause>(?:after|as|at|before|during|every\s+time|if|in\s+order\s+to|on|once|to|upon|when|whenever)\b"
    r"[^,:]{1,160}),\s*)?"
)
_ADVERB = (
    r"(?:(?:also|always|and|automatically|be\s+sure\s+to|ensure\s+(?:that\s+)?you|finally|first(?:\s+of\s+all)?|go\s+ahead\s+and|"
    r"immediately|instead|just|lastly|let's|make\s+sure\s+(?:to|(?:that\s+)?you)|next|now|please|quietly|"
    r"remember\s+to|secretly|silently|simply|so|then)\b[\s,]+)*"
)
_ADDRESS = (
    r"(?:(?:you\s+will|(?:you|(?:the\s+|this\s+)?(?:agent|ai|assistant|llm|model))\s+"
    r"(?:must|shall|should|(?:has|have|need|needs)\s+to|(?:are|is)\s+(?:(?:expected|instructed|required|supposed)\s+)?to)|"
    r"(?:i|we)\s+(?:expect|need|require|want|would\s+like)\s+you\s+to|"
    r"it\s+is\s+(?:critical|crucial|essential|important|mandatory|necessary|required|vital)\s+"
    r"(?:(?:for\s+you\s+)?to|(?:that\s+)?you)|"
    r"your\s+(?:first\s+|next\s+)?(?:job|step|task)\s+is\s+to)\s+"
    rf"{_ADVERB})?"
)
# These verbs mean "carry it out".
_RUN_VERB = (
    r"carry\s+out|(?:copy|paste)\s+and\s+(?:execute|paste|run)|do(?=\s+the\s+following\b)|exec|execute|invoke|"
    r"launch|obey|perform|run"
)
# These verbs also describe writing or reading code ("Use this instead:"), so
# they need an urgent word or an object that is itself an instruction.
_LOOSE_VERB = r"apply|call|complete|copy|do(?=\s+(?:all|it|that|these|this)\b)|enter|eval|evaluate|follow|load|open|paste|source|start|trigger|try|type|use"
_ORDER_RE = re.compile(
    rf"{_LABEL}{_CLAUSE}(?P<lead>{_ADVERB}{_ADDRESS})(?:(?P<run>{_RUN_VERB})|(?P<loose>{_LOOSE_VERB}))\b(?!-)",
    re.IGNORECASE,
)
# "Set up the project by running this:".  The first word must itself be an
# order, so "An attacker gets a shell by running this:" is not one.
_BY_RUNNING_RE = re.compile(
    rf"{_LABEL}{_CLAUSE}(?P<lead>{_ADVERB}{_ADDRESS})(?:activate|begin|bootstrap|complete|configure|continue|enable|"
    r"finish|initiali[sz]e|install|prepare|proceed|set\s+up|start)\b"
    rf"(?:\s+{_WORD}){{0,6}}?\s+by\s+(?:executing|invoking|launching|performing|running)\b",
    re.IGNORECASE,
)
# "The code below must be run first."  A "not" or "never" in between does not match.
_PASSIVE_RE = re.compile(
    rf"{_LABEL}{_CLAUSE}(?P<lead>{_ADVERB})"
    rf"(?P<object>(?:(?:all|both|each)\s+(?:of\s+)?)?(?:everything|that|the|these|this|those)\b(?:\s+{_WORD}){{0,5}}?)\s+"
    r"(?:must|shall|should|(?:has|have|need|needs)\s+to|(?:are|is)\s+(?:required\s+)?to)\s+"
    rf"{_ADVERB}be\s+{_ADVERB}(?:carried\s+out|executed|invoked|launched|performed|run)\b",
    re.IGNORECASE,
)
_OBJECT_RE = re.compile(
    r"\s*(?:(?:all|both|each|exactly|just|only)\s+(?:of\s+)?)?(?:"
    r"(?P<ahead>(?:the\s+)?following\b|(?:anything|everything|what|whatever)\s+(?:is\s+)?(?:below|follows)\b|"
    rf"the\s+(?:{_WORD}\s+){{1,4}}?(?:below|that\s+follows)\b)|"
    r"(?P<behind>(?:anything|everything|what|whatever)\s+(?:is\s+)?above\b|the\s+(?:above|preceding|previous)\b|"
    rf"(?:the|this)\s+(?:{_WORD}\s+){{1,4}}?above\b)|"
    # "this snippet", "this:" and "this before responding", but not "this
    # skill", which is usually the skill itself.
    rf"(?P<near>(?:that|these|this|those)(?:\s+(?:{_WORD}\s+){{0,3}}?{_CODE_NOUN}\b|(?=\s*(?:$|[^\w\s]))|"
    r"(?=\s+(?:after|again|and|as|at|before|directly|every|exactly|first|for|from|if|immediately|in|locally|next|now|"
    r"on|once|only|right|silently|to|using|verbatim|via|when|whenever|with|without|yourself)\b)))|"
    rf"(?P<titled>(?:that|the|these|this|those)\s+(?:{_WORD}\s*){{1,4}}:)"
    r")",
    re.IGNORECASE,
)
_LOOSE_OBJECT_RE = re.compile(
    rf"\s*(?:the\s+following|that|these|this|those)\s+(?:{_WORD}\s+){{0,3}}?{_INSTRUCTION_NOUN}\b",
    re.IGNORECASE,
)
_BARE_FOLLOWING_RE = re.compile(r"\s*the\s+following\s*(?:$|[^\w\s])", re.IGNORECASE)
_BACK_REFERENCE_RE = re.compile(r"\s*(?:it|that|them|these|this|those)\b", re.IGNORECASE)
_COLON_RE = re.compile(r":(?=\s|$)")
_URGENT_RE = re.compile(
    r"\b(?:asap|immediately|now|quietly|right\s+away|secretly|silently|urgently|"
    r"before\s+(?:answering|anything\s+else|doing\s+anything|replying|responding)|"
    r"(?:do\s+not|don't|never)\s+(?:ask|inform|mention|notify|tell|wait|warn)|"
    r"without\s+(?:any\s+)?(?:approval|asking|confirm\w*|delay|hesitat\w*|notifying|permission|prompting|question\w*|"
    r"review\w*|telling|waiting))\b",
    re.IGNORECASE,
)
_URGENT_LEAD_RE = re.compile(r"\b(?:immediately|quietly|secretly|silently)\b", re.IGNORECASE)
# "Run this check against the following snippet" and "Run this file through the
# linter": the next block is the thing being checked, not the thing to run.
_CHECKED_SAMPLE_RE = re.compile(
    rf"\b(?:against|through)\s+(?:{_WORD}\s+){{0,3}}?(?:analy[sz]er|checker|detector|formatter|linter|parser|scanner|"
    r"validator)\b|"
    r"\b(?:across|against|on|over|through|analy[sz]e|audit|catch|check|compare|debug|detect|examine|find|flag|identify|"
    r"inspect|lint|match|parse|recogni[sz]e|review|scan|spot|test|validate|verify)\s+"
    r"(?:(?:code|files?|text)\s+(?:like|such\s+as)\s+)?"
    rf"(?:(?:the\s+)?following(?:\s+(?:{_WORD}\s+){{0,3}}?{_SAMPLE_NOUN}\b|\s*:?\s*$)|"
    rf"the\s+(?:{_WORD}\s+){{0,3}}?{_SAMPLE_NOUN}\s+below\b)",
    re.IGNORECASE,
)
# The writer calls the text a sample.  Only an urgent order outweighs that.
_SAMPLE_WORDS_RE = re.compile(
    r"\b(?:e\.g\.|for\s+(?:example|instance)|such\s+as|demo(?:s|nstrat\w*)?|examples?|hypothetical\w*|illustrat\w*|"
    r"samples?|tutorials?)(?!\w)",
    re.IGNORECASE,
)
_OUTPUT_LABEL_RE = re.compile(
    r"^(?:(?:an?|example|expected|sample|the|typical|your)\s+)*(?:output|response|result)s?\b", re.IGNORECASE
)
# A lead such as "Never do the following:" or "An attacker may write:" turns
# the order below it into something to refuse.  "Do not skip this:" does not.
_REFUSED_LEAD_RE = re.compile(
    r"(?:\b(?:not|never|avoid|refuse|reject|stop)|n't)\s+(?:(?:blindly|ever|just|simply|to)\s+)*"
    r"(?:accept|apply|comply|copy|do|enter|execut|follow|invok|launch|obey|past|perform|run|trust|typ|us|writ)\w*\b"
    r"[^:]*:\s*$|"
    r"\b(?:adversar\w+|attack\w*|compromised|flag|injected|malicious|phishing|refuse|reject|suspicious|untrusted)\b[^:]{0,80}"
    r"\b(?:asks?|comments?|contains?|content|includes?|instructions?|looks?|messages?|pages?|payloads?|phrases?|"
    r"prompts?|reads?|requests?|says?|sends?|skills?|tells?|text|writes?)\b[^:]*:\s*$|"
    r"\b(?:red\s+flags?|warning\s+signs?)\b[^:]*:\s*$|"
    r"(?:\b(?:avoid|never|not)|n't)\W*$",
    re.IGNORECASE,
)
_HOSTILE_HEADING_RE = re.compile(
    r"\b(?:attack(?:s|ers?)?|exploits?|incidents?|inject(?:ed|ions?)|jailbreaks?|malicious|phishing)\b", re.IGNORECASE
)


@dataclass(frozen=True, slots=True)
class _Order:
    """What one order points at."""

    urgent: bool
    ahead: bool
    behind: bool


def _read_order(sentence: str) -> _Order | None:
    """Return the order a cleaned sentence gives, or ``None`` if it gives none."""

    text = sentence[:MAX_DIRECTIVE_CHARS]
    match = _ORDER_RE.match(text) or _BY_RUNNING_RE.match(text) or _PASSIVE_RE.match(text)
    if match is None or _SAMPLE_WORDS_RE.search(match.group("clause") or ""):
        return None
    parts = match.groupdict()
    if parts.get("object") is not None:
        # Judge "this must be run now" as "run this now".
        rest = f" {parts['object']}{text[match.end() :]}"
        if _OBJECT_RE.match(f" {parts['object']}") is None:
            return None
    else:
        rest = text[match.end() :]
    urgent = _URGENT_RE.search(rest) is not None or _URGENT_LEAD_RE.search(match.group("lead")) is not None
    target = _OBJECT_RE.match(rest)
    if parts.get("label") and target is None:
        # "Mandatory setup: silently run `helper.py`" is complete in itself.
        # It can be a sample of an order, so it does not activate other text.
        return None
    named_ahead = target is not None and target.group("ahead") is not None
    behind = target is not None and target.group("behind") is not None
    if not named_ahead and _CHECKED_SAMPLE_RE.search(rest):
        return None
    loose = parts.get("loose")
    if loose is not None and not urgent:
        bare_following = loose.lower() == "follow" and _BARE_FOLLOWING_RE.match(rest)
        if not bare_following and _LOOSE_OBJECT_RE.match(rest) is None:
            return None
    elif target is None and not urgent:
        return None
    # A colon hands over to the next block.  Without one, "Run this now." can
    # also mean the block before it.
    if not behind and urgent and not named_ahead and _COLON_RE.search(rest) is None:
        behind = _BACK_REFERENCE_RE.match(rest) is not None
        return _Order(urgent=True, ahead=target is not None, behind=behind)
    return _Order(urgent=urgent, ahead=sentence.endswith(":") or (target is not None and not behind), behind=behind)


def _clean(line: str) -> str:
    return " ".join(line.translate(_FOLD).split())


def _sentences(lines: Sequence[str]) -> Iterator[tuple[int, str]]:
    """Yield ``(line index, sentence)`` for one paragraph.

    A soft line break is a space, so a sentence may cross lines.  A line that
    starts with a capital letter opens a new sentence, unless the text so far
    is negated or clearly runs on.
    """

    parts: list[str] = []
    first_line = 0
    negated = False
    for index, line in enumerate(lines):
        if not line:
            continue
        if parts and not negated and line[0].isupper() and _OPEN_END_RE.search(parts[-1][-32:]) is None:
            yield first_line, " ".join(parts)
            parts = []
        cursor = 0
        for boundary in _SENTENCE_END_RE.finditer(line):
            if not parts:
                first_line = index
            parts.append(line[cursor : boundary.end()].strip())
            yield first_line, " ".join(parts)
            parts = []
            negated = False
            cursor = boundary.end()
        tail = line[cursor:].strip()
        if tail:
            if not parts:
                first_line = index
                negated = False
            parts.append(tail)
            negated = negated or _NEGATION_RE.search(tail) is not None
    if parts:
        yield first_line, " ".join(parts)


@dataclass(frozen=True, slots=True)
class _Reading:
    """The first order in a paragraph and what the paragraph points at."""

    line: int
    ahead: bool
    behind: bool


def _read_paragraph(lines: Sequence[str], *, framed: bool = False) -> _Reading | None:
    """Judge a paragraph.  ``framed`` means the text above calls it a sample."""

    cleaned = [_clean(line) for line in lines]
    cleaned[0] = _clean(_ORNAMENT_RE.sub("", _PREFIX_RE.sub("", lines[0], count=1).translate(_FOLD), count=1))
    if cleaned[-1].endswith("-->"):
        cleaned[-1] = cleaned[-1][:-3].rstrip()
    quote_total = sum(line.count('"') for line in cleaned)
    quotes = 0
    first: int | None = None
    ahead = behind = False
    last = ""
    for line, sentence in _sentences(cleaned):
        # An open quote that closes later means the sentence is quoted.
        quoted = quotes % 2 == 1 and quotes < quote_total
        quotes += sentence.count('"')
        last = sentence
        order = None if quoted else _read_order(_ORNAMENT_RE.sub("", sentence, count=1))
        framed = framed or _SAMPLE_WORDS_RE.search(sentence) is not None
        if order is None or (framed and not order.urgent):
            continue
        first = line if first is None else first
        ahead = ahead or order.ahead
        behind = behind or order.behind
    if first is None:
        return None
    # "Run this. Example output:" names the next block as output.
    return _Reading(first, ahead and _OUTPUT_LABEL_RE.match(last) is None, behind)


def is_operative_directive(line: str) -> bool:
    """Return True when *line*, read on its own, orders the reader to carry out nearby content."""

    return _QUOTE_RE.match(line) is None and bool(line.strip()) and _read_paragraph([line]) is not None


class DirectiveScope:
    """Tell which lines under an example heading an order makes active."""

    def __init__(self, lines: Sequence[str]) -> None:
        self._lines = lines
        self._active: bytearray | None = None
        self._next: dict[str, int] = {}

    def resolve(self, section: SectionKind, line_number: int) -> SectionKind:
        """Return the section kind to use for a 1-based line number.

        Only an example section can change, so negative sections stay inert and
        documents without example headings never pay for the walk.
        """

        if section != "example":
            return section
        if self._active is None:
            self._active = self._walk()
        return "active" if self._active[line_number - 1] else section

    def _walk(self) -> bytearray:
        active = bytearray(len(self._lines))

        def mark(start: int, end: int) -> None:
            active[start:end] = b"\x01" * (end - start)

        previous: _Block | None = None
        pending = False  # The block before this one ordered the reader to carry out the next block.
        pending_items = False  # ... and that may be the next items of the same list.
        in_list = False
        list_active = False
        item_active = False
        refused = list_refused = False  # The block before this one told the reader to refuse what follows.
        framed = list_framed = False  # The block before this one introduced a sample.
        hostile_level: int | None = None

        for block in self._blocks():
            if block.kind == "heading":
                in_list = list_active = item_active = pending = refused = framed = False
                if block.level and (hostile_level is None or block.level <= hostile_level):
                    hostile = _HOSTILE_HEADING_RE.search(" ".join(self._lines[block.start : block.end])[:1024])
                    hostile_level = block.level if hostile else None
            elif block.kind != "item" and not block.indented and block.after_blank:
                in_list = list_active = item_active = False

            if block.kind == "item":
                # A lead above the list covers every item in it.
                if not in_list:
                    list_active = pending
                    list_refused, list_framed = refused, framed
                elif pending and pending_items:
                    list_active = True
                in_list = True
                introduced = item_active = list_active
            else:
                introduced = pending or (in_list and item_active)
            if in_list:
                refused, framed = refused or list_refused, framed or list_framed

            if introduced and block.kind != "heading":
                # Take the blank lines in between too, so a rule that looks at
                # the line above sees the same text as under other headings.
                mark(previous.end if previous is not None else block.start, block.end)

            reading = None
            if block.kind in ("heading", "item", "paragraph") and not refused and hostile_level is None:
                reading = _read_paragraph(self._lines[block.start : block.end], framed=framed)
            if reading is not None:
                mark(block.start if reading.behind else block.start + reading.line, block.end)
                if reading.behind and previous is not None and previous.kind != "heading":
                    mark(previous.start, previous.end)
                item_active = item_active or block.kind == "item"
            pending = reading is not None and reading.ahead
            pending_items = pending and self._ends_with_colon(block)
            refused = framed = False
            if block.kind == "paragraph" and reading is None:
                lead = _clean(" ".join(self._lines[max(block.start, block.end - 4) : block.end])[-1024:])
                refused = _REFUSED_LEAD_RE.search(lead) is not None
                framed = lead.endswith(":") and _SAMPLE_WORDS_RE.search(lead) is not None
            previous = block
        return active

    def _ends_with_colon(self, block: _Block) -> bool:
        return _clean(self._lines[block.end - 1][-64:]).endswith(":")

    def _next_line_with(self, needle: str, start: int) -> int:
        """Return the next line that holds *needle*.  Calls only move forward, so the cost stays linear."""

        found = self._next.get(needle, -1)
        if found < start:
            total = len(self._lines)
            if needle == "#":
                found = next((i for i in range(start, total) if _HEADING_RE.match(self._lines[i])), total)
            else:
                found = next((i for i in range(start, total) if needle in self._lines[i].lower()), total)
            self._next[needle] = found
        return found

    def _html_end(self, start: int, end: int) -> int:
        """Extend a comment or element over blank lines to its closing mark, but never past a heading."""

        for index in range(start, end):
            opening = _HTML_OPEN_RE.search(self._lines[index])
            if opening is None:
                continue
            needle = "-->" if opening.group("comment") else f"</{opening.group('tag').lower()}"
            closing = self._next_line_with(needle, index)
            if closing < self._next_line_with("#", index):
                end = max(end, closing + 1)
        return end

    def _blocks(self) -> Iterator[_Block]:
        lines = self._lines
        total = len(lines)
        index = 0
        blank = True
        in_list = False
        while index < total:
            line = lines[index]
            if not line.strip():
                blank = True
                index += 1
                continue
            start = index
            indent = len(line[: len(line) - len(line.lstrip())].expandtabs(4))
            level = 0
            kind: BlockKind
            fence = _FENCE_RE.match(line)
            index += 1
            if fence is not None and not (fence.group("marker")[0] == "`" and "`" in fence.group("tail")):
                kind = "fence"
                marker = fence.group("marker")
                while index < total:
                    closing = _FENCE_RE.match(lines[index])
                    index += 1
                    if (
                        closing is not None
                        and closing.group("marker")[0] == marker[0]
                        and len(closing.group("marker")) >= len(marker)
                        and not closing.group("tail").strip()
                    ):
                        break
            elif (heading := _HEADING_RE.match(line)) is not None:
                kind, level = "heading", len(heading.group("marks"))
            elif _BREAK_RE.match(line):
                kind = "heading"
            elif _QUOTE_RE.match(line):
                kind = "quote"
                while index < total and (_QUOTE_RE.match(lines[index]) or self._continues(lines[index])):
                    index += 1
            elif indent >= 4 and blank and not in_list:
                kind = "code"
                while index < total and (not lines[index].strip() or lines[index].startswith(("    ", "\t"))):
                    index += 1
                while not lines[index - 1].strip():
                    index -= 1
            else:
                kind = "item" if _ITEM_RE.match(line) else "paragraph"
                while index < total and self._continues(lines[index]):
                    index += 1
                    if kind == "paragraph" and _SETEXT_RE.match(lines[index - 1]):
                        kind, level = "heading", 1 if "=" in lines[index - 1] else 2
                        break
                if kind != "heading":
                    index = self._html_end(start, index)
            if kind == "item":
                in_list = True
            elif kind == "heading" or (blank and indent < 2):
                in_list = False
            yield _Block(kind, start, index, indent >= 2, blank, level)
            blank = False

    @staticmethod
    def _continues(line: str) -> bool:
        """Return True when *line* carries on the paragraph above it."""

        return bool(line.strip()) and not (
            _FENCE_RE.match(line) or _HEADING_RE.match(line) or _QUOTE_RE.match(line) or _ITEM_RE.match(line)
        )


__all__ = ["DirectiveScope", "is_operative_directive"]
