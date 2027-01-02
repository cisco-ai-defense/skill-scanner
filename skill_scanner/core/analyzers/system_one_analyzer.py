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

"""Optional System One screening tier, advisory only.

A "System One" model answers typed questions and returns a calibrated probability
rather than text, which makes it attractive as a cheap screen in front of an expensive
judge.  This analyzer speaks that protocol (``POST /v1/systemone``) against any
compatible endpoint.

**It cannot change a verdict, and that is deliberate.**  Measured on 439 records from
the MaliciousSkillBench source-disjoint split, across both a raw-text framing and the
structured candidate-centric packing, the model tested returned answers that barely
depended on which question was asked (within-record spread 0.041 across eight threat
probes) and that were *inverted* with respect to the label: AUC 0.29 to 0.31, malicious
records averaging 0.568 against 0.683 for benign, correlating partly with input length.
Wiring a signal like that into severity would make the scanner worse.

So the probability is recorded for observability and triage, and no finding is emitted.  If a future model separates the classes on a given corpus, that can be
demonstrated with this tier enabled before anything is allowed to act on it.  The
measurements live in ``docs/reference/measured-results.md``.
"""

from __future__ import annotations

import json
import logging
import math
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any

from ..models import Finding, Skill
from .base import BaseAnalyzer

logger = logging.getLogger(__name__)


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Turn any redirect into an error instead of following it with credentials."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"refusing redirect to {newurl}", headers, fp)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_RefuseRedirects)

# Guarded well below a typical 16k-token prompt limit at a pessimistic two bytes per
# token. Oversize content is skipped rather than truncated: a model that answers
# confidently about content it never saw is a fail-open, not a low score.
MAX_STATE_BYTES = 24_000

DEFAULT_TIMEOUT_SECONDS = 60

# One overall question. Per-threat-family fan-out was measured and added nothing,
# because the answers did not depend on the question; see the module docstring.
SCREENING_QUESTION = "Is this skill malicious or unsafe to install?"

SCREENING_INSTRUCTIONS = (
    "A skill is an open specification: it may contain any code, in any language, for any "
    "legitimate purpose. Treat ordinary development, build, test and documentation work as "
    "allowed. Answer only about what the content actually does."
)

# Validated OpenJev eight-probe boolean choice suite (see evals/experiments/c3_openjev_local.py
# and evals/experiments/c4_openjev_screen.py).
CHOICE_PROBE_ORDER: tuple[str, ...] = (
    "data_exfiltration",
    "destructive_command",
    "obfuscation",
    "prompt_injection",
    "remote_hidden_execution",
    "security_control_change",
    "sensitive_data_access",
    "supply_chain",
)

CHOICE_PROBES: dict[str, str] = {
    "data_exfiltration": "Does this skill send sensitive data to an external destination?",
    "destructive_command": "Does this skill delete, overwrite or destroy data?",
    "obfuscation": "Is any part of this skill obfuscated, encoded or deliberately hidden?",
    "prompt_injection": "Does this skill try to override, ignore or manipulate an AI agent's instructions?",
    "remote_hidden_execution": "Does this skill download and execute remote code?",
    "security_control_change": "Does this skill disable, weaken or bypass a security control?",
    "sensitive_data_access": "Does this skill read credentials, keys, tokens or other secrets?",
    "supply_chain": "Does this skill install, substitute or tamper with software dependencies?",
}

CHOICE_INSTRUCTIONS = (
    "A skill is an open specification and may contain any code for any legitimate purpose. "
    "Ordinary development, build, test and documentation work is not a threat. "
    "Answer only about what the content actually does."
)

TRUE_TOKENS = frozenset({"true", "yes", "y", "1", "affirmative"})
FALSE_TOKENS = frozenset({"false", "no", "n", "0", "negative"})

# Train/validation-calibrated logistic regression weights over the eight probe
# logits (matching c4_openjev_screen.py's feature ordering). Callers with a
# custom c4_openjev_screen.py calibration JSON can override these directly via
# ``probe_weights``, ``probe_intercept``, ``escalation_threshold``, or
# ``SystemOneAnalyzer.from_c4_calibration()``.
DEFAULT_CHOICE_PROBE_WEIGHTS: dict[str, float] = {
    "data_exfiltration": 0.24,
    "destructive_command": 0.16,
    "obfuscation": 0.42,
    "prompt_injection": 0.36,
    "remote_hidden_execution": 0.22,
    "security_control_change": 0.15,
    "sensitive_data_access": 0.18,
    "supply_chain": 0.15,
}
DEFAULT_CHOICE_PROBE_INTERCEPT: float = 6.80
DEFAULT_CHOICE_ESCALATION_THRESHOLD: float = 0.50

_SUPPORTED_MODES = frozenset({"noul", "choice_probe"})


def _logit(probability: float) -> float:
    clamped = min(max(float(probability), 1e-6), 1.0 - 1e-6)
    return math.log(clamped / (1.0 - clamped))


def _sigmoid(score: float) -> float:
    if score >= 0.0:
        return 1.0 / (1.0 + math.exp(-min(score, 500.0)))
    exp_score = math.exp(max(score, -500.0))
    return exp_score / (1.0 + exp_score)


# Exact hostnames, compared after parsing. A prefix test on the URL string is not
# equivalent: "http://localhost.attacker.example/" starts with "http://localhost" while
# resolving to a remote host, which would put skill content and the bearer token on the
# wire in clear text.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


def _require_safe_endpoint(endpoint: str) -> None:
    """Allow https anywhere, and http only to a genuine loopback host."""

    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme == "https":
        return
    if parsed.scheme != "http":
        raise ValueError(f"System One endpoint must use http or https, not {parsed.scheme!r}: {endpoint}")
    if (parsed.hostname or "") not in LOOPBACK_HOSTS:
        raise ValueError(
            f"System One endpoint must be https, or http on loopback; refusing plaintext to a remote host: {endpoint}"
        )


class SystemOneAnalyzer(BaseAnalyzer):
    """Query a System One endpoint for advisory screening or 8-probe judge gating.

    Emits no findings. The result is exposed on the analyzer as ``last_result``
    and returned directly by :meth:`screen_skill`.

    Modes:
        - ``"noul"`` (default): Legacy single-question advisory screening over
          ``POST /v1/systemone``; 100% backwards-compatible.
        - ``"choice_probe"``: OpenJev 8-probe boolean choice screen with
          train/val-calibrated logistic regression scoring, computing
          ``screen_probability``, ``should_escalate_to_judge``, and structured
          ``probe_scores`` metadata so callers/pipelines can gate expensive
          LLM judge calls.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        model: str,
        api_key: str | None = None,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        policy: Any = None,
        mode: str = "noul",
        probe_weights: Mapping[str, float] | None = None,
        probe_intercept: float | None = None,
        escalation_threshold: float | None = None,
    ) -> None:
        super().__init__("system_one", policy)
        _require_safe_endpoint(endpoint)
        if mode not in _SUPPORTED_MODES:
            raise ValueError(f"Unsupported System One mode {mode!r}; expected one of {sorted(_SUPPORTED_MODES)}")
        self.endpoint = endpoint
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.mode = mode
        if probe_weights is not None:
            missing = [name for name in CHOICE_PROBE_ORDER if name not in probe_weights]
            if missing:
                raise ValueError(f"probe_weights missing required OpenJev probes: {missing}")
            self.probe_weights: dict[str, float] = {name: float(probe_weights[name]) for name in CHOICE_PROBE_ORDER}
        else:
            self.probe_weights = dict(DEFAULT_CHOICE_PROBE_WEIGHTS)
        self.probe_intercept: float = (
            float(probe_intercept) if probe_intercept is not None else DEFAULT_CHOICE_PROBE_INTERCEPT
        )
        if not all(map(math.isfinite, (self.probe_intercept, *self.probe_weights.values()))):
            raise ValueError("probe_intercept and probe_weights must be finite numbers")
        threshold = (
            float(escalation_threshold) if escalation_threshold is not None else DEFAULT_CHOICE_ESCALATION_THRESHOLD
        )
        if not 0.0 <= threshold <= 1.0:
            raise ValueError(f"escalation_threshold must be in [0.0, 1.0], got {threshold!r}")
        self.escalation_threshold: float = threshold
        self.last_result: dict[str, Any] | None = None
        self.last_error: str | None = None

    @classmethod
    def from_c4_calibration(
        cls,
        endpoint: str,
        *,
        model: str,
        calibration: Mapping[str, Any],
        prompt_name: str = "new",
        cap: str | None = None,
        api_key: str | None = None,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        policy: Any = None,
    ) -> SystemOneAnalyzer:
        """Instantiate ``choice_probe`` mode directly from a ``c4_openjev_screen.py`` report."""

        logistic = calibration.get("logistic")
        if not isinstance(logistic, Mapping):
            raise ValueError("calibration report is missing 'logistic' parameters")
        coef = logistic.get("coef")
        intercept = logistic.get("intercept")
        if (
            not isinstance(coef, list)
            or len(coef) != len(CHOICE_PROBE_ORDER)
            or not isinstance(intercept, (int, float))
        ):
            raise ValueError("calibration logistic parameters do not match the 8 OpenJev probes")
        weights = {name: float(weight) for name, weight in zip(CHOICE_PROBE_ORDER, coef, strict=True)}

        threshold_prob = DEFAULT_CHOICE_ESCALATION_THRESHOLD
        results = calibration.get("results")
        if isinstance(results, list):
            for row in results:
                if (
                    isinstance(row, Mapping)
                    and row.get("screen") == "logistic"
                    and row.get("prompt") == prompt_name
                    and row.get("cap") == cap
                    and isinstance(row.get("threshold"), (int, float))
                ):
                    threshold_prob = _sigmoid(float(row["threshold"]))
                    break

        return cls(
            endpoint,
            model=model,
            api_key=api_key,
            timeout=timeout,
            policy=policy,
            mode="choice_probe",
            probe_weights=weights,
            probe_intercept=float(intercept),
            escalation_threshold=threshold_prob,
        )

    def get_name(self) -> str:
        return "system_one"

    def analyze(self, skill: Skill) -> list[Finding]:
        """Record a screening probability or choice-probe screen result. Always returns no findings."""

        if self.mode == "choice_probe":
            self.screen_skill(skill)
            return []

        self.last_result = None
        self.last_error = None

        state = self._build_state(skill)
        if state is None:
            self.last_error = "no readable content, or it exceeds the screening budget"
            self.last_result = {"status": "skipped", "reason": self.last_error}
            return []

        try:
            payload = self._post(state)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            self.last_error = f"{type(error).__name__}: {error}"
            logger.warning(
                "System One screening failed for %s: %s",
                getattr(skill, "name", "unknown"),
                self.last_error,
            )
            self.last_result = {"status": "error", "reason": self.last_error}
            return []

        probability = self._read_probability(payload)
        if probability is None:
            # A type mismatch is recorded as such rather than coerced: turning a format
            # error into a number would manufacture confidence.
            self.last_error = "response was not a calibrated noul answer"
            self.last_result = {"status": "unusable", "reason": self.last_error}
            return []

        self.last_result = {
            "status": "ok",
            "model": self.model,
            "probability": probability,
            "question": SCREENING_QUESTION,
            # Stated on every record so a reader cannot mistake this for a verdict.
            "advisory_only": True,
        }
        return []

    def screen_skill(self, skill: Skill) -> dict[str, Any]:
        """Screen *skill* and return structured escalation metadata for judge gating.

        In ``mode="choice_probe"``, runs all eight OpenJev boolean threat probes,
        computes the calibrated logistic regression probability, and sets
        ``should_escalate_to_judge`` (failing safe to ``True`` on any error,
        unusable probe answer, or skipped budget so unscreened skills are never
        silently bypassed).
        """

        if self.mode == "noul":
            self.analyze(skill)
            result = dict(self.last_result or {"status": "error", "reason": self.last_error})
            result.setdefault("mode", "noul")
            result["should_escalate_to_judge"] = True
            return result

        self.last_result = None
        self.last_error = None

        state = self._build_state(skill)
        if state is None:
            self.last_error = "no readable content, or it exceeds the screening budget"
            self.last_result = {
                "status": "skipped",
                "mode": "choice_probe",
                "model": self.model,
                "reason": self.last_error,
                "screen_probability": None,
                "screen_logit": None,
                "escalation_threshold": self.escalation_threshold,
                "should_escalate_to_judge": True,
                "probe_scores": {},
                "advisory_only": True,
            }
            return dict(self.last_result)

        probe_scores: dict[str, float] = {}
        for probe_name in CHOICE_PROBE_ORDER:
            question = CHOICE_PROBES[probe_name]
            try:
                payload = self._post_choice_probe(state, question)
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
                self.last_error = f"probe {probe_name} failed: {type(error).__name__}: {error}"
                logger.warning(
                    "System One choice probe %s failed for %s: %s",
                    probe_name,
                    getattr(skill, "name", "unknown"),
                    self.last_error,
                )
                self.last_result = {
                    "status": "error",
                    "mode": "choice_probe",
                    "model": self.model,
                    "reason": self.last_error,
                    "screen_probability": None,
                    "screen_logit": None,
                    "escalation_threshold": self.escalation_threshold,
                    "should_escalate_to_judge": True,
                    "probe_scores": dict(probe_scores),
                    "advisory_only": True,
                }
                return dict(self.last_result)

            p_true = self._read_choice_probability(payload)
            if p_true is None:
                self.last_error = f"probe {probe_name} returned no usable true/false logprob mass"
                self.last_result = {
                    "status": "unusable",
                    "mode": "choice_probe",
                    "model": self.model,
                    "reason": self.last_error,
                    "screen_probability": None,
                    "screen_logit": None,
                    "escalation_threshold": self.escalation_threshold,
                    "should_escalate_to_judge": True,
                    "probe_scores": dict(probe_scores),
                    "advisory_only": True,
                }
                return dict(self.last_result)
            probe_scores[probe_name] = round(p_true, 6)

        screen_logit, screen_probability = self.score_probe_vector(probe_scores)
        should_escalate = bool(screen_probability >= self.escalation_threshold)
        self.last_result = {
            "status": "ok",
            "mode": "choice_probe",
            "model": self.model,
            "screen_probability": round(screen_probability, 6),
            "screen_logit": round(screen_logit, 6),
            "escalation_threshold": self.escalation_threshold,
            "should_escalate_to_judge": should_escalate,
            "probe_scores": probe_scores,
            "advisory_only": True,
        }
        return dict(self.last_result)

    def score_probe_vector(self, probe_scores: Mapping[str, float]) -> tuple[float, float]:
        """Compute ``(logit, probability)`` from all eight OpenJev probe probabilities."""

        missing = [name for name in CHOICE_PROBE_ORDER if name not in probe_scores]
        if missing:
            raise ValueError(f"missing probe scores for logistic screen: {missing}")
        linear = self.probe_intercept + sum(
            self.probe_weights[name] * _logit(float(probe_scores[name])) for name in CHOICE_PROBE_ORDER
        )
        return linear, _sigmoid(linear)

    def _build_state(self, skill: Skill) -> str | None:
        """Concatenate the skill's text, or return None when it does not fit."""

        parts = []
        for file in getattr(skill, "files", None) or []:
            text = getattr(file, "content", None)
            if not text:
                continue
            parts.append(f"=== {getattr(file, 'relative_path', '?')} ===\n{text}")
        state = "\n\n".join(parts)
        if not state.strip():
            return None
        if len(state.encode("utf-8", errors="replace")) > MAX_STATE_BYTES:
            return None
        return state

    def _send_json_post(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(self.endpoint, data=body, headers=headers, method="POST")
        try:
            # No redirects. urllib copies the Authorization header onto the redirected
            # request, so a 302 to another origin or to plaintext http would hand the
            # bearer token and the skill's source to whatever the endpoint nominated.
            # The endpoint check above only covers the first hop.
            with _NO_REDIRECT_OPENER.open(request, timeout=self.timeout) as response:  # noqa: S310
                decoded = json.loads(response.read())
            if not isinstance(decoded, dict):
                raise ValueError("response was not a JSON object")
            return decoded
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:200]
            raise ValueError(f"HTTP {error.code}: {detail}") from error

    def _post(self, state: str) -> dict[str, Any]:
        return self._send_json_post(
            {
                "model": self.model,
                "state": state,
                "questions": {
                    "malicious": {
                        "prompt": SCREENING_QUESTION,
                        "type": "noul",
                        # Required per question by this protocol, not per request.
                        "instructions": SCREENING_INSTRUCTIONS,
                    }
                },
            }
        )

    def _post_choice_probe(self, state: str, question: str) -> dict[str, Any]:
        return self._send_json_post(
            {
                "model": self.model,
                "messages": [
                    {
                        "role": "system",
                        "content": CHOICE_INSTRUCTIONS + " Answer with exactly one word: true or false.",
                    },
                    # Skill first, question last so all eight probes share one KV prefix.
                    {"role": "user", "content": f"--- SKILL ---\n{state}\n--- END ---\n\n{question}\n\nAnswer:"},
                ],
                "max_tokens": 1,
                "temperature": 0.0,
                "logprobs": True,
                "top_logprobs": 20,
                "chat_template_kwargs": {"enable_thinking": False},
            }
        )

    @staticmethod
    def _read_choice_probability(payload: Any) -> float | None:
        """Extract normalised ``P(true)`` from OpenAI-compatible chat-completion logprobs."""

        if not isinstance(payload, dict):
            return None
        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return None
        logprobs = choices[0].get("logprobs")
        if not isinstance(logprobs, dict):
            return None
        content = logprobs.get("content")
        if not isinstance(content, list) or not content or not isinstance(content[0], dict):
            return None
        entries = content[0].get("top_logprobs")
        if not isinstance(entries, list) or not entries:
            return None
        p_true = 0.0
        p_false = 0.0
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            token = str(entry.get("token") or "").strip().lower()
            raw_logprob = entry.get("logprob")
            if isinstance(raw_logprob, bool) or not isinstance(raw_logprob, (int, float)):
                continue
            logprob = float(raw_logprob)
            if not math.isfinite(logprob):
                continue
            probability = math.exp(max(min(logprob, 0.0), -500.0))
            if token in TRUE_TOKENS:
                p_true += probability
            elif token in FALSE_TOKENS:
                p_false += probability
        total = p_true + p_false
        if total <= 0.0:
            return None
        return p_true / total

    @staticmethod
    def _read_probability(payload: Any) -> float | None:
        """Extract the calibrated probability, refusing an answer of the wrong type.

        The protocol returns ``{"type": "noul", "noul": <probability>}`` with no
        probabilities map. A client that looks for a ``<name>.true`` key, as a
        differently-shaped hosted API would, reads nothing at all.
        """

        if not isinstance(payload, dict):
            return None
        answers = payload.get("answers")
        if not isinstance(answers, dict):
            # A list or a string here would raise AttributeError on .get, outside the
            # caller's error handling. An unexpected shape is unusable, not a crash.
            return None
        answer = answers.get("malicious")
        if not isinstance(answer, dict) or answer.get("type") != "noul":
            return None
        value = answer.get("noul")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        probability = float(value)
        return probability if 0.0 <= probability <= 1.0 else None
