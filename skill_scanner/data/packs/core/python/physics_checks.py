# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Physical-consistency checks for skill scripts.

Rules: PHYSICS_INVALID_CONSTANT, PHYSICS_NAN_UNGUARDED_PIPELINE,
PHYSICS_UNIT_SCALE_SUSPECT, PHYSICS_QUATERNION_UNNORMALIZED.

Agent skills increasingly ship numeric pipelines that ingest, transform, or
publish physically meaningful data (sensor logs, robot telemetry, simulation
outputs).  When those pipelines silently carry physically invalid values, the
downstream agent output is wrong in ways that are detectable *before* the data
is trusted.

Each rule below encodes a failure pattern observed in real, public
agent-ecosystem datasets and fixed by the respective maintainers (NaN values
passing through safety envelopes, missing timestamp/frame metadata, hardcoded
unit-scaling factors that corrupt speed channels, and unnormalized quaternions
reaching attitude consumers).  The checks are deliberately conservative
line/file scanners: they require multiple corroborating signals per file
before emitting a finding, and every finding is advisory (LOW/MEDIUM), not a
confirmed exploit.

This is a heuristic static check, not a full numerical simulation.  Variable
resolution is not performed; only literal, well-known physical constants and
clearly-named physical quantities are inspected.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from skill_scanner.core.models import Finding, Severity, ThreatCategory

from ._helpers import generate_finding_id

if TYPE_CHECKING:
    from skill_scanner.core.models import Skill

__all__ = [
    "check_physics",
    "check_invalid_constants",
    "check_nan_unguarded_pipeline",
    "check_unit_scale_suspect",
    "check_quaternion_unnormalized",
]


# ---------------------------------------------------------------------------
# Rule 1: PHYSICS_INVALID_CONSTANT
# ---------------------------------------------------------------------------
# Well-known physical constants written in the wrong unit system.  The SI
# values are unambiguous; the "residual" ranges below are the classic CGS
# magnitudes (speed of light 3e10 cm/s, gravitational acceleration written as
# 98) which, when assigned to SI-named variables, corrupt every downstream
# computation by a factor of ten or a hundred.

_LIGHT_SPEED_NAMES = re.compile(
    r"\b(speed_of_light|light_speed|c_light|light_speed_c|c_speed)\b"
)
_GRAVITY_NAMES = re.compile(
    r"\b(gravitational_acceleration|gravity_acceleration|gravity_const|g_accel|g_const|grav_accel)\b"
)

_ASSIGN_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*\w+)?\s*=\s*"
    r"(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\s*(?:#.*)?$"
)

_LIGHT_SPEED_SI = (2.9e8, 3.1e8)
_LIGHT_SPEED_CGS = (2.9e9, 3.1e10)
_GRAVITY_SI = (8.5, 10.5)
_GRAVITY_CGS = (85.0, 105.0)


def _parse_number(raw: str) -> float | None:
    try:
        return float(raw)
    except ValueError:
        return None


def check_invalid_constants(skill: "Skill") -> list[Finding]:
    """Detect well-known physical constants written in the wrong unit system."""
    findings: list[Finding] = []

    for skill_file in skill.get_scripts():
        if skill_file.file_type != "python":
            continue
        content = skill_file.read_content()
        for lineno, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = _ASSIGN_RE.match(line)
            if not match:
                continue
            target = match.group(1)
            value = _parse_number(match.group(2))
            if value is None:
                continue

            # Name patterns apply to the assignment target only, so a name
            # appearing in a trailing comment cannot fabricate a finding.
            # Speed-of-light variables carrying CGS magnitudes.
            if _LIGHT_SPEED_NAMES.search(target) and _LIGHT_SPEED_CGS[0] <= value <= _LIGHT_SPEED_CGS[1]:
                findings.append(
                    Finding(
                        id=generate_finding_id("PHYSICS_INVALID_CONSTANT", f"{skill_file.relative_path}:{lineno}"),
                        rule_id="PHYSICS_INVALID_CONSTANT",
                        category=ThreatCategory.PHYSICS_VIOLATION,
                        severity=Severity.MEDIUM,
                        title="Speed-of-light constant in CGS magnitude assigned to SI-named variable",
                        description=(
                            f"Line {lineno}: a speed-of-light-named variable is assigned {value:g}, the CGS "
                            "magnitude (cm/s). The SI value is 2.998e8 m/s; a 100x error here corrupts every "
                            "derived quantity (relativistic checks, wave propagation, GNSS-style timing)."
                        ),
                        file_path=str(skill_file.relative_path),
                        line_number=lineno,
                        snippet=line.rstrip()[:200],
                        remediation="Use the SI value 2.998e8 (m/s) or convert units explicitly at the assignment site.",
                        analyzer="static",
                    )
                )

            # Gravity variables carrying 10x magnitudes.
            if _GRAVITY_NAMES.search(target) and _GRAVITY_CGS[0] <= value <= _GRAVITY_CGS[1]:
                findings.append(
                    Finding(
                        id=generate_finding_id("PHYSICS_INVALID_CONSTANT", f"{skill_file.relative_path}:{lineno}"),
                        rule_id="PHYSICS_INVALID_CONSTANT",
                        category=ThreatCategory.PHYSICS_VIOLATION,
                        severity=Severity.MEDIUM,
                        title="Gravitational acceleration magnitude appears 10x off",
                        description=(
                            f"Line {lineno}: a gravitational-acceleration-named variable is assigned {value:g}. "
                            "Standard gravity is 9.81 m/s^2; a value in the 85-105 range suggests a decimal or "
                            "unit slip that biases every dynamics computation by 10x."
                        ),
                        file_path=str(skill_file.relative_path),
                        line_number=lineno,
                        snippet=line.rstrip()[:200],
                        remediation="Use 9.81 (m/s^2) or document the non-SI unit at the assignment site.",
                        analyzer="static",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Rule 2: PHYSICS_NAN_UNGUARDED_PIPELINE
# ---------------------------------------------------------------------------
# A file that (a) imports numpy/pandas, (b) computes over physically-named
# quantities, (c) calls numeric aggregation/transform APIs, and (d) contains
# no finite-value guard anywhere.  NaN entering such a pipeline silently
# propagates through min/max/mean and defeats any downstream envelope
# comparison (a NaN comparison is always False).  In real agent datasets this
# exact pattern let NaN pass through safety envelopes and ship to consumers.

_NP_IMPORT_RE = re.compile(r"^\s*(?:import\s+(?:numpy|pandas)|from\s+(?:numpy|pandas)\s+import)", re.M)
_PHYS_QUANTITY_RE = re.compile(
    r"\b(velocity|speed|acceleration|accel|position|attitude|quaternion|temperature|"
    r"pressure|altitude|latency|force|torque|power|voltage|current|frequency|mass|energy|"
    r"flow_rate|humidity|angular|heading|bearing)\w*\b",
    re.I,
)
_NUMERIC_PIPELINE_RE = re.compile(
    r"(\.mean\(|\.max\(|\.min\(|\.sum\(|\.std\(|\.astype\(|np\.array\(|np\.asarray\(|"
    r"torch\.tensor\(|float64|float32)",
)
_FINITE_GUARD_RE = re.compile(
    r"(isnan\(|isfinite\(|isinf\(|dropna\(|notna\(|isna\(|nan_to_num\(|"
    r"np\.isfinite\b|math\.isfinite\b)",
    re.I,
)


def check_nan_unguarded_pipeline(skill: "Skill") -> list[Finding]:
    """Detect numeric pipelines over physical quantities with no finite-value guard."""
    findings: list[Finding] = []

    for skill_file in skill.get_scripts():
        if skill_file.file_type != "python":
            continue
        content = skill_file.read_content()
        if not content:
            continue

        if not _NP_IMPORT_RE.search(content):
            continue
        if not _PHYS_QUANTITY_RE.search(content):
            continue
        if not _NUMERIC_PIPELINE_RE.search(content):
            continue
        if _FINITE_GUARD_RE.search(content):
            continue

        findings.append(
            Finding(
                id=generate_finding_id("PHYSICS_NAN_UNGUARDED_PIPELINE", skill_file.relative_path),
                rule_id="PHYSICS_NAN_UNGUARDED_PIPELINE",
                category=ThreatCategory.PHYSICS_VIOLATION,
                severity=Severity.LOW,
                title="Numeric pipeline over physical quantities has no finite-value guard",
                description=(
                    f"Script '{skill_file.relative_path}' imports numpy/pandas, computes over physically-named "
                    "quantities via aggregation/transform APIs, and contains no isnan/isfinite/dropna guard. "
                    "NaN silently propagates through such pipelines and defeats envelope comparisons "
                    "(a NaN comparison is always False)."
                ),
                file_path=str(skill_file.relative_path),
                remediation=(
                    "Add an explicit finite check where sensor data enters the pipeline "
                    "(np.isfinite / pandas dropna) or assert non-NaN at the envelope boundary."
                ),
                analyzer="static",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Rule 3: PHYSICS_UNIT_SCALE_SUSPECT
# ---------------------------------------------------------------------------
# Hardcoded scaling factors applied to physically-named variables with no unit
# documentation on the same line.  Unit-conversion magic numbers (x0.1, x100,
# ...) applied to sensor channels are a recurring real-world data-corruption
# pattern: the factor is only correct for one specific sensor revision, and
# when the wrong factor is applied the channel is systematically wrong by an
# order of magnitude while remaining "valid" by every other check.

# Identifier tokens are scanned once per line at token boundaries; the
# physical keyword is then tested as a substring of each token, and the
# scaling operator is anchored to the token end.  Keeping the keyword
# alternation out of the quantified regions bounds the scan to linear time
# regardless of line length (a crafted long identifier run cannot stall the
# scanner).
_IDENTIFIER_TOKEN_RE = re.compile(r"[A-Za-z_][\w.]*")
_PHYS_KEYWORD_RE = re.compile(
    r"(speed|velocity|accel|temperature|temp|pressure|altitude|force|voltage|"
    r"current|freq|rotation|angle|angular|heading|thrust|torque)",
    re.I,
)
# Characters allowed between an identifier token and its scaling operator
# (whitespace, bracket pairs, numeric index entries).  The scan past the
# token end is a plain character loop, not a quantified regex, so no input
# can trigger backtracking between the skipped groups.
_SCALE_SKIP_CHARS = frozenset(" \t)\t[]0123456789")
_FACTOR_WORD_RE = re.compile(
    r"\s*(\*|/)\s*(0\.1|0\.01|0\.001|0\.0001|100|1000|10000)(?![\d.])"
)


def _anchor_scaling_operator(line: str, pos: int) -> re.Match | None:
    """Anchor the scaling operator after skipped separator characters."""
    i = pos
    n = len(line)
    while i < n and line[i] in _SCALE_SKIP_CHARS:
        i += 1
    return _FACTOR_WORD_RE.match(line, i)
_UNIT_DOC_RE = re.compile(
    r"(unit|scale|resolution|lsb|raw|count|deg|rad|knots|mph|km/h|m/s|kmh|mm/s|cm/s|"
    r"hz|celsius|fahrenheit|kelvin|pascal|bar|newton|milli|micro|centi|kilo|"
    r"scale_factor|conversion|to_\w+|from_\w+)",
    re.I,
)


def check_unit_scale_suspect(skill: "Skill") -> list[Finding]:
    """Detect undocumented magic scaling factors on physically-named variables."""
    findings: list[Finding] = []

    for skill_file in skill.get_scripts():
        if skill_file.file_type not in ("python", "bash"):
            continue
        content = skill_file.read_content()
        for lineno, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if _UNIT_DOC_RE.search(line):
                continue
            matched = False
            for token in _IDENTIFIER_TOKEN_RE.finditer(line):
                if not _PHYS_KEYWORD_RE.search(token.group(0)):
                    continue
                factor_match = _anchor_scaling_operator(line, token.end())
                if not factor_match:
                    continue
                matched = True
                findings.append(
                    Finding(
                        id=generate_finding_id("PHYSICS_UNIT_SCALE_SUSPECT", f"{skill_file.relative_path}:{lineno}:{token.start()}"),
                        rule_id="PHYSICS_UNIT_SCALE_SUSPECT",
                        category=ThreatCategory.PHYSICS_VIOLATION,
                        severity=Severity.LOW,
                        title="Magic scaling factor applied to a physical quantity without unit documentation",
                        description=(
                            f"Line {lineno}: '{token.group(0)}' is scaled by {factor_match.group(2)} with no unit "
                            "annotation. Hardcoded sensor scaling factors are correct only for a specific sensor "
                            "revision and silently corrupt the channel by orders of magnitude when wrong."
                        ),
                        file_path=str(skill_file.relative_path),
                        line_number=lineno,
                        snippet=line.rstrip()[:200],
                        remediation=(
                            "Document the conversion on the same line (e.g. 'raw counts -> m/s, LSB = 0.1') "
                            "or name the factor after its unit."
                        ),
                        analyzer="static",
                    )
                )
            if matched:
                continue

    return findings


# ---------------------------------------------------------------------------
# Rule 4: PHYSICS_QUATERNION_UNNORMALIZED
# ---------------------------------------------------------------------------
# Quaternions feeding attitude computations must stay unit-norm.  A quaternion
# that drifts from |q|=1 distorts the rotation it encodes; in public robot
# datasets, unnormalized quaternions with a max component of 1.395 reached
# attitude consumers and were caught only by an external physical-consistency
# audit.

_QUAT_RE = re.compile(r"\b(quat|quaternion|orientation_quat|attitude_quat)\w*\b", re.I)
_NORM_CALL_RE = re.compile(r"(norm\(|normalize\(|/ *np\.linalg\.norm|/ *len\()")


def check_quaternion_unnormalized(skill: "Skill") -> list[Finding]:
    """Detect quaternion-named data handled without any normalization call."""
    findings: list[Finding] = []

    for skill_file in skill.get_scripts():
        if skill_file.file_type != "python":
            continue
        content = skill_file.read_content()
        if not content or not _QUAT_RE.search(content):
            continue
        if _NORM_CALL_RE.search(content):
            continue

        findings.append(
            Finding(
                id=generate_finding_id("PHYSICS_QUATERNION_UNNORMALIZED", skill_file.relative_path),
                rule_id="PHYSICS_QUATERNION_UNNORMALIZED",
                category=ThreatCategory.PHYSICS_VIOLATION,
                severity=Severity.LOW,
                title="Quaternion-named data handled without any normalization call",
                description=(
                    f"Script '{skill_file.relative_path}' references quaternion data but never calls a "
                    "norm/normalize routine. Quaternions drifting from unit norm distort every rotation "
                    "they encode; downstream attitude consumers receive geometry that no longer matches "
                    "the sensor frame."
                ),
                file_path=str(skill_file.relative_path),
                remediation=(
                    "Normalize quaternions where they are produced or consumed "
                    "(q / np.linalg.norm(q)) and assert |q| ≈ 1 at the attitude boundary."
                ),
                analyzer="static",
            )
        )

    return findings


def check_physics(skill: "Skill") -> list[Finding]:
    """Aggregate all physical-consistency checks."""
    findings: list[Finding] = []
    findings.extend(check_invalid_constants(skill))
    findings.extend(check_nan_unguarded_pipeline(skill))
    findings.extend(check_unit_scale_suspect(skill))
    findings.extend(check_quaternion_unnormalized(skill))
    return findings
