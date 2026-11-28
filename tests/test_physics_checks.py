# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Tests for physical-consistency checks (core python rules)."""

from __future__ import annotations

import pytest

from skill_scanner.core.analyzer_factory import build_core_analyzers
from skill_scanner.core.models import Skill
from skill_scanner.core.scan_policy import ScanPolicy
from skill_scanner.data.packs.core.python.physics_checks import check_physics


def _rule_ids(skill: Skill) -> set[str]:
    return {f.rule_id for f in check_physics(skill)}


def _static_findings(make_skill, files: dict[str, str], disabled_rules: set[str] | None = None):
    policy = ScanPolicy.default()
    if disabled_rules:
        policy.disabled_rules.update(disabled_rules)
    skill = make_skill(files)
    analyzers = build_core_analyzers(policy)
    findings = []
    for a in analyzers:
        findings.extend(a.analyze(skill))
    return findings


class TestPhysicsInvalidConstant:
    def test_cgs_speed_of_light_fires(self, make_skill):
        files = {"analyze.py": "speed_of_light = 3e10\n"}
        assert "PHYSICS_INVALID_CONSTANT" in _rule_ids(make_skill(files))

    def test_gravity_10x_fires(self, make_skill):
        files = {"analyze.py": "gravitational_acceleration = 98.0\n"}
        assert "PHYSICS_INVALID_CONSTANT" in _rule_ids(make_skill(files))

    def test_correct_si_values_are_silent(self, make_skill):
        files = {"analyze.py": "speed_of_light = 2.998e8\ngravitational_acceleration = 9.81\n"}
        assert "PHYSICS_INVALID_CONSTANT" not in _rule_ids(make_skill(files))

    def test_unrelated_variable_is_silent(self, make_skill):
        files = {"analyze.py": "count = 3e10\n"}
        assert "PHYSICS_INVALID_CONSTANT" not in _rule_ids(make_skill(files))

    def test_commented_assignment_is_silent(self, make_skill):
        files = {"analyze.py": "# speed_of_light = 3e10\n"}
        assert "PHYSICS_INVALID_CONSTANT" not in _rule_ids(make_skill(files))

    def test_name_in_trailing_comment_is_silent(self, make_skill):
        files = {"analyze.py": "count = 3e10  # speed_of_light\n"}
        assert "PHYSICS_INVALID_CONSTANT" not in _rule_ids(make_skill(files))


class TestPhysicsNanUnguardedPipeline:
    def test_unguarded_pipeline_fires(self, make_skill):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "speed = np.array([1.0, 2.0, 3.0], dtype=float64)\n"
                "print(speed.max())\n"
            )
        }
        assert "PHYSICS_NAN_UNGUARDED_PIPELINE" in _rule_ids(make_skill(files))

    def test_guarded_pipeline_is_silent(self, make_skill):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "speed = np.array([1.0, 2.0, 3.0], dtype=float64)\n"
                "speed = speed[np.isfinite(speed)]\n"
                "print(speed.max())\n"
            )
        }
        assert "PHYSICS_NAN_UNGUARDED_PIPELINE" not in _rule_ids(make_skill(files))

    def test_non_guard_finite_identifier_does_not_suppress(self, make_skill):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "speed = np.array([1.0, 2.0], dtype=float64)\n"
                "infinite_count = 0\n"
                "print(speed.max())\n"
            )
        }
        assert "PHYSICS_NAN_UNGUARDED_PIPELINE" in _rule_ids(make_skill(files))

    def test_no_physical_quantities_is_silent(self, make_skill):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "x = np.array([1.0, 2.0])\n"
                "print(x.max())\n"
            )
        }
        assert "PHYSICS_NAN_UNGUARDED_PIPELINE" not in _rule_ids(make_skill(files))


class TestPhysicsUnitScaleSuspect:
    def test_magic_scale_fires(self, make_skill):
        files = {"run.py": "speed = speed * 0.1\n"}
        assert "PHYSICS_UNIT_SCALE_SUSPECT" in _rule_ids(make_skill(files))

    def test_documented_scale_is_silent(self, make_skill):
        files = {"run.py": "speed = speed * 0.1  # raw counts -> m/s, LSB = 0.1\n"}
        assert "PHYSICS_UNIT_SCALE_SUSPECT" not in _rule_ids(make_skill(files))

    def test_non_physical_variable_is_silent(self, make_skill):
        files = {"run.py": "retries = retries * 100\n"}
        assert "PHYSICS_UNIT_SCALE_SUSPECT" not in _rule_ids(make_skill(files))

    def test_partial_literal_does_not_match(self, make_skill):
        files = {"run.py": "speed = speed * 100.5\nspeed2 = speed * 0.125\n"}
        assert "PHYSICS_UNIT_SCALE_SUSPECT" not in _rule_ids(make_skill(files))

    def test_exact_factors_still_fire(self, make_skill):
        files = {"run.py": "speed = speed * 100\nspeed2 = speed * 0.1\n"}
        got = _rule_ids(make_skill(files))
        assert got == {"PHYSICS_UNIT_SCALE_SUSPECT"}

    def test_bracketed_and_indexed_targets_still_fire(self, make_skill):
        files = {"run.py": "x = (speed) * 0.1\ny = temp[0] * 100\nz = temp[0][1] * 0.01\n"}
        got = _rule_ids(make_skill(files))
        assert got == {"PHYSICS_UNIT_SCALE_SUSPECT"}

    def test_long_identifier_run_completes_quickly(self, make_skill):
        import time

        files = {"run.py": "speed" * 500 + " = 1\n"}
        start = time.monotonic()
        findings = [f for f in check_physics(make_skill(files)) if f.rule_id == "PHYSICS_UNIT_SCALE_SUSPECT"]
        elapsed = time.monotonic() - start
        assert not findings
        assert elapsed < 1.0, f"scan took {elapsed:.3f}s on a long identifier run"

    def test_long_digit_index_run_completes_quickly(self, make_skill):
        import time

        files = {"run.py": "speed[" + "9" * 2500 + "]\n"}
        start = time.monotonic()
        findings = [f for f in check_physics(make_skill(files)) if f.rule_id == "PHYSICS_UNIT_SCALE_SUSPECT"]
        elapsed = time.monotonic() - start
        assert not findings
        assert elapsed < 1.0, f"scan took {elapsed:.3f}s on a long digit index run"


class TestPhysicsFilePath:
    def test_finding_points_to_script_relative_path(self, make_skill):
        files = {"scripts/analyze.py": "speed_of_light = 3e10\n"}
        findings = [f for f in check_physics(make_skill(files)) if f.rule_id == "PHYSICS_INVALID_CONSTANT"]
        assert findings
        assert findings[0].file_path == "scripts/analyze.py"


class TestPhysicsQuaternionUnnormalized:
    def test_unnormalized_quaternion_fires(self, make_skill):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "quat = np.array([1.0, 0.5, 0.3, 0.2])\n"
                "print(quat)\n"
            )
        }
        assert "PHYSICS_QUATERNION_UNNORMALIZED" in _rule_ids(make_skill(files))

    def test_normalized_quaternion_is_silent(self, make_skill):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "quat = np.array([1.0, 0.5, 0.3, 0.2])\n"
                "quat = quat / np.linalg.norm(quat)\n"
            )
        }
        assert "PHYSICS_QUATERNION_UNNORMALIZED" not in _rule_ids(make_skill(files))


class TestPhysicsAggregate:
    def test_one_file_can_fire_all_four_rules(self, make_skill):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "speed_of_light = 3e10\n"
                "speed = speed * 0.1\n"
                "quat = np.array([1.0, 2.0, 3.0, 4.0])\n"
                "print(quat.mean())\n"
            )
        }
        got = _rule_ids(make_skill(files))
        assert {
            "PHYSICS_INVALID_CONSTANT",
            "PHYSICS_NAN_UNGUARDED_PIPELINE",
            "PHYSICS_UNIT_SCALE_SUSPECT",
            "PHYSICS_QUATERNION_UNNORMALIZED",
        } <= got

    def test_clean_skill_is_silent(self, make_skill):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "speed = np.array([1.0, 2.0, 3.0])\n"
                "speed = speed[np.isfinite(speed)] / 100  # mm/s -> m/s\n"
                "quat = np.array([1.0, 0.0, 0.0, 0.0])\n"
                "quat = quat / np.linalg.norm(quat)\n"
                "print(speed.mean(), quat)\n"
            )
        }
        got = _rule_ids(make_skill(files))
        assert not {
            "PHYSICS_INVALID_CONSTANT",
            "PHYSICS_NAN_UNGUARDED_PIPELINE",
            "PHYSICS_UNIT_SCALE_SUSPECT",
            "PHYSICS_QUATERNION_UNNORMALIZED",
        } & got


class TestPhysicsDisabledRule:
    @pytest.mark.parametrize(
        "rule_id",
        [
            "PHYSICS_INVALID_CONSTANT",
            "PHYSICS_NAN_UNGUARDED_PIPELINE",
            "PHYSICS_UNIT_SCALE_SUSPECT",
            "PHYSICS_QUATERNION_UNNORMALIZED",
        ],
    )
    def test_disabled_rule_does_not_fire(self, make_skill, rule_id):
        files = {
            "analyze.py": (
                "import numpy as np\n"
                "speed_of_light = 3e10\n"
                "speed = speed * 0.1\n"
                "quat = np.array([1.0, 2.0, 3.0, 4.0])\n"
                "print(quat.mean())\n"
            )
        }
        findings = _static_findings(make_skill, files, disabled_rules={rule_id})
        assert rule_id not in {f.rule_id for f in findings}
