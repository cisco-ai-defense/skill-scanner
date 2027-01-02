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

"""Assemble one exact-revision public detection-release evidence artifact."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

# Permit direct execution from the repository checkout.
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from evals.runners.benchmark_comparison import (  # noqa: E402
    NORMALIZED_LOSS_COUNTERFACTUALS_FIELD,
    BenchmarkComparisonError,
    build_pre_compaction_normalized_loss_counterfactuals,
    compare_repeated_benchmark_reports,
)
from evals.runners.public_dataset_benchmark import compact_release_report  # noqa: E402
from evals.runners.release_gate import (  # noqa: E402
    REQUIRED_REPEATED_RUNS,
    ReleaseGateError,
    _current_bundled_cel_generation,
    _read_json,
    _reject_duplicate_keys,
    _reject_nonfinite_number,
    _validate_attested_rule_fixtures,
    _validate_controlled_generation,
    _validate_golden_corpus,
    _validate_report,
    stable_release_output_sha256,
)
from skill_scanner.core.cel.models import CelMode  # noqa: E402

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_COMPACT_V3_MARKER = {
    "format": "compact-v3",
    "full_sample_outcomes_domain": "skill-scanner-release-sample-outcomes-v1",
    "cel_decision_identity": "track.cel.per_rule",
}
_MAX_RAW_REPORT_JSON_BYTES = 128 * 1024 * 1024


class EvidenceProductionError(ValueError):
    """Raised when scan outputs cannot form trusted release evidence."""


def active_release_mode() -> tuple[CelMode, tuple[str, ...]]:
    """Use enforce only when at least one bundled CEL rule is promoted."""

    generation = _current_bundled_cel_generation()
    enforced = tuple(sorted(rule_id for rule_id, rollout in generation["rollouts"].items() if rollout == "enforce"))
    return (CelMode.ENFORCE if enforced else CelMode.SHADOW), enforced


def _write_json_new(path: Path, value: Mapping[str, Any]) -> None:
    # Release evidence is content-addressed and machine-consumed.  Canonical
    # separators avoid making bounded artifacts larger solely because the same
    # indentation is repeated across thousands of sample decision references.
    payload = (json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())


def _is_compact_v3(report: Mapping[str, Any]) -> bool:
    return report.get("release_evidence") == _COMPACT_V3_MARKER


def _read_raw_report(path: Path, *, label: str) -> Mapping[str, Any]:
    """Read one regular JSON report, permitting full pre-compaction inputs."""

    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ReleaseGateError(f"cannot open {label}: {path}: {exc}") from exc
    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ReleaseGateError(f"{label} must be a regular file: {path}")
        if file_stat.st_size > _MAX_RAW_REPORT_JSON_BYTES:
            raise ReleaseGateError(f"{label} exceeds the {_MAX_RAW_REPORT_JSON_BYTES}-byte raw report limit")
        with os.fdopen(descriptor, encoding="utf-8") as handle:
            descriptor = -1
            try:
                value = json.load(
                    handle,
                    object_pairs_hook=_reject_duplicate_keys,
                    parse_constant=_reject_nonfinite_number,
                )
            except (json.JSONDecodeError, UnicodeError, RecursionError) as exc:
                raise ReleaseGateError(f"{label} is not valid bounded UTF-8 JSON: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if not isinstance(value, Mapping):
        raise ReleaseGateError(f"{label} JSON root must be an object")
    return value


def compact_with_normalized_loss(
    baseline_raw: Mapping[str, Any],
    candidate_raw: Mapping[str, Any],
    *,
    promoted_rule_ids: Sequence[str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compute pre-compaction exact counterfactuals and compact to compact-v3."""

    counterfactuals: dict[str, dict[str, Any]] = {}
    if promoted_rule_ids and not _is_compact_v3(baseline_raw) and not _is_compact_v3(candidate_raw):
        counterfactuals = build_pre_compaction_normalized_loss_counterfactuals(
            baseline_raw,
            candidate_raw,
            promoted_rule_ids=promoted_rule_ids,
        )
    baseline_compact = (
        dict(baseline_raw) if _is_compact_v3(baseline_raw) else compact_release_report(baseline_raw)
    )
    candidate_compact = (
        dict(candidate_raw) if _is_compact_v3(candidate_raw) else compact_release_report(candidate_raw)
    )
    if counterfactuals:
        candidate_compact[NORMALIZED_LOSS_COUNTERFACTUALS_FIELD] = counterfactuals
    return baseline_compact, candidate_compact


def _load_report(path: Path, *, label: str) -> Mapping[str, Any]:
    value = _read_json(path, label=label)
    return _validate_report(value, location=label)


def _timestamp(path: Path, previous: datetime | None) -> datetime:
    value = datetime.fromtimestamp(path.stat(follow_symlinks=False).st_mtime, tz=UTC)
    if previous is not None and value <= previous:
        value = previous + timedelta(microseconds=1)
    return value


def assemble_release_evidence(
    *,
    baseline_path: Path,
    candidate_paths: Sequence[Path],
    golden_path: Path,
    output_dir: Path,
    source_revision: str,
    workflow_run_id: str,
    workflow_run_attempt: str,
    repository: str,
    artifact_name: str,
    attested_rule_fixtures: Path | None = None,
) -> Mapping[str, Any]:
    """Validate and assemble OFF + exactly five active release-profile runs."""

    if _SHA_RE.fullmatch(source_revision) is None:
        raise EvidenceProductionError("source_revision must be a full lowercase Git commit SHA")
    if len(candidate_paths) != REQUIRED_REPEATED_RUNS:
        raise EvidenceProductionError(f"exactly {REQUIRED_REPEATED_RUNS} active candidate reports are required")
    if not workflow_run_id or not workflow_run_attempt or not repository or not artifact_name:
        raise EvidenceProductionError("workflow run identity and artifact name are required")

    mode, enforced_rule_ids = active_release_mode()
    raw_baseline = _read_raw_report(Path(baseline_path), label="producer.baseline")
    raw_candidates = [
        _read_raw_report(Path(path), label=f"producer.candidate[{index}]")
        for index, path in enumerate(candidate_paths)
    ]
    baseline_compact = (
        raw_baseline if _is_compact_v3(raw_baseline) else compact_release_report(raw_baseline)
    )
    compacted_candidates: list[Mapping[str, Any]] = []
    for raw_candidate in raw_candidates:
        if _is_compact_v3(raw_candidate):
            compacted_candidates.append(raw_candidate)
        else:
            _, compacted_candidate = compact_with_normalized_loss(
                raw_baseline,
                raw_candidate,
                promoted_rule_ids=enforced_rule_ids,
            )
            compacted_candidates.append(compacted_candidate)

    baseline = _validate_report(baseline_compact, location="producer.baseline")
    candidates = [
        _validate_report(candidate_doc, location=f"producer.candidate[{index}]")
        for index, candidate_doc in enumerate(compacted_candidates)
    ]
    if baseline["status"] != "passed" or baseline["errors"] or baseline["cel_mode"] != CelMode.OFF.value:
        raise EvidenceProductionError("baseline must be a clean release-profile cel_mode=off report")
    if baseline["profile"] != "release":
        raise EvidenceProductionError("baseline must use the release profile")

    for index, candidate in enumerate(candidates):
        if candidate["status"] != "passed" or candidate["errors"]:
            raise EvidenceProductionError(f"candidate[{index}] is not a clean completed report")
        if candidate["profile"] != "release" or candidate["cel_mode"] != mode.value:
            raise EvidenceProductionError(f"candidate[{index}] did not use active release mode {mode.value!r}")
        if candidate["producer"]["source_revision"] != source_revision:
            raise EvidenceProductionError(f"candidate[{index}] is not bound to source_revision")
    if baseline["producer"]["source_revision"] != source_revision:
        raise EvidenceProductionError("baseline is not bound to source_revision")

    first_generation, baseline_generation = _validate_controlled_generation(
        candidates[0],
        baseline,
        location="producer",
    )
    first_identity = dict(candidates[0]["evidence_identity"])
    first_producer = dict(candidates[0]["producer"])
    output_digest = stable_release_output_sha256(candidates[0])
    for index, candidate in enumerate(candidates[1:], start=1):
        generation, compared_baseline = _validate_controlled_generation(
            candidate,
            baseline,
            location=f"producer[{index}]",
        )
        if generation != first_generation or compared_baseline != baseline_generation:
            raise EvidenceProductionError(f"candidate[{index}] changes the controlled evidence generation")
        if candidate["evidence_identity"] != first_identity or candidate["producer"] != first_producer:
            raise EvidenceProductionError(f"candidate[{index}] changes evidence or producer identity")
        if stable_release_output_sha256(candidate) != output_digest:
            raise EvidenceProductionError(f"candidate[{index}] changes normalized detection output")

    golden = _validate_golden_corpus(
        _read_json(Path(golden_path), label="producer exact-golden evidence"),
        location="producer.golden-corpus.json",
    )
    rule_fixture_document: Mapping[str, Any] | None = None
    comparison_fixture_rules: Mapping[str, Any] | None = None
    if enforced_rule_ids:
        if attested_rule_fixtures is None:
            raise EvidenceProductionError(
                "enforced bundled rules require committed attested rule-fixture-evidence.json"
            )
        rule_fixture_document = _read_json(attested_rule_fixtures, label="attested rule fixture evidence")
        comparison_fixture_rules = _validate_attested_rule_fixtures(
            rule_fixture_document,
            enforced_rule_ids=set(enforced_rule_ids),
            rules_sha256=first_generation["rules_sha256"],
            expression_set_hash=first_generation["expression_set_hash"],
            golden_manifest_sha256=golden["manifest_sha256"],
        )

    comparison = compare_repeated_benchmark_reports(
        baseline,
        candidates,
        rule_fixture_evidence=comparison_fixture_rules,
        promoted_rule_ids=enforced_rule_ids,
        require_rule_promotion_evidence=bool(enforced_rule_ids),
    )
    if enforced_rule_ids and comparison["status"] != "passed":
        raise EvidenceProductionError("enforced rules do not have passing five-run promotion evidence")

    output_dir = Path(output_dir)
    if output_dir.exists() or output_dir.is_symlink():
        raise EvidenceProductionError("output_dir must be a new non-symlink path")
    if not output_dir.parent.is_dir() or output_dir.parent.is_symlink():
        raise EvidenceProductionError("output_dir parent must be an existing non-symlink directory")
    output_dir = output_dir.parent.resolve(strict=True) / output_dir.name
    output_dir.mkdir(mode=0o700)
    try:
        _write_json_new(output_dir / "baseline.json", baseline)
        _write_json_new(output_dir / "candidate.json", candidates[0])
        _write_json_new(output_dir / "golden-corpus.json", golden)

        runs: list[dict[str, Any]] = []
        previous: datetime | None = None
        for index, (path, candidate) in enumerate(zip(candidate_paths, candidates, strict=True), start=1):
            completed = _timestamp(Path(path), previous)
            previous = completed
            runs.append(
                {
                    "run_id": f"{workflow_run_id}.{workflow_run_attempt}.{index}",
                    "completed_at": completed.isoformat().replace("+00:00", "Z"),
                    "status": candidate["status"],
                    "evidence_identity": dict(candidate["evidence_identity"]),
                    "golden_manifest_sha256": golden["manifest_sha256"],
                    "output_sha256": stable_release_output_sha256(candidate),
                }
            )
        _write_json_new(output_dir / "repeated-runs.json", {"schema_version": 1, "runs": runs})
        _write_json_new(output_dir / "repeated-comparison.json", comparison)

        if rule_fixture_document is not None:
            _write_json_new(output_dir / "rule-fixture-evidence.json", rule_fixture_document)
        promotion = {
            "schema_version": 1,
            "active_mode": mode.value,
            "active_runs": REQUIRED_REPEATED_RUNS,
            "enforced_rule_ids": list(enforced_rule_ids),
            "rule_fixture_attestation_required": bool(enforced_rule_ids),
            "rule_fixture_attestation_present": rule_fixture_document is not None,
            "repeated_comparison_status": comparison["status"],
        }
        _write_json_new(output_dir / "promotion-status.json", promotion)
        provenance = {
            "schema_version": 1,
            "status": "release_evidence",
            "shipping": True,
            "analyzer_profile": "static-core-no-llm-no-osv",
            "network_policy": "os-egress-denied-ipv4-ipv6",
            "credentials_present": False,
            "artifact_name": artifact_name,
            "repository": repository,
            "source_revision": source_revision,
            "workflow_run_id": workflow_run_id,
            "workflow_run_attempt": workflow_run_attempt,
            "dataset_id": candidates[0]["dataset"]["id"],
            "dataset_revision": candidates[0]["dataset"]["revision"],
            "source_artifact_manifest_sha256": candidates[0]["dataset"]["source_artifact_manifest_sha256"],
            "snapshot_sha256": candidates[0]["evidence_identity"]["snapshot_sha256"],
            "build_sha256": candidates[0]["producer"]["build_sha256"],
            "rules_sha256": candidates[0]["producer"]["rules_sha256"],
            "expression_set_hash": candidates[0]["evidence_identity"]["expression_set_hash"],
            "cel_mode": mode.value,
            "normalized_output_sha256": output_digest,
            "golden_manifest_sha256": golden["manifest_sha256"],
        }
        _write_json_new(output_dir / "evidence-provenance.json", provenance)
    except BaseException:
        shutil.rmtree(output_dir)
        raise
    return provenance


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Assemble exact-SHA detection release evidence")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("active-mode", help="print shadow or enforce for the bundled generation")
    assemble = subparsers.add_parser("assemble", help="validate and assemble one release artifact")
    assemble.add_argument("--baseline", type=Path, required=True)
    assemble.add_argument("--candidate", type=Path, action="append", required=True)
    assemble.add_argument("--golden", type=Path, required=True)
    assemble.add_argument("--output-dir", type=Path, required=True)
    assemble.add_argument("--source-revision", required=True)
    assemble.add_argument("--workflow-run-id", required=True)
    assemble.add_argument("--workflow-run-attempt", required=True)
    assemble.add_argument("--repository", required=True)
    assemble.add_argument("--artifact-name", required=True)
    assemble.add_argument("--attested-rule-fixtures", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "active-mode":
            print(active_release_mode()[0].value)
            return 0
        provenance = assemble_release_evidence(
            baseline_path=args.baseline,
            candidate_paths=args.candidate,
            golden_path=args.golden,
            output_dir=args.output_dir,
            source_revision=args.source_revision,
            workflow_run_id=args.workflow_run_id,
            workflow_run_attempt=args.workflow_run_attempt,
            repository=args.repository,
            artifact_name=args.artifact_name,
            attested_rule_fixtures=args.attested_rule_fixtures,
        )
    except (BenchmarkComparisonError, EvidenceProductionError, ReleaseGateError, OSError) as exc:
        print(f"release evidence production failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(provenance, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
