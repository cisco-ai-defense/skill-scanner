# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Hatch build hook that gives every wheel exactly one native CEL helper."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

# Hatch imports this file in an isolated environment without adding the
# project root to sys.path. Load only our checked-in build support module by
# absolute path; it is not a third-party build dependency.
_PROJECT_ROOT = Path(__file__).resolve().parent
_SUPPORT_PATH = _PROJECT_ROOT / "scripts" / "cel_go_packaging.py"
_SPEC = importlib.util.spec_from_file_location("_skill_scanner_cel_go_packaging", _SUPPORT_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError(f"could not load CEL packaging support from {_SUPPORT_PATH}")
_PACKAGING = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _PACKAGING
_SPEC.loader.exec_module(_PACKAGING)

build_helper = _PACKAGING.build_helper
copy_prebuilt_bundle = _PACKAGING.copy_prebuilt_bundle
resolve_target = _PACKAGING.resolve_target
require_helper_version = _PACKAGING.require_helper_version
verify_wheel = _PACKAGING.verify_wheel
verify_bundle_integrity = _PACKAGING.verify_bundle_integrity
write_manifest = _PACKAGING.write_manifest

_SOURCE_HASH_FILENAME = ".cel-go-source-sha256"


def _cel_go_source_fingerprint(root: Path) -> tuple[str, int]:
    """Compute a deterministic content hash and latest mtime across Go CEL sources."""
    runtime_dir = root / "tools" / "cel_runtime"
    candidates: list[Path] = []
    for pattern in ("*.go", "go.mod", "go.sum"):
        candidates.extend(runtime_dir.glob(pattern))
    source_files = sorted(
        {path.resolve(): path for path in candidates if path.is_file()}.values(),
        key=lambda path: path.name,
    )
    digest = hashlib.sha256()
    latest_mtime_ns = 0
    for path in source_files:
        stat_result = path.stat()
        if stat_result.st_mtime_ns > latest_mtime_ns:
            latest_mtime_ns = stat_result.st_mtime_ns
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest(), latest_mtime_ns


def _editable_helper_is_fresh(
    binary: Path,
    stamp_path: Path,
    source_hash: str,
    latest_source_mtime_ns: int,
) -> bool:
    """Return True only when the editable helper matches current Go sources."""
    if binary.stat().st_mtime_ns < latest_source_mtime_ns:
        return False
    if stamp_path.is_file():
        try:
            return stamp_path.read_text(encoding="utf-8").strip() == source_hash
        except OSError:
            return False
    return True


class CelGoBuildHook(BuildHookInterface):
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel":
            return
        target = resolve_target()
        editable = version == "editable"
        package_version = "source-tree" if editable else str(self.metadata.version)
        root_path = Path(self.root)
        if editable:
            work_dir: Path | None = None
            bundle_dir = root_path / "skill_scanner" / "core" / "cel" / "_bin"
            bundle_dir.mkdir(parents=True, exist_ok=True)
        else:
            work_dir = Path(tempfile.mkdtemp(prefix=f"cel-go-{target.name}-", dir=self.directory))
            bundle_dir = work_dir / "bundle"
            bundle_dir.mkdir(parents=True)

        source_hash, latest_source_mtime_ns = _cel_go_source_fingerprint(root_path)
        stamp_path = bundle_dir / _SOURCE_HASH_FILENAME
        binary = bundle_dir / target.filename
        manifest_path = bundle_dir / "manifest.json"

        prebuilt = os.environ.get("SKILL_SCANNER_CEL_GO_PREBUILT_DIR")
        if prebuilt:
            manifest = copy_prebuilt_bundle(source_dir=Path(prebuilt), destination_dir=bundle_dir, target=target)
            require_helper_version(manifest, package_version, editable=editable)
        elif editable and binary.exists() and manifest_path.exists():
            if _editable_helper_is_fresh(binary, stamp_path, source_hash, latest_source_mtime_ns):
                manifest = verify_bundle_integrity(binary, manifest_path, target)
                if manifest["helper"]["helper_version"] != package_version:
                    raise RuntimeError(
                        "checked-in CEL helper is not a source-tree build; run "
                        "`uv run --no-sync python scripts/build_cel_helper.py --in-place "
                        "--helper-version source-tree` with Go 1.27.1+"
                    )
                if not stamp_path.is_file():
                    stamp_path.write_text(f"{source_hash}\n", encoding="utf-8")
            else:
                helper = build_helper(
                    root=root_path,
                    target=target,
                    output=binary,
                    helper_version=package_version,
                )
                write_manifest(manifest_path, helper)
                stamp_path.write_text(f"{source_hash}\n", encoding="utf-8")
                manifest = {"schema_version": 1, "helper": helper}
        elif editable and (binary.exists() or manifest_path.exists()):
            raise RuntimeError(
                "checked-in CEL helper bundle is incomplete; remove the partial bundle and run "
                "`uv run --no-sync python scripts/build_cel_helper.py --in-place "
                "--helper-version source-tree` with Go 1.27.1+"
            )
        else:
            helper = build_helper(
                root=root_path,
                target=target,
                output=binary,
                helper_version=package_version,
            )
            write_manifest(manifest_path, helper)
            if editable:
                stamp_path.write_text(f"{source_hash}\n", encoding="utf-8")
            manifest = {"schema_version": 1, "helper": helper}

        build_data["pure_python"] = False
        build_data["tag"] = target.wheel_tag
        build_data["force_include"][str(binary)] = f"skill_scanner/core/cel/_bin/{target.filename}"
        build_data["force_include"][str(manifest_path)] = "skill_scanner/core/cel/_bin/manifest.json"
        build_data["cel_go_target"] = target.name
        build_data["cel_go_manifest"] = manifest
        if work_dir is not None:
            build_data["cel_go_work_dir"] = str(work_dir)

    def finalize(self, version: str, build_data: dict[str, Any], artifact_path: str) -> None:
        if self.target_name != "wheel" or "cel_go_target" not in build_data:
            return
        if version == "editable":
            return
        target = resolve_target(str(build_data["cel_go_target"]))
        try:
            verify_wheel(Path(artifact_path), target)
        finally:
            work_dir = build_data.get("cel_go_work_dir")
            if isinstance(work_dir, str):
                shutil.rmtree(work_dir, ignore_errors=True)
