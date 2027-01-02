#!/usr/bin/env python3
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

"""
Pre-commit hook for scanning agent skills for security issues.

This hook scans staged skill directories for security vulnerabilities
and blocks commits that contain HIGH or CRITICAL severity findings.

Usage:
    1. Install as a pre-commit hook:
       skill-scanner-pre-commit --install

    2. Or add to .pre-commit-config.yaml:
       - repo: local
         hooks:
           - id: skill-scanner
             name: Skill Scanner
             entry: skill-scanner-pre-commit
             language: python
             pass_filenames: false
             always_run: true

Configuration:
    Create a .skill_scannerrc file in your repo root:

    {
        "severity_threshold": "high",  # block on: critical, high, medium, low
        "skills_path": ".claude/skills",
        "policy": "low-noise",
        "use_llm": true,               # run the LLM judge (recommended)
        "llm_model": "claude-sonnet-5-5",  # optional; falls back to SKILL_SCANNER_LLM_MODEL
        "llm_provider": "anthropic",   # optional; falls back to SKILL_SCANNER_LLM_PROVIDER
        "fail_fast": true
    }

    With ``use_llm`` set, the key comes from SKILL_SCANNER_LLM_API_KEY (or cloud
    credentials for Bedrock and Vertex). A judge that cannot be built blocks the
    commit with exit code 2 rather than falling back to the rules alone.
"""

import argparse
import contextvars
import json
import os
import subprocess
import sys
from pathlib import Path

from ..core.changed_skills import resolve_affected_skills

# Default configuration
DEFAULT_CONFIG = {
    "severity_threshold": "high",  # Block commits on HIGH or CRITICAL
    "skills_path": ".claude/skills",  # Default skills location
    "fail_fast": True,
    "use_behavioral": False,
    "use_trigger": True,
    "use_llm": False,
    "llm_model": None,  # falls back to SKILL_SCANNER_LLM_MODEL
    "llm_provider": None,  # falls back to SKILL_SCANNER_LLM_PROVIDER
}

# Exit code when the hook cannot run as configured (for example, ``use_llm`` with
# no usable model or key), matching the scanner CLI.
EXIT_CONFIGURATION_ERROR = 2

# Optional shared scanner bound by ``main()`` so multi-skill commits avoid
# rebuilding analyzers and CEL helpers for every skill while preserving the
# two-argument ``scan_skill(skill_dir, config)`` public/mockable signature.
_SHARED_SCANNER: contextvars.ContextVar[object | None] = contextvars.ContextVar(
    "_pre_commit_shared_scanner",
    default=None,
)


def _build_pre_commit_scanner(config: dict):
    """Build a reusable SkillScanner for a pre-commit run."""
    from ..core.analyzer_factory import build_analyzers
    from ..core.scan_policy import ScanPolicy
    from ..core.scanner import SkillScanner

    policy_value = config.get("policy")
    try:
        if policy_value and policy_value in ScanPolicy.preset_names():
            policy = ScanPolicy.from_preset(policy_value)
        elif policy_value:
            policy = ScanPolicy.from_yaml(policy_value)
        else:
            policy = ScanPolicy.default()
    except Exception as exc:
        raise PolicyConfigurationError(f"Error loading policy file: {exc}") from exc

    analyzers = build_analyzers(
        policy,
        use_behavioral=bool(config.get("use_behavioral")),
        use_trigger=bool(config.get("use_trigger")),
        use_llm=bool(config.get("use_llm")),
        llm_model=config.get("llm_model") or None,
        llm_provider=config.get("llm_provider") or None,
    )
    return SkillScanner(analyzers=analyzers, policy=policy)


class PolicyConfigurationError(Exception):
    """Raised when the configured scan policy cannot be loaded.

    The policy applies to every skill, so the hook stops with
    ``EXIT_CONFIGURATION_ERROR`` instead of reporting the error per skill and
    letting the commit through.
    """


# Severity levels (higher number = more severe)
SEVERITY_LEVELS = {
    "safe": 0,
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}


def load_config(repo_root: Path) -> dict:
    """
    Load configuration from .skill_scannerrc file.

    Args:
        repo_root: Repository root directory

    Returns:
        Configuration dictionary
    """
    config = DEFAULT_CONFIG.copy()

    config_paths = [
        repo_root / ".skill_scannerrc",
        repo_root / ".skill_scannerrc.json",
        repo_root / "skill_scanner.json",
    ]

    for config_path in config_paths:
        if config_path.exists():
            try:
                with open(config_path, encoding="utf-8") as f:
                    user_config = json.load(f)
                    config.update(user_config)
                    break
            except (OSError, json.JSONDecodeError) as e:
                print(f"Warning: Failed to load config from {config_path}: {e}", file=sys.stderr)

    return config


def get_staged_files() -> list[str]:
    """
    Get list of staged files from git.

    Returns:
        List of staged file paths relative to repo root
    """
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRTD"],
            capture_output=True,
            text=True,
            check=True,
        )
        return [path for path in result.stdout.split("\0") if path]
    except subprocess.CalledProcessError:
        return []


def get_ref_changed_files(from_ref: str, to_ref: str) -> list[str]:
    """Get changed paths between two revisions, including deleted files."""
    changed_files: list[str] = []
    comparison = f"{from_ref}...{to_ref}"
    for diff_filter in ("ACMRT", "D"):
        result = subprocess.run(
            ["git", "diff", f"--diff-filter={diff_filter}", "--name-only", "-z", comparison],
            capture_output=True,
            text=True,
            check=True,
        )
        changed_files.extend(path for path in result.stdout.split("\0") if path)

    return list(dict.fromkeys(changed_files))


def get_affected_skills(
    changed_files: list[str],
    skills_path: str,
    *,
    repo_root: str | Path | None = None,
    skill_file: str = "SKILL.md",
) -> set[Path]:
    """
    Identify skill directories affected by changed files.

    Walks up from each staged file to find the nearest parent containing a
    SKILL.md.  Also honours the configured ``skills_path`` prefix so that
    changes inside a known skills tree are always detected.

    Args:
        changed_files: File paths supplied by pre-commit or discovered from the index
        skills_path: Base path for skills
        repo_root: Optional repository boundary and base for relative paths
        skill_file: Metadata filename used to identify a skill root

    Returns:
        Set of affected skill directory paths
    """
    return resolve_affected_skills(
        changed_files,
        repo_root=repo_root,
        skill_roots=(skills_path,),
        skill_file=skill_file,
    )


def scan_skill(skill_dir: Path, config: dict) -> dict:
    """
    Scan a skill directory and return findings.

    Args:
        skill_dir: Path to skill directory
        config: Configuration dictionary

    Returns:
        Scan results as dictionary

    Raises:
        PolicyConfigurationError: If the configured policy cannot be loaded.
        AnalyzerConfigurationError: If a requested analyzer cannot be built.
    """
    from ..core.analyzer_factory import AnalyzerConfigurationError

    shared_scanner = _SHARED_SCANNER.get()
    if shared_scanner is not None:
        try:
            result = shared_scanner.scan_skill(skill_dir, lenient=bool(config.get("lenient")))  # type: ignore[attr-defined]
        except Exception as e:
            return {
                "skill_name": skill_dir.name,
                "skill_directory": str(skill_dir),
                "findings": [],
                "error": str(e),
            }
    else:
        try:
            scanner = _build_pre_commit_scanner(config)
        except (PolicyConfigurationError, AnalyzerConfigurationError):
            raise
        except Exception as e:
            return {
                "skill_name": skill_dir.name,
                "skill_directory": str(skill_dir),
                "findings": [],
                "error": str(e),
            }
        try:
            with scanner:
                result = scanner.scan_skill(skill_dir, lenient=bool(config.get("lenient")))
        except Exception as e:
            return {
                "skill_name": skill_dir.name,
                "skill_directory": str(skill_dir),
                "findings": [],
                "error": str(e),
            }

    # Count findings by severity
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in result.findings:
        sev = f.severity.value.lower() if hasattr(f.severity, "value") else str(f.severity).lower()
        if sev in counts:
            counts[sev] += 1

    return {
        "skill_name": result.skill_name,
        "skill_directory": result.skill_directory,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                "title": f.title,
                "description": f.description,
                "file_path": f.file_path,
                "line_number": f.line_number,
            }
            for f in result.findings
        ],
        "critical_count": counts["critical"],
        "high_count": counts["high"],
        "medium_count": counts["medium"],
        "low_count": counts["low"],
        "scan_complete": result.scan_complete,
        "analyzers_failed": result.failed_analyzers,
    }


_DEFAULT_SCAN_SKILL = scan_skill


def check_severity_threshold(result: dict, threshold: str) -> bool:
    """
    Check if scan result exceeds severity threshold.

    Args:
        result: Scan result dictionary
        threshold: Severity threshold string

    Returns:
        True if threshold is exceeded (should block commit)
    """
    threshold_level = SEVERITY_LEVELS.get(threshold.lower(), SEVERITY_LEVELS["high"])

    for finding in result.get("findings", []):
        finding_level = SEVERITY_LEVELS.get(finding["severity"].lower(), 0)
        if finding_level >= threshold_level:
            return True

    return False


def format_finding(finding: dict) -> str:
    """Format a finding for console output."""
    severity = finding["severity"].upper()
    title = finding["title"]
    location = finding.get("file_path", "")

    if finding.get("line_number"):
        location = f"{location}:{finding['line_number']}"

    return f"  [{severity}] {title}\n    Location: {location}"


def main(args: list[str] | None = None) -> int:
    """
    Main entry point for pre-commit hook.

    Args:
        args: Command line arguments (for testing)

    Returns:
        Exit code (0 = success, 1 = blocked)
    """
    parser = argparse.ArgumentParser(description="Pre-commit hook for scanning agent skills")
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low"],
        help="Override severity threshold from config",
    )
    parser.add_argument(
        "--skills-path",
        help="Override skills path from config",
    )
    parser.add_argument(
        "--scan-all",
        action="store_true",
        dest="scan_all",
        help="Scan all skills, not just staged ones",
    )
    parser.add_argument(
        "--install",
        action="store_true",
        help="Install the built-in pre-commit hook",
    )
    parser.add_argument(
        "--lenient",
        action="store_true",
        help="Tolerate malformed skills instead of failing",
    )
    parser.add_argument(
        "filenames",
        nargs="*",
        metavar="FILE",
        help="Changed files supplied by pre-commit (falls back to staged files when omitted)",
    )

    parsed_args = parser.parse_args(args)

    # Installation is explicit so a changed path named ``install`` remains a filename.
    if parsed_args.install:
        return install_hook()

    # Find repo root
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=True,
        )
        repo_root = Path(result.stdout.strip())
    except subprocess.CalledProcessError:
        print("Error: Not a git repository", file=sys.stderr)
        return 1

    # Load config
    config = load_config(repo_root)

    # Apply command line overrides
    if parsed_args.severity:
        config["severity_threshold"] = parsed_args.severity
    if parsed_args.skills_path:
        config["skills_path"] = parsed_args.skills_path
    if parsed_args.lenient:
        config["lenient"] = True

    # Get staged files and affected skills
    if parsed_args.scan_all:
        skills_dir = repo_root / config["skills_path"]
        if skills_dir.exists():
            affected_skills = {d for d in skills_dir.iterdir() if d.is_dir() and (d / "SKILL.md").exists()}
        else:
            affected_skills = set()
    else:
        changed_files = list(parsed_args.filenames)
        from_ref = os.environ.get("PRE_COMMIT_FROM_REF")
        to_ref = os.environ.get("PRE_COMMIT_TO_REF")
        if from_ref and to_ref:
            try:
                changed_files.extend(get_ref_changed_files(from_ref, to_ref))
            except subprocess.CalledProcessError as exc:
                detail = exc.stderr.strip() if exc.stderr else str(exc)
                print(f"Error: Failed to discover changed files: {detail}", file=sys.stderr)
                return 1
            changed_files = list(dict.fromkeys(changed_files))
        elif not changed_files:
            changed_files = get_staged_files()
        affected_skills = get_affected_skills(
            changed_files,
            config["skills_path"],
            repo_root=repo_root,
        )

    if not affected_skills:
        # No skills affected, allow commit
        return 0

    print(f"Scanning {len(affected_skills)} skill(s)...")

    from ..core.analyzer_factory import AnalyzerConfigurationError

    # Scan each affected skill (reusing a single scanner instance across all skills)
    blocked = False
    all_findings = []

    shared_scanner = None
    scanner_token = None
    if scan_skill is _DEFAULT_SCAN_SKILL and len(affected_skills) > 1:
        try:
            shared_scanner = _build_pre_commit_scanner(config)
            scanner_token = _SHARED_SCANNER.set(shared_scanner)
        except AnalyzerConfigurationError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        except PolicyConfigurationError as exc:
            print(exc, file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR

    try:
        for skill_dir in sorted(affected_skills):
            print(f"\n📦 {skill_dir.name}")

            try:
                scan_result: dict = scan_skill(skill_dir, config)
            except AnalyzerConfigurationError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return EXIT_CONFIGURATION_ERROR
            except PolicyConfigurationError as exc:
                print(exc, file=sys.stderr)
                return EXIT_CONFIGURATION_ERROR

            if scan_result.get("error"):
                # The skill was never scanned, so it cannot pass the threshold.
                print(f"  ⚠️  Error: {scan_result['error']}", file=sys.stderr)
                print("  🚫 Blocked (skill could not be scanned)")
                blocked = True
                if config.get("fail_fast"):
                    break
                continue

            findings = scan_result.get("findings", [])

            if not scan_result.get("scan_complete", True):
                # As in the CLI, an analyzer that failed cannot have cleared the skill.
                for entry in scan_result.get("analyzers_failed", []):
                    print(f"  ⚠️  {entry.get('analyzer')} failed: {entry.get('error')}", file=sys.stderr)
                print("  🚫 Blocked (scan incomplete)")
                blocked = True

            if not findings:
                if scan_result.get("scan_complete", True):
                    print("  ✅ No issues found")
                elif config.get("fail_fast"):
                    break
                continue

            # Check if threshold is exceeded
            if check_severity_threshold(scan_result, config["severity_threshold"]):
                blocked = True
                print(f"  🚫 Blocked (threshold: {config['severity_threshold'].upper()})")
            else:
                print(f"  ⚠️  {len(findings)} finding(s) below threshold")

            # Print findings
            for finding in findings:
                print(format_finding(finding))
                all_findings.append(finding)

            if blocked and config.get("fail_fast"):
                break
    finally:
        if scanner_token is not None:
            _SHARED_SCANNER.reset(scanner_token)
        if shared_scanner is not None:
            shared_scanner.close()

    # Summary
    print(f"\n{'=' * 50}")
    if blocked:
        print("❌ Commit BLOCKED - fix security issues before committing")
        print(f"   Threshold: {config['severity_threshold'].upper()} and above")
        return 1
    elif all_findings:
        print(f"⚠️  {len(all_findings)} finding(s) detected (below threshold)")
        print("   Consider reviewing and fixing these issues")
        return 0
    else:
        print("✅ All skills passed security checks")
        return 0


def install_hook() -> int:
    """
    Install the pre-commit hook in the current repository.

    Returns:
        Exit code
    """
    try:
        # Commits need a worktree, so fail here in a bare repository.
        subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, check=True)
        # Ask git where hooks live: core.hooksPath (Husky, shared hooks) moves
        # them, and in a linked worktree ``.git`` is a file. The answer is
        # relative to the current directory. Text mode would rewrite a carriage
        # return in the path, and normalizing it would skip symlinks before "..".
        result = subprocess.run(["git", "rev-parse", "--git-path", "hooks"], capture_output=True, check=True)
        hooks_dir = Path.cwd() / os.fsdecode(result.stdout.removesuffix(b"\n"))
    except subprocess.CalledProcessError:
        print("Error: Not a git repository", file=sys.stderr)
        return 1

    try:
        hooks_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"Error: Cannot use git hooks directory {hooks_dir}: {exc}", file=sys.stderr)
        return 1

    hook_path = hooks_dir / "pre-commit"

    hook_script = """#!/bin/sh
# Skill Scanner Pre-commit Hook
# Automatically scans agent skills for security issues

skill-scanner-pre-commit "$@"
exit_code=$?

if [ $exit_code -ne 0 ]; then
    echo ""
    echo "To bypass this check (not recommended), use: git commit --no-verify"
fi

exit $exit_code
"""

    # Check if hook already exists
    if hook_path.exists():
        print(f"Warning: Pre-commit hook already exists at {hook_path}")
        response = input("Overwrite? [y/N] ").strip().lower()
        if response != "y":
            print("Aborted")
            return 1

    try:
        hook_path.write_text(hook_script)
        hook_path.chmod(0o755)
    except OSError as exc:
        print(f"Error: Cannot write git hook {hook_path}: {exc}", file=sys.stderr)
        return 1

    print(f"✅ Pre-commit hook installed at {hook_path}")
    print("\nConfiguration:")
    print("  Create .skill_scannerrc in your repo root to customize behavior:")
    print('  { "severity_threshold": "high", "skills_path": ".claude/skills" }')

    return 0


if __name__ == "__main__":
    sys.exit(main())
