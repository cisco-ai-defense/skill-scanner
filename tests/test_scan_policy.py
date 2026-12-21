# Copyright 2026 Cisco Systems, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the ScanPolicy system."""

import textwrap
from datetime import date
from pathlib import Path

import pytest

from skill_scanner.core.scan_policy import ScanPolicy
from skill_scanner.core.suppressions import SuppressionConfigError


class TestScanPolicyDefaults:
    """Test that the default policy loads and contains expected values."""

    def test_default_policy_loads(self):
        policy = ScanPolicy.default()
        assert policy.policy_name == "default"
        assert policy.policy_version == "1.0"

    def test_default_has_benign_dotfiles(self):
        policy = ScanPolicy.default()
        assert ".gitignore" in policy.hidden_files.benign_dotfiles
        assert ".editorconfig" in policy.hidden_files.benign_dotfiles
        assert ".npmrc" in policy.hidden_files.benign_dotfiles

    def test_default_has_benign_dotdirs(self):
        policy = ScanPolicy.default()
        assert ".github" in policy.hidden_files.benign_dotdirs
        assert ".vscode" in policy.hidden_files.benign_dotdirs
        assert ".vitepress" in policy.hidden_files.benign_dotdirs

    def test_default_has_known_installers(self):
        policy = ScanPolicy.default()
        assert "sh.rustup.rs" in policy.pipeline.known_installer_domains
        assert "brew.sh" in policy.pipeline.known_installer_domains
        assert "get.docker.com" in policy.pipeline.known_installer_domains

    def test_default_has_benign_pipes(self):
        policy = ScanPolicy.default()
        assert len(policy.pipeline.benign_pipe_targets) > 0
        # Should compile without error
        compiled = policy._compiled_benign_pipes
        assert len(compiled) > 0
        assert policy.pipeline.dedupe_equivalent_pipelines is True
        assert policy.pipeline.compound_fetch_require_download_intent is True
        assert policy.pipeline.compound_fetch_filter_api_requests is True
        assert policy.pipeline.compound_fetch_filter_shell_wrapped_fetch is True
        assert "sudo" in policy.pipeline.compound_fetch_exec_prefixes
        assert "bash" in policy.pipeline.compound_fetch_exec_commands
        assert "powershell" in policy.pipeline.compound_fetch_exec_commands
        assert "pwsh" in policy.pipeline.compound_fetch_exec_commands

    def test_default_has_rule_scoping(self):
        policy = ScanPolicy.default()
        assert "coercive_injection_generic" in policy.rule_scoping.skillmd_and_scripts_only
        assert "code_execution_generic" in policy.rule_scoping.skip_in_docs
        assert "prompt_injection_unicode_steganography" in policy.rule_scoping.code_only
        assert policy.rule_scoping.dedupe_reference_aliases is True
        assert policy.rule_scoping.dedupe_duplicate_findings is True
        assert policy.rule_scoping.asset_prompt_injection_skip_in_docs is True

    def test_default_has_test_creds(self):
        policy = ScanPolicy.default()
        assert "sk_test_4eC39HqLyjWDarjtT1zdp7dc" in policy.credentials.known_test_values

    def test_default_has_placeholder_markers(self):
        policy = ScanPolicy.default()
        assert "example" in policy.credentials.placeholder_markers
        assert "<your" in policy.credentials.placeholder_markers

    def test_default_has_safe_cleanup_targets(self):
        policy = ScanPolicy.default()
        assert "dist" in policy.system_cleanup.safe_rm_targets
        assert "node_modules" in policy.system_cleanup.safe_rm_targets

    def test_default_has_shebang_and_homoglyph_knobs(self):
        policy = ScanPolicy.default()
        assert policy.file_classification.allow_script_shebang_text_extensions is True
        assert ".js" in policy.file_classification.script_shebang_extensions
        assert policy.analysis_thresholds.homoglyph_filter_math_context is True
        assert "GREEK" in policy.analysis_thresholds.homoglyph_math_aliases

    def test_default_has_no_disabled_rules(self):
        policy = ScanPolicy.default()
        assert len(policy.disabled_rules) == 0

    def test_default_has_no_severity_overrides(self):
        policy = ScanPolicy.default()
        assert len(policy.severity_overrides) == 0

    def test_default_has_finding_output_knobs(self):
        policy = ScanPolicy.default()
        assert policy.finding_output.dedupe_exact_findings is True
        assert policy.finding_output.dedupe_same_issue_per_location is True
        assert policy.finding_output.same_issue_preferred_analyzers[0] == "meta_analyzer"
        assert "llm_analyzer" in policy.finding_output.same_issue_preferred_analyzers
        assert policy.finding_output.same_issue_collapse_within_analyzer is True
        assert policy.finding_output.annotate_same_path_rule_cooccurrence is True
        assert policy.finding_output.attach_policy_fingerprint is True


class TestScanPolicyCustomisation:
    """Test org-specific policy overrides."""

    def test_override_replaces_lists(self, tmp_path):
        """An org that only considers .gitignore benign."""
        policy_file = tmp_path / "strict.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            policy_name: strict-corp
            hidden_files:
              benign_dotfiles:
                - ".gitignore"
              benign_dotdirs:
                - ".github"
        """)
        )
        policy = ScanPolicy.from_yaml(policy_file)
        assert policy.policy_name == "strict-corp"
        # Only the overridden values
        assert policy.hidden_files.benign_dotfiles == {".gitignore"}
        assert policy.hidden_files.benign_dotdirs == {".github"}
        # Other sections still have defaults
        assert "sh.rustup.rs" in policy.pipeline.known_installer_domains

    def test_add_custom_installer_domains(self, tmp_path):
        """An org that trusts their own internal installer."""
        policy_file = tmp_path / "custom.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            pipeline:
              known_installer_domains:
                - "install.internal.corp.com"
                - "sh.rustup.rs"
        """)
        )
        policy = ScanPolicy.from_yaml(policy_file)
        assert "install.internal.corp.com" in policy.pipeline.known_installer_domains
        assert "sh.rustup.rs" in policy.pipeline.known_installer_domains
        # Note: the override replaces the full list, so brew.sh is NOT here
        assert "brew.sh" not in policy.pipeline.known_installer_domains

    def test_disable_rules(self, tmp_path):
        """An org that disables noisy rules."""
        policy_file = tmp_path / "quiet.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            disabled_rules:
              - LAZY_LOAD_DEEP_NESTING
              - ARCHIVE_FILE_DETECTED
        """)
        )
        policy = ScanPolicy.from_yaml(policy_file)
        assert "LAZY_LOAD_DEEP_NESTING" in policy.disabled_rules
        assert "ARCHIVE_FILE_DETECTED" in policy.disabled_rules

    @pytest.mark.parametrize(
        "value",
        ["LAZY_LOAD_DEEP_NESTING", "LAZY_LOAD_DEEP_NESTING, ARCHIVE_FILE_DETECTED", "{LAZY_LOAD_DEEP_NESTING: true}"],
    )
    def test_disabled_rules_that_is_not_a_list_is_rejected(self, tmp_path, value):
        # set("RULE") is a set of characters, so a scalar would disable nothing.
        policy_file = tmp_path / "scalar.yaml"
        policy_file.write_text(f"disabled_rules: {value}\n")
        with pytest.raises(ValueError, match="'disabled_rules' must be a list of rule IDs"):
            ScanPolicy.from_yaml(policy_file)

    @pytest.mark.parametrize("entry", ["123", "[LAZY_LOAD_DEEP_NESTING]", '"  "'])
    def test_disabled_rules_entry_that_is_not_a_rule_id_is_rejected(self, tmp_path, entry):
        policy_file = tmp_path / "entry.yaml"
        policy_file.write_text(f"disabled_rules:\n  - ARCHIVE_FILE_DETECTED\n  - {entry}\n")
        with pytest.raises(ValueError, match="'disabled_rules' entries must be non-empty rule ID strings"):
            ScanPolicy.from_yaml(policy_file)

    def test_severity_overrides(self, tmp_path):
        """An org that promotes BINARY_FILE_DETECTED back to MEDIUM."""
        policy_file = tmp_path / "strict.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            severity_overrides:
              - rule_id: BINARY_FILE_DETECTED
                severity: MEDIUM
                reason: "Our policy treats unknown binaries as medium risk"
        """)
        )
        policy = ScanPolicy.from_yaml(policy_file)
        assert policy.get_severity_override("BINARY_FILE_DETECTED") == "MEDIUM"
        assert policy.get_severity_override("NONEXISTENT") is None

    def test_severity_override_value_is_case_insensitive(self, tmp_path):
        policy_file = tmp_path / "lower.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            severity_overrides:
              - rule_id: BINARY_FILE_DETECTED
                severity: " medium "
        """)
        )
        policy = ScanPolicy.from_yaml(policy_file)
        assert policy.get_severity_override("BINARY_FILE_DETECTED") == "MEDIUM"

    @pytest.mark.parametrize("severity", ["HIHG", "3", "SAFE"])
    def test_unknown_severity_override_is_rejected(self, tmp_path, severity):
        policy_file = tmp_path / "typo.yaml"
        policy_file.write_text(
            textwrap.dedent(f"""\
            severity_overrides:
              - rule_id: BINARY_FILE_DETECTED
                severity: {severity}
        """)
        )
        with pytest.raises(ValueError, match="'severity' must be one of"):
            ScanPolicy.from_yaml(policy_file)

    def test_non_string_severity_override_is_rejected(self, tmp_path):
        policy_file = tmp_path / "list.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            severity_overrides:
              - rule_id: BINARY_FILE_DETECTED
                severity: [HIGH]
        """)
        )
        with pytest.raises(ValueError, match="'severity' must be one of"):
            ScanPolicy.from_yaml(policy_file)

    @pytest.mark.parametrize("rule_id", ['""', "'   '"])
    def test_empty_severity_override_rule_id_is_rejected(self, tmp_path, rule_id):
        policy_file = tmp_path / "empty_rule_id.yaml"
        policy_file.write_text(
            textwrap.dedent(f"""\
            severity_overrides:
              - rule_id: {rule_id}
                severity: HIGH
        """)
        )
        with pytest.raises(ValueError, match="'rule_id' must not be empty"):
            ScanPolicy.from_yaml(policy_file)

    @pytest.mark.parametrize("rule_id", ["[BINARY_FILE_DETECTED]", "123", "true"])
    def test_non_string_severity_override_rule_id_is_rejected(self, tmp_path, rule_id):
        policy_file = tmp_path / "rule_id.yaml"
        policy_file.write_text(
            textwrap.dedent(f"""\
            severity_overrides:
              - rule_id: {rule_id}
                severity: HIGH
        """)
        )
        with pytest.raises(ValueError, match="'rule_id' must be a string"):
            ScanPolicy.from_yaml(policy_file)

    @pytest.mark.parametrize(
        "entry",
        [
            "- BINARY_FILE_DETECTED",
            "- severity: HIGH",
            "- rule_id: BINARY_FILE_DETECTED\n                severity: HIGH\n                level: HIGH",
        ],
    )
    def test_malformed_severity_override_entry_is_rejected(self, tmp_path, entry):
        policy_file = tmp_path / "malformed.yaml"
        policy_file.write_text(
            textwrap.dedent(f"""\
            severity_overrides:
              {entry}
        """)
        )
        with pytest.raises(ValueError, match="severity_overrides entr"):
            ScanPolicy.from_yaml(policy_file)

    def test_scoped_suppressions(self, tmp_path):
        policy_file = tmp_path / "scoped.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            suppressions:
              - rule_id: HOMOGLYPH_ATTACK
                skills: ["docs-translator"]
                reason: "Skill legitimately contains Cyrillic prose"
                expires: 2030-12-31
              - rule_id: ARCHIVE_FILE_DETECTED
                paths: ["**/fixtures/**/*.zip"]
                severity: LOW
                reason: "Test fixtures"
        """)
        )
        policy = ScanPolicy.from_yaml(policy_file)
        assert [s.rule_id for s in policy.suppressions] == ["HOMOGLYPH_ATTACK", "ARCHIVE_FILE_DETECTED"]
        assert policy.suppressions[0].skills == ("docs-translator",)
        assert policy.suppressions[0].expires == date(2030, 12, 31)
        assert policy.suppressions[1].paths == ("**/fixtures/**/*.zip",)
        assert policy.suppressions[1].severity == "LOW"

    def test_scoped_suppression_without_selector_is_rejected(self, tmp_path):
        policy_file = tmp_path / "bad.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            suppressions:
              - rule_id: HOMOGLYPH_ATTACK
                reason: "everywhere"
        """)
        )
        with pytest.raises(SuppressionConfigError, match="no selector"):
            ScanPolicy.from_yaml(policy_file)

    def test_scoped_suppression_typo_is_rejected(self, tmp_path):
        policy_file = tmp_path / "typo.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            suppressions:
              - rule_id: HOMOGLYPH_ATTACK
                skill: ["docs-translator"]
        """)
        )
        with pytest.raises(SuppressionConfigError, match="unknown key"):
            ScanPolicy.from_yaml(policy_file)

    @pytest.mark.parametrize("expires", ["2030-12-31 12:00:00", "2030-12-31T12:00:00Z"])
    def test_scoped_suppression_timestamp_expiry_is_rejected(self, tmp_path, expires):
        """YAML loads an unquoted timestamp as a datetime, which must not reach the scan."""
        policy_file = tmp_path / "timestamp.yaml"
        policy_file.write_text(
            textwrap.dedent(f"""\
            suppressions:
              - rule_id: HOMOGLYPH_ATTACK
                skills: ["docs-translator"]
                expires: {expires}
        """)
        )
        with pytest.raises(SuppressionConfigError, match="without a time"):
            ScanPolicy.from_yaml(policy_file)

    def test_scoped_suppressions_replace_preset_entries(self):
        """Use a non-empty base so replacement differs from concatenation."""
        base = {"suppressions": [{"rule_id": "FROM_PRESET", "skills": ["*"]}]}
        override = {"suppressions": [{"rule_id": "ONLY_THIS", "skills": ["alpha"]}]}

        policy = ScanPolicy._from_dict(ScanPolicy._deep_merge(base, override))
        assert [s.rule_id for s in policy.suppressions] == ["ONLY_THIS"]

    @pytest.mark.parametrize(
        "key",
        [
            "hidden_files",
            "pipeline",
            "rule_scoping",
            "credentials",
            "system_cleanup",
            "file_classification",
            "file_limits",
            "analysis_thresholds",
            "sensitive_files",
            "command_safety",
            "analyzers",
            "cel",
            "adjudicator",
            "llm_analysis",
            "finding_output",
            "severity_overrides",
            "disabled_rules",
            "suppressions",
        ],
    )
    def test_section_present_with_no_value_loads_cleanly(self, tmp_path, key):
        policy_file = tmp_path / "bare.yaml"
        policy_file.write_text(f"{key}:\n")

        policy = ScanPolicy.from_yaml(policy_file)
        assert getattr(policy, key) is not None

    @pytest.mark.parametrize(
        ("yaml_body", "check"),
        [
            # A list under a nested key, all entries commented out.
            ("hidden_files:\n  benign_dotfiles:\n    # - '.gitignore'\n", lambda p: p.hidden_files.benign_dotfiles),
            # A scalar under a nested key.
            ("file_limits:\n  max_file_count:\n", lambda p: p.file_limits.max_file_count == 100),
            # A regex list two levels down.
            ("rule_scoping:\n  doc_filename_patterns:\n", lambda p: p.rule_scoping.doc_filename_patterns is not None),
        ],
    )
    def test_nested_key_present_with_no_value_falls_back_to_the_default(self, tmp_path, yaml_body, check):
        policy_file = tmp_path / "nested.yaml"
        policy_file.write_text(yaml_body)

        assert check(ScanPolicy.from_yaml(policy_file))

    def test_falsy_values_are_not_treated_as_absent(self, tmp_path):
        policy_file = tmp_path / "falsy.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            file_limits:
              max_file_count: 0
            pipeline:
              demote_in_docs: false
            disabled_rules: []
        """)
        )
        policy = ScanPolicy.from_yaml(policy_file)

        assert policy.file_limits.max_file_count == 0
        assert policy.pipeline.demote_in_docs is False
        assert policy.disabled_rules == set()

    def test_empty_policy_gets_all_defaults(self, tmp_path):
        """An empty override file should result in all defaults."""
        policy_file = tmp_path / "empty.yaml"
        policy_file.write_text("# empty policy\n")
        policy = ScanPolicy.from_yaml(policy_file)
        default = ScanPolicy.default()
        assert policy.hidden_files.benign_dotfiles == default.hidden_files.benign_dotfiles
        assert policy.pipeline.known_installer_domains == default.pipeline.known_installer_domains


class TestScanPolicyRoundTrip:
    """Test dump and reload."""

    def test_to_yaml_roundtrip(self, tmp_path):
        """Dump and reload should produce identical policy."""
        original = ScanPolicy.default()
        out_path = tmp_path / "roundtrip.yaml"
        original.to_yaml(out_path)

        reloaded = ScanPolicy.from_yaml(out_path)
        assert reloaded.hidden_files.benign_dotfiles == original.hidden_files.benign_dotfiles
        assert reloaded.hidden_files.benign_dotdirs == original.hidden_files.benign_dotdirs
        assert reloaded.pipeline.known_installer_domains == original.pipeline.known_installer_domains
        assert reloaded.rule_scoping.skillmd_and_scripts_only == original.rule_scoping.skillmd_and_scripts_only
        assert reloaded.credentials.known_test_values == original.credentials.known_test_values
        assert reloaded.suppressions == original.suppressions

    def test_suppressions_survive_roundtrip(self, tmp_path):
        policy_file = tmp_path / "scoped.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            suppressions:
              - rule_id: HOMOGLYPH_ATTACK
                skills: ["docs-*"]
                paths: ["docs/**/*.md"]
                severity: LOW
                reason: "Reviewed"
                expires: 2030-12-31
        """)
        )
        original = ScanPolicy.from_yaml(policy_file)
        out_path = tmp_path / "roundtrip.yaml"
        original.to_yaml(out_path)
        assert ScanPolicy.from_yaml(out_path).suppressions == original.suppressions

    def test_missing_file_raises(self):
        with pytest.raises(FileNotFoundError):
            ScanPolicy.from_yaml("/nonexistent/policy.yaml")


class TestScanPolicyPresets:
    """Test that presets load and differ from each other."""

    def test_strict_preset_loads(self):
        policy = ScanPolicy.from_preset("strict")
        assert policy.policy_name == "strict"

    def test_balanced_preset_loads(self):
        policy = ScanPolicy.from_preset("balanced")
        assert policy.policy_name == "default"

    def test_permissive_preset_loads(self):
        policy = ScanPolicy.from_preset("permissive")
        assert policy.policy_name == "permissive"

    def test_unknown_preset_raises(self):
        with pytest.raises(ValueError, match="Unknown preset"):
            ScanPolicy.from_preset("nonexistent")

    def test_presets_share_llm_context_budgets(self):
        """A preset changes which findings are reported, not how much of the skill the LLM reads."""
        budgets = {}
        for name in ("strict", "balanced", "permissive", "low-noise", "quiet"):
            llm = ScanPolicy.from_preset(name).llm_analysis
            budgets[name] = (
                llm.max_instruction_body_chars,
                llm.max_code_file_chars,
                llm.max_referenced_file_chars,
                llm.max_total_prompt_chars,
            )
        assert len(set(budgets.values())) == 1, budgets

    def test_strict_has_fewer_benign_dotfiles(self):
        strict = ScanPolicy.from_preset("strict")
        balanced = ScanPolicy.from_preset("balanced")
        assert len(strict.hidden_files.benign_dotfiles) < len(balanced.hidden_files.benign_dotfiles)

    def test_strict_has_no_known_installers(self):
        strict = ScanPolicy.from_preset("strict")
        assert len(strict.pipeline.known_installer_domains) == 0
        assert strict.pipeline.dedupe_equivalent_pipelines is False
        assert strict.pipeline.compound_fetch_require_download_intent is False
        assert strict.pipeline.compound_fetch_filter_api_requests is False
        assert strict.pipeline.compound_fetch_filter_shell_wrapped_fetch is False
        assert "sudo" in strict.pipeline.compound_fetch_exec_prefixes
        assert "node" in strict.pipeline.compound_fetch_exec_commands
        assert "powershell" in strict.pipeline.compound_fetch_exec_commands
        assert "pwsh" in strict.pipeline.compound_fetch_exec_commands

    def test_strict_has_no_test_creds(self):
        strict = ScanPolicy.from_preset("strict")
        assert len(strict.credentials.known_test_values) == 0
        assert len(strict.credentials.placeholder_markers) == 0
        assert strict.rule_scoping.dedupe_reference_aliases is False
        assert strict.rule_scoping.dedupe_duplicate_findings is False
        assert strict.rule_scoping.asset_prompt_injection_skip_in_docs is False
        assert strict.file_classification.allow_script_shebang_text_extensions is False
        assert strict.analysis_thresholds.homoglyph_filter_math_context is False
        assert strict.finding_output.same_issue_preferred_analyzers[0] == "meta_analyzer"
        assert strict.finding_output.same_issue_collapse_within_analyzer is True
        assert strict.finding_output.annotate_same_path_rule_cooccurrence is True
        assert strict.finding_output.attach_policy_fingerprint is True

    def test_strict_has_severity_promotions(self):
        strict = ScanPolicy.from_preset("strict")
        assert strict.get_severity_override("BINARY_FILE_DETECTED") == "MEDIUM"

    def test_permissive_has_more_benign_dotfiles(self):
        permissive = ScanPolicy.from_preset("permissive")
        balanced = ScanPolicy.from_preset("balanced")
        assert len(permissive.hidden_files.benign_dotfiles) > len(balanced.hidden_files.benign_dotfiles)

    def test_permissive_has_more_installers(self):
        permissive = ScanPolicy.from_preset("permissive")
        balanced = ScanPolicy.from_preset("balanced")
        assert len(permissive.pipeline.known_installer_domains) > len(balanced.pipeline.known_installer_domains)
        assert permissive.pipeline.dedupe_equivalent_pipelines is True
        assert permissive.pipeline.compound_fetch_require_download_intent is True
        assert permissive.pipeline.compound_fetch_filter_api_requests is True
        assert permissive.pipeline.compound_fetch_filter_shell_wrapped_fetch is True
        assert permissive.finding_output.same_issue_preferred_analyzers[0] == "meta_analyzer"
        assert permissive.finding_output.same_issue_collapse_within_analyzer is True
        assert permissive.finding_output.annotate_same_path_rule_cooccurrence is True
        assert "sudo" in permissive.pipeline.compound_fetch_exec_prefixes
        assert "bash" in permissive.pipeline.compound_fetch_exec_commands
        assert "powershell" in permissive.pipeline.compound_fetch_exec_commands
        assert "pwsh" in permissive.pipeline.compound_fetch_exec_commands
        assert permissive.rule_scoping.asset_prompt_injection_skip_in_docs is True
        assert permissive.finding_output.dedupe_same_issue_per_location is True

    def test_permissive_has_disabled_rules(self):
        permissive = ScanPolicy.from_preset("permissive")
        assert "LAZY_LOAD_DEEP_NESTING" in permissive.disabled_rules
        assert "capability_inflation_generic" not in permissive.rule_scoping.skillmd_and_scripts_only

    def test_permissive_has_severity_demotions(self):
        permissive = ScanPolicy.from_preset("permissive")
        assert permissive.get_severity_override("ARCHIVE_FILE_DETECTED") == "LOW"

    def test_preset_names_returns_all_three(self):
        names = ScanPolicy.preset_names()
        assert "strict" in names
        assert "balanced" in names
        assert "permissive" in names

    def test_strict_broadens_rule_scoping(self):
        strict = ScanPolicy.from_preset("strict")
        # In strict mode, coercive/autonomy fire on all files (not just SKILL.md+scripts)
        assert len(strict.rule_scoping.skillmd_and_scripts_only) == 0

    def test_permissive_narrows_rules_more(self):
        permissive = ScanPolicy.from_preset("permissive")
        balanced = ScanPolicy.from_preset("balanced")
        # Permissive skips more rules in docs
        assert len(permissive.rule_scoping.skip_in_docs) >= len(balanced.rule_scoping.skip_in_docs)
        # Permissive has more doc path indicators
        assert len(permissive.rule_scoping.doc_path_indicators) >= len(balanced.rule_scoping.doc_path_indicators)


class TestPolicySectionAnalyzerIntegration:
    """Test that policy sections (file_limits, etc.) are consumed by analyzers."""

    @staticmethod
    def _make_skill(tmp_path, name="test-skill", description="A comprehensive test skill for unit testing"):
        from skill_scanner.core.models import Skill, SkillFile, SkillManifest

        skill_dir = tmp_path / "skill"
        skill_dir.mkdir(exist_ok=True)
        skillmd = skill_dir / "SKILL.md"
        skillmd.write_text(f"---\nname: {name}\ndescription: {description}\n---\n# Test\n")
        files = [
            SkillFile(
                path=skillmd,
                relative_path="SKILL.md",
                file_type="markdown",
                content=skillmd.read_text(encoding="utf-8"),
                size_bytes=skillmd.stat().st_size,
            ),
        ]
        return Skill(
            directory=skill_dir,
            manifest=SkillManifest(name=name, description=description),
            skill_md_path=skillmd,
            instruction_body="# Test\n",
            files=files,
        )

    def test_manifest_name_length_override(self, tmp_path):
        """policy.file_limits.max_name_length should override global max for MANIFEST_INVALID_NAME."""
        from skill_scanner.core.analyzers.static import StaticAnalyzer

        # A very long name that exceeds default 64 but fits in 200
        long_name = "a" * 100
        skill = self._make_skill(tmp_path, name=long_name)

        # Default policy: name > 64 → finding
        analyzer_default = StaticAnalyzer()
        findings_default = analyzer_default._check_manifest(skill)
        assert any(f.rule_id == "MANIFEST_INVALID_NAME" for f in findings_default)

        # Custom policy: raise limit to 200 → no finding from length
        policy = ScanPolicy.default()
        policy.file_limits.max_name_length = 200
        analyzer_custom = StaticAnalyzer(policy=policy)
        findings_custom = analyzer_custom._check_manifest(skill)
        # May still fire for pattern mismatch (uppercase not allowed), but length check passes
        length_findings = [f for f in findings_custom if "maximum length" in (f.description or "")]
        # The description should use the new threshold
        for f in findings_custom:
            if f.rule_id == "MANIFEST_INVALID_NAME" and "maximum length" in (f.description or ""):
                assert "200" in f.description

    def test_min_description_length_override(self, tmp_path):
        """policy.file_limits.min_description_length should override for SOCIAL_ENG_VAGUE_DESCRIPTION."""
        from skill_scanner.core.analyzers.static import StaticAnalyzer

        short_desc = "Short"  # 5 chars, below default 20
        skill = self._make_skill(tmp_path, description=short_desc)

        # Default → finding (5 < 20)
        analyzer = StaticAnalyzer()
        findings = analyzer._check_manifest(skill)
        assert any(f.rule_id == "SOCIAL_ENG_VAGUE_DESCRIPTION" for f in findings)

        # Override to lower threshold → no finding
        policy = ScanPolicy.default()
        policy.file_limits.min_description_length = 3
        analyzer2 = StaticAnalyzer(policy=policy)
        findings2 = analyzer2._check_manifest(skill)
        assert not any(f.rule_id == "SOCIAL_ENG_VAGUE_DESCRIPTION" for f in findings2)

    def test_max_file_count_override(self, tmp_path):
        """policy.file_limits.max_file_count should override for EXCESSIVE_FILE_COUNT."""
        from skill_scanner.core.analyzers.static import StaticAnalyzer
        from skill_scanner.core.models import SkillFile

        skill = self._make_skill(tmp_path)
        # Add lots of fake files
        for i in range(150):
            fake = tmp_path / "skill" / f"file_{i}.txt"
            fake.write_text("x")
            skill.files.append(
                SkillFile(path=fake, relative_path=f"file_{i}.txt", file_type="other", content="x", size_bytes=1)
            )

        # Default → fires (150 > 100)
        analyzer = StaticAnalyzer()
        findings = analyzer._check_file_inventory(skill)
        assert any(f.rule_id == "EXCESSIVE_FILE_COUNT" for f in findings)

        # Override to 200 → does not fire
        policy = ScanPolicy.default()
        policy.file_limits.max_file_count = 200
        analyzer2 = StaticAnalyzer(policy=policy)
        findings2 = analyzer2._check_file_inventory(skill)
        assert not any(f.rule_id == "EXCESSIVE_FILE_COUNT" for f in findings2)

    def test_bytecode_analyzer_accepts_policy(self):
        """BytecodeAnalyzer should accept and store a policy."""
        from skill_scanner.core.analyzers.bytecode_analyzer import BytecodeAnalyzer

        policy = ScanPolicy.default()
        analyzer = BytecodeAnalyzer(policy=policy)
        assert analyzer.policy is policy

    def test_bytecode_analyzer_default_policy(self):
        """BytecodeAnalyzer without explicit policy should use default."""
        from skill_scanner.core.analyzers.bytecode_analyzer import BytecodeAnalyzer

        analyzer = BytecodeAnalyzer()
        assert analyzer.policy is not None


class TestScanPolicyIntegration:
    """Test that the policy is actually used by analyzers."""

    def test_static_analyzer_uses_policy_dotfiles(self, tmp_path):
        """A custom policy with no benign dotfiles should flag .gitignore."""
        from skill_scanner.core.analyzers.static import StaticAnalyzer
        from skill_scanner.core.models import Skill, SkillFile, SkillManifest

        # Create policy with empty benign lists
        policy_file = tmp_path / "strict.yaml"
        policy_file.write_text(
            textwrap.dedent("""\
            hidden_files:
              benign_dotfiles: []
              benign_dotdirs: []
        """)
        )
        policy = ScanPolicy.from_yaml(policy_file)

        # Create a skill with a .gitignore
        skill_dir = tmp_path / "skill"
        skill_dir.mkdir()
        skillmd = skill_dir / "SKILL.md"
        skillmd.write_text("---\nname: test-skill\ndescription: Test\n---\n# Test\n")
        gitignore = skill_dir / ".gitignore"
        gitignore.write_text("node_modules/\n")

        files = [
            SkillFile(
                path=gitignore,
                relative_path=".gitignore",
                file_type="other",
                content="node_modules/\n",
                size_bytes=14,
            ),
        ]

        skill = Skill(
            directory=skill_dir,
            manifest=SkillManifest(name="test-skill", description="Test"),
            skill_md_path=skillmd,
            instruction_body="# Test\n",
            files=files,
        )

        # With strict policy, .gitignore should be flagged
        analyzer = StaticAnalyzer(policy=policy)
        findings = analyzer._check_hidden_files(skill)
        hidden_findings = [f for f in findings if f.rule_id == "HIDDEN_DATA_FILE"]
        assert len(hidden_findings) >= 1, "Strict policy should flag .gitignore"

        # With default policy, .gitignore should NOT be flagged
        default_analyzer = StaticAnalyzer()
        default_findings = default_analyzer._check_hidden_files(skill)
        default_hidden = [f for f in default_findings if f.rule_id == "HIDDEN_DATA_FILE"]
        assert len(default_hidden) == 0, "Default policy should not flag .gitignore"
