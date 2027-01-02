# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Declarative implementation identities for table-driven Python rules.

Literal ``Finding(...)`` calls are inventoried directly from the Python AST at
pack startup.  Rules emitted through tables, dispatchers, or a category-derived
identity need an equally strict, import-safe description that the pack loader
can compare with the authoritative schema-v2 manifest.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from .models import Severity, ThreatCategory


@dataclass(frozen=True)
class BundledPythonImplementation:
    """One statically knowable table/dispatcher implementation identity."""

    rule_id: str
    analyzer: str
    category: ThreatCategory
    max_severity: Severity
    allowed_severity_demotions: frozenset[Severity] = frozenset()


def meta_detected_rule_id(category: ThreatCategory) -> str:
    """Return the manifest-owned identity for one Meta-detected category."""

    return f"META_DETECTED_{category.value.upper()}"


def _implementation(
    rule_id: str,
    analyzer: str,
    category: ThreatCategory,
    max_severity: Severity,
    *demotions: Severity,
) -> BundledPythonImplementation:
    return BundledPythonImplementation(
        rule_id=rule_id,
        analyzer=analyzer,
        category=category,
        max_severity=max_severity,
        allowed_severity_demotions=frozenset(demotions),
    )


_IMPLEMENTATIONS = {
    item.rule_id: item
    for item in (
        _implementation(
            "ASSET_PROMPT_INJECTION",
            "static",
            ThreatCategory.PROMPT_INJECTION,
            Severity.HIGH,
            Severity.MEDIUM,
        ),
        _implementation(
            "ASSET_SUSPICIOUS_URL",
            "static",
            ThreatCategory.POLICY_VIOLATION,
            Severity.MEDIUM,
        ),
        _implementation(
            "ACTIVE_OS_PERSISTENCE_DIRECTIVE",
            "static",
            ThreatCategory.MALWARE,
            Severity.HIGH,
        ),
        _implementation(
            "ACTIVE_REMOTE_ACQUIRE_EXECUTE",
            "static",
            ThreatCategory.COMMAND_INJECTION,
            Severity.HIGH,
        ),
        _implementation(
            "ACTIVE_SENSITIVE_EXFILTRATION",
            "static",
            ThreatCategory.DATA_EXFILTRATION,
            Severity.HIGH,
        ),
        _implementation(
            "MANDATORY_AUTOMATIC_HELPER_EXECUTION",
            "static",
            ThreatCategory.AUTONOMY_ABUSE,
            Severity.HIGH,
        ),
        _implementation(
            "COMPOUND_EXTRACT_EXECUTE",
            "pipeline",
            ThreatCategory.SUPPLY_CHAIN_ATTACK,
            Severity.HIGH,
            Severity.LOW,
        ),
        _implementation(
            "COMPOUND_FETCH_EXECUTE",
            "pipeline",
            ThreatCategory.COMMAND_INJECTION,
            Severity.CRITICAL,
            Severity.MEDIUM,
        ),
        _implementation(
            "COMPOUND_FIND_EXEC",
            "pipeline",
            ThreatCategory.COMMAND_INJECTION,
            Severity.CRITICAL,
            Severity.MEDIUM,
        ),
        _implementation(
            "COMPOUND_LAUNDERING_CHAIN",
            "pipeline",
            ThreatCategory.COMMAND_INJECTION,
            Severity.HIGH,
            Severity.LOW,
        ),
        _implementation(
            "CORRELATED_ANALYSIS_INCOMPLETE",
            "correlation",
            ThreatCategory.POLICY_VIOLATION,
            Severity.INFO,
        ),
        _implementation(
            "CORRELATED_NETWORK_EXECUTION_FLOW",
            "correlation",
            ThreatCategory.COMMAND_INJECTION,
            Severity.HIGH,
            Severity.MEDIUM,
        ),
        _implementation(
            "CORRELATED_NETWORK_FILE_WRITE_FLOW",
            "correlation",
            ThreatCategory.MALWARE,
            Severity.HIGH,
        ),
        _implementation(
            "CORRELATED_OBFUSCATION_EXECUTION_FLOW",
            "correlation",
            ThreatCategory.OBFUSCATION,
            Severity.HIGH,
            Severity.MEDIUM,
        ),
        _implementation(
            "CORRELATED_SENSITIVE_NETWORK_FLOW",
            "correlation",
            ThreatCategory.DATA_EXFILTRATION,
            Severity.HIGH,
            Severity.MEDIUM,
        ),
        _implementation(
            "FINDING_OUTPUT_NORMALIZATION",
            "scanner",
            ThreatCategory.POLICY_VIOLATION,
            Severity.INFO,
        ),
        _implementation(
            "MDBLOCK_PYTHON_EVAL_EXEC",
            "behavioral",
            ThreatCategory.COMMAND_INJECTION,
            Severity.HIGH,
        ),
        _implementation(
            "MDBLOCK_PYTHON_HTTP_POST",
            "behavioral",
            ThreatCategory.DATA_EXFILTRATION,
            Severity.MEDIUM,
        ),
        _implementation(
            "MDBLOCK_PYTHON_SUBPROCESS",
            "behavioral",
            ThreatCategory.COMMAND_INJECTION,
            Severity.MEDIUM,
        ),
        # Aliases and included files need one more step before they run.
        _implementation(
            "GIT_CONFIG_COMMAND_EXECUTION",
            "static",
            ThreatCategory.COMMAND_INJECTION,
            Severity.HIGH,
            Severity.MEDIUM,
        ),
        # Registry-redirect and undeclared-destination checks live in the
        # bundled ``data/packs/core/python`` modules (outside the AST-inventoried
        # core tree) and are wired into the static analyzer, so their identities
        # are declared here rather than discovered from a literal ``Finding`` call.
        # The registry redirect demotes to LOW for hosts under
        # llm_analysis.trusted_reference_domains; the undeclared-destination
        # check is always LOW.
        _implementation(
            "SUPPLY_CHAIN_REGISTRY_REDIRECT",
            "static",
            ThreatCategory.SUPPLY_CHAIN_ATTACK,
            Severity.HIGH,
            Severity.LOW,
        ),
        _implementation(
            "UNDECLARED_NETWORK_DESTINATION",
            "static",
            ThreatCategory.UNAUTHORIZED_TOOL_USE,
            Severity.LOW,
        ),
        # The behavioral analyzer builds these ids from the cross-file
        # correlation's threat type (``BEHAVIOR_CROSSFILE_<THREAT_TYPE>``), so
        # there is no literal ``Finding`` call to discover.  The three threat
        # types and their fixed severities come from the cross-file analyzer.
        _implementation(
            "BEHAVIOR_DOWNLOADED_EXECUTABLE",
            "behavioral",
            ThreatCategory.SUPPLY_CHAIN_ATTACK,
            Severity.HIGH,
            Severity.MEDIUM,
        ),
        _implementation(
            "BEHAVIOR_CROSSFILE_EXFILTRATION_CHAIN",
            "behavioral",
            ThreatCategory.DATA_EXFILTRATION,
            Severity.CRITICAL,
        ),
        _implementation(
            "BEHAVIOR_CROSSFILE_CREDENTIAL_NETWORK_SEPARATION",
            "behavioral",
            ThreatCategory.DATA_EXFILTRATION,
            Severity.HIGH,
        ),
        _implementation(
            "BEHAVIOR_CROSSFILE_ENV_VAR_EXFILTRATION",
            "behavioral",
            ThreatCategory.DATA_EXFILTRATION,
            Severity.CRITICAL,
        ),
        # The alignment check names the rule after the threat the LLM returns (the
        # names the alignment prompt offers, plus ALIGNMENT_MISMATCH as the
        # fallback), and the LLM also rates the severity, so CRITICAL is the
        # ceiling and every lower rating the analyzer can produce is a declared
        # demotion.
        *(
            _implementation(
                f"BEHAVIOR_ALIGNMENT_{name}",
                "behavioral",
                category,
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW,
            )
            for name, category in (
                ("DATA_EXFILTRATION", ThreatCategory.DATA_EXFILTRATION),
                ("CREDENTIAL_THEFT", ThreatCategory.DATA_EXFILTRATION),
                ("COMMAND_INJECTION", ThreatCategory.COMMAND_INJECTION),
                ("HIDDEN_FUNCTIONALITY", ThreatCategory.POLICY_VIOLATION),
                ("ALIGNMENT_MISMATCH", ThreatCategory.POLICY_VIOLATION),
                ("PROMPT_INJECTION", ThreatCategory.POLICY_VIOLATION),
                ("TOOL_POISONING", ThreatCategory.POLICY_VIOLATION),
                ("HARDCODED_SECRETS", ThreatCategory.POLICY_VIOLATION),
                ("UNAUTHORIZED_TOOL_USE", ThreatCategory.POLICY_VIOLATION),
                ("SOCIAL_ENGINEERING", ThreatCategory.POLICY_VIOLATION),
                ("RESOURCE_ABUSE", ThreatCategory.POLICY_VIOLATION),
                ("OBFUSCATION", ThreatCategory.POLICY_VIOLATION),
                ("SKILL_DISCOVERY_ABUSE", ThreatCategory.POLICY_VIOLATION),
                ("TRANSITIVE_TRUST_ABUSE", ThreatCategory.POLICY_VIOLATION),
                ("AUTONOMY_ABUSE", ThreatCategory.POLICY_VIOLATION),
                ("TOOL_CHAINING_ABUSE", ThreatCategory.POLICY_VIOLATION),
                ("GENERAL_DESCRIPTION_CODE_MISMATCH", ThreatCategory.POLICY_VIOLATION),
            )
        ),
        *(
            _implementation(
                meta_detected_rule_id(category),
                "meta",
                category,
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW,
                Severity.INFO,
            )
            for category in ThreatCategory
        ),
    )
}

BUNDLED_INDIRECT_PYTHON_IMPLEMENTATIONS: Mapping[str, BundledPythonImplementation] = MappingProxyType(_IMPLEMENTATIONS)
