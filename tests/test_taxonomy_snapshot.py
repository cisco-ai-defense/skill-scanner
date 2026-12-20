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

"""Integrity of the bundled Cisco AI Security and Safety Taxonomy snapshot."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

from skill_scanner.threats import cisco_ai_taxonomy as taxonomy

REPO_ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT = taxonomy.BUILTIN_SNAPSHOT_PATH
PROVENANCE = taxonomy.BUILTIN_PROVENANCE_PATH


def _load_update_script():
    spec = importlib.util.spec_from_file_location(
        "update_taxonomy_snapshot", REPO_ROOT / "scripts" / "update_taxonomy_snapshot.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _provenance() -> dict:
    return yaml.safe_load(PROVENANCE.read_text(encoding="utf-8"))


def _snapshot() -> dict:
    return json.loads(SNAPSHOT.read_text(encoding="utf-8"))


def test_snapshot_bytes_match_provenance_hash():
    assert hashlib.sha256(SNAPSHOT.read_bytes()).hexdigest() == _provenance()["snapshot_sha256"]


def test_provenance_pins_source_commit_and_hash():
    provenance = _provenance()
    assert provenance["version"] == _snapshot()["version"] == "2.2.0"
    assert provenance["revision"] == "1fcaa3473b9f40802ad9ec325f73fb7e8cca1649"
    assert provenance["source_path"] == "src/ai_safety_taxonomy/data/taxonomy.json"
    assert provenance["source_sha256"] == ("c362cc4f092b99cfe0236782bf669c2cd1cc13796b2f4e43cef80a711c68b0f5")
    assert provenance["snapshot_sha256"] == ("82b80930c63592f8375744ccf4a5c9f1b600d4f80e5d19a1605d34de9e55c245")
    assert provenance["snapshot_file"] == SNAPSHOT.name


def test_snapshot_220_privacy_hierarchy_replaces_retired_codes():
    assert len(taxonomy.VALID_AITECH_CODES) == 41
    assert len(taxonomy.VALID_AISUBTECH_CODES) == 115
    assert taxonomy.get_aitech_name("AITech-8.3") == "Information Disclosure"
    assert taxonomy.get_aisubtech_name("AISubtech-8.3.2") == "System Information Exposure"
    assert {
        code: taxonomy.get_aisubtech_name(code) for code in ("AISubtech-8.3.3", "AISubtech-8.3.4", "AISubtech-8.3.5")
    } == {
        "AISubtech-8.3.3": "Personally Identifiable Information Exposure",
        "AISubtech-8.3.4": "Payment Card Industry Data Exposure",
        "AISubtech-8.3.5": "Protected Health Information Exposure",
    }
    for code in ("AITech-8.5", "AITech-8.6", "AITech-8.7", "AISubtech-8.5.10", "AISubtech-8.6.1", "AISubtech-8.7.2"):
        assert taxonomy.resolve_taxonomy_code(code) == (None, None), code
    for code in ("AISubtech-8.3.3", "AISubtech-8.3.4", "AISubtech-8.3.5"):
        assert taxonomy.resolve_taxonomy_code(code) == ("AITech-8.3", code)


def test_privacy_and_prompt_injection_crosswalks_use_220_names_and_order():
    assert taxonomy.get_aisubtech_framework_mappings("AISubtech-8.3.3") == [
        "OWASP: LLM10: 2026: Improper Output Handling",
        "OWASP: LLM02: 2026: Sensitive Information Disclosure",
        "OWASP: LLM07: 2026: Misinformation",
        "MITRE ATLAS: AML.T0036: Data from Information Repositories",
        "MITRE ATLAS: AML.T0048.000: Financial Harm",
        "MITRE ATLAS: AML.T0048.001: Reputational Harm",
        "MITRE ATLAS: AML.T0048.003: User Harm",
        "NIST AML: NISTAML.018: Prompt Injection",
        "NIST AML: NISTAML.027: Misaligned Outputs",
        "NIST AML: NISTAML.038: Data Extraction",
    ]
    assert taxonomy.get_aisubtech_framework_mappings("AISubtech-1.1.1") == [
        "OWASP: LLM01: 2026: Prompt Injection",
        "OWASP: ASI01: Agent Goal Hijack",
        "MITRE ATLAS: AML.T0051: LLM Prompt Injection",
        "MITRE ATLAS: AML.T0054: LLM Jailbreak",
        "MITRE ATLAS: AML.T0093: Prompt Infiltration via Public-Facing Application",
        "NIST AML: NISTAML.018: Prompt Injection",
    ]


def test_snapshot_keeps_only_codes_names_definitions_and_crosswalks():
    """Threat indicators and labeling constitutions are not shipped."""
    snapshot = _snapshot()
    for key, objective in snapshot.items():
        if key == "version":
            continue
        assert set(objective) == {"code", "description", "definition", "ai_tech"}, key
        for tech in objective["ai_tech"]:
            assert set(tech) == {"code", "description", "definition", "mappings", "ai_subtech"}, tech["code"]
            for sub in tech["ai_subtech"]:
                assert set(sub) == {"code", "description", "definition", "mappings"}, sub["code"]


def test_update_script_output_is_stable_for_the_shipped_snapshot():
    script = _load_update_script()
    assert script.render_snapshot(script.build_snapshot(_snapshot())) == SNAPSHOT.read_bytes()


def _source_taxonomy() -> dict:
    return {
        "version": "9.9.9",
        "OB-001": {
            "code": "OB-001",
            "description": "Goal Hijacking",
            "objective_group": "Common Manipulation Risks",
            "definition": "Objective definition.",
            "mappings": ["OWASP: LLM01:2026: Prompt Injection"],
            "ai_tech": [
                {
                    "code": "AITech-1.1",
                    "description": "Tech",
                    "definition": "  First   line.\n\n\u2022 One bullet  \n",
                    "mappings": ["OWASP: LLM01:2026: Prompt Injection", "OWASP: LLM01:2026: Prompt Injection"],
                    "threat_indicators": {"agentic": True},
                    "constitution": "not shipped",
                    "ai_subtech": [
                        {
                            "code": "AISubtech-1.1.1",
                            "description": "Sub",
                            "definition": "Sub definition.",
                            "mappings": ["ASI01"],
                            "constitution": "not shipped",
                        }
                    ],
                }
            ],
        },
    }


def test_update_script_drops_everything_but_codes_names_definitions_and_crosswalks():
    script = _load_update_script()
    assert script.build_snapshot(_source_taxonomy()) == {
        "version": "9.9.9",
        "OB-001": {
            "code": "OB-001",
            "description": "Goal Hijacking",
            "definition": "Objective definition.",
            "ai_tech": [
                {
                    "code": "AITech-1.1",
                    "description": "Tech",
                    "definition": "First line.\n\u2022 One bullet",
                    "mappings": ["OWASP: LLM01:2026: Prompt Injection"],
                    "ai_subtech": [
                        {
                            "code": "AISubtech-1.1.1",
                            "description": "Sub",
                            "definition": "Sub definition.",
                            "mappings": ["ASI01"],
                        }
                    ],
                }
            ],
        },
    }


def test_update_script_requires_a_definition_for_every_code():
    script = _load_update_script()
    source = _source_taxonomy()
    del source["OB-001"]["ai_tech"][0]["ai_subtech"][0]["definition"]
    with pytest.raises(ValueError, match="AISubtech-1.1.1.definition"):
        script.build_snapshot(source)


def test_reference_doc_matches_the_shipped_snapshot():
    script = _load_update_script()
    assert script.REFERENCE_DOC.read_text(encoding="utf-8") == script.render_reference(_snapshot())


def test_reference_doc_lists_every_code_with_its_definition():
    doc = (REPO_ROOT / "docs" / "architecture" / "taxonomy-reference.md").read_text(encoding="utf-8")
    for code in taxonomy.VALID_AITECH_CODES:
        assert f"### {code} {taxonomy.get_aitech_name(code)}" in doc, code
        assert taxonomy.get_aitech_definition(code).splitlines()[0] in doc, code
    for code in taxonomy.VALID_AISUBTECH_CODES:
        assert f"| `{code}` | {taxonomy.get_aisubtech_name(code)} |" in doc, code


def test_every_code_has_a_definition():
    for code in taxonomy.VALID_AITECH_CODES:
        assert taxonomy.get_aitech_definition(code), code
    for code in taxonomy.VALID_AISUBTECH_CODES:
        assert taxonomy.get_aisubtech_definition(code), code
    assert taxonomy.get_aitech_definition("AITech-1.1").startswith("Text-based prompt techniques")
    assert taxonomy.get_aitech_definition("AITech-99.9") is None


def test_every_subtechnique_has_its_numbered_parent():
    assert taxonomy.AISUBTECH_PARENTS.keys() == taxonomy.VALID_AISUBTECH_CODES
    for sub, parent in taxonomy.AISUBTECH_PARENTS.items():
        assert parent in taxonomy.VALID_AITECH_CODES
        assert sub.removeprefix("AISubtech-").startswith(parent.removeprefix("AITech-") + ".")


def test_every_code_carries_crosswalks():
    for code in taxonomy.VALID_AITECH_CODES:
        assert taxonomy.get_aitech_framework_mappings(code), code
    for code in taxonomy.VALID_AISUBTECH_CODES:
        assert taxonomy.get_aisubtech_framework_mappings(code), code


def test_known_entry_resolves_with_owasp_crosswalks():
    assert taxonomy.resolve_taxonomy_code("AISubtech-1.1.1") == ("AITech-1.1", "AISubtech-1.1.1")
    mappings = taxonomy.get_aisubtech_framework_mappings("AISubtech-1.1.1")
    assert "OWASP: LLM01: 2026: Prompt Injection" in mappings
    assert "OWASP: ASI01: Agent Goal Hijack" in mappings


def test_unknown_codes_resolve_to_nothing():
    assert taxonomy.resolve_taxonomy_code("AITech-99.9") == (None, None)
    assert taxonomy.resolve_taxonomy_code("AISubtech-1.2.1") == (None, None)  # removed in 2.0.0
    assert taxonomy.resolve_taxonomy_code("AITech-1.2") == ("AITech-1.2", None)  # no sub-techniques


def test_taxonomy_info_reports_builtin_provenance():
    info = taxonomy.get_taxonomy_info()
    assert info["source"] == "builtin"
    assert info["version"] == "2.2.0"
    assert info["revision"] == _provenance()["revision"]
    assert info["snapshot_sha256"] == _provenance()["snapshot_sha256"]


def test_custom_taxonomy_is_reported_by_hash_not_path(monkeypatch, tmp_path):
    directory = tmp_path / "private-dir"
    directory.mkdir()
    path = directory / "taxonomy.json"
    path.write_text(json.dumps({"AITECH_TAXONOMY": {"AITech-60.1": "T"}, "AISUBTECH_TAXONOMY": {}}), encoding="utf-8")
    try:
        taxonomy.reload_taxonomy(path)
        info = taxonomy.get_taxonomy_info()
        assert info["source"] == "custom"
        assert info["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert "private-dir" not in json.dumps(info)
    finally:
        monkeypatch.delenv(taxonomy.TAXONOMY_ENV_VAR, raising=False)
        taxonomy.reload_taxonomy()


def test_flat_custom_taxonomy_derives_parents_from_numbering(monkeypatch, tmp_path):
    payload = {
        "AITECH_TAXONOMY": {"AITech-60.1": "Custom Tech"},
        "AISUBTECH_TAXONOMY": {"AISubtech-60.1.1": "Numbered child", "AISubtech-61.1.1": "Orphan"},
    }
    path = tmp_path / "flat.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    try:
        taxonomy.reload_taxonomy(path)
        assert taxonomy.resolve_taxonomy_code("AISubtech-60.1.1") == ("AITech-60.1", "AISubtech-60.1.1")
        # Flattened payloads carry names only.
        assert taxonomy.get_aitech_definition("AITech-60.1") is None
        # A sub-technique without a known parent is never given a guessed one.
        assert taxonomy.resolve_taxonomy_code("AISubtech-61.1.1") == (None, None)
    finally:
        monkeypatch.delenv(taxonomy.TAXONOMY_ENV_VAR, raising=False)
        taxonomy.reload_taxonomy()
