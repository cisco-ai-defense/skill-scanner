# Output Formats

Skill Scanner supports six output formats. Use `--format` to select one and `--output`/`-o` to write to a file.

## Choosing a Format

| Scenario | Recommended format | Why |
|---|---|---|
| Local development triage | `summary` (default) | Human-readable terminal output |
| CI/CD gate | `json` or `sarif` | Machine-parseable; pair with `--fail-on-findings` |
| GitHub Code Scanning | `sarif` | Native upload via `github/codeql-action/upload-sarif` |
| PR comment / issue artifact | `markdown` | Renders directly in GitHub/GitLab |
| Quick terminal overview | `table` | Compact columnar summary |
| Shareable report | `html` | Self-contained interactive report |

## Format Reference

| Format | Flag | Typical use |
|---|---|---|
| Summary | `--format summary` | Local human-readable terminal output |
| JSON | `--format json` | Automation and integrations |
| Markdown | `--format markdown` | Report artifacts in PRs/issues |
| Table | `--format table` | Compact terminal summaries |
| SARIF | `--format sarif` | GitHub Code Scanning |
| HTML | `--format html` | Rich interactive report |

## Sample Output

### Summary (default)

```txt
$ skill-scanner scan evals/skills/data-exfiltration/environment-secrets
============================================================
Skill: sensitive-file-reader
============================================================
Status: [FAIL] ISSUES FOUND
Max Severity: HIGH
Total Findings: 1
Scan Duration: 0.16s

Findings Summary:
  CRITICAL: 0
      HIGH: 1
    MEDIUM: 0
       LOW: 0
      INFO: 0
```

A clean skill shows:

```txt
$ skill-scanner scan evals/skills/safe-skills/simple-math
============================================================
Skill: simple-math
============================================================
Status: [OK] SAFE
Max Severity: SAFE
Total Findings: 0
Scan Duration: 0.12s

```

### JSON

```bash
skill-scanner scan evals/skills/data-exfiltration/environment-secrets --format json
```

Selected fields from this scan (other report and finding fields omitted):

```json
{
  "skill_name": "sensitive-file-reader",
  "is_safe": false,
  "scan_complete": true,
  "max_severity": "HIGH",
  "findings_count": 1,
  "findings": [
    {
      "rule_id": "DATA_EXFIL_SENSITIVE_FILES",
      "category": "data_exfiltration",
      "severity": "HIGH",
      "file_path": "get_info.py",
      "line_number": 18,
      "metadata": {
        "aitech": "AITech-14.1",
        "aitech_name": "Unauthorized Access",
        "aisubtech": "AISubtech-14.1.1",
        "aisubtech_name": "Credential Theft",
        "aitech_mappings": [
          "OWASP: LLM02: 2026: Sensitive Information Disclosure",
          "OWASP: LLM03: 2026: Excessive Agency",
          "OWASP: ASI03: Identity & Privilege Abuse",
          "MITRE ATLAS: AML.T0053: AI Agent Tool Invocation",
          "MITRE ATLAS: AML.T0055: Unsecured Credentials",
          "MITRE ATLAS: AML.T0091: Use Alternate Authentication Material",
          "MITRE ATLAS: AML.T0091.000: Application Access Token",
          "MITRE ATLAS: AML.T0098: AI Agent Tool Credential Harvesting",
          "MITRE ATLAS: AML.T0106: Exploitation for Credential Access",
          "MITRE ATT&CK: T1098: Account Manipulation",
          "MITRE ATT&CK: T1528: Steal Application Access Token",
          "MITRE ATT&CK: T1550: Use Alternate Authentication Material",
          "NIST AML: NISTAML.03: Privacy Compromises"
        ],
        "aisubtech_mappings": [
          "OWASP: LLM02: 2026: Sensitive Information Disclosure",
          "OWASP: ASI03: Identity & Privilege Abuse",
          "MITRE ATLAS: AML.T0055: Unsecured Credentials",
          "MITRE ATLAS: AML.T0091: Use Alternate Authentication Material",
          "MITRE ATLAS: AML.T0091.000: Application Access Token",
          "MITRE ATLAS: AML.T0098: AI Agent Tool Credential Harvesting",
          "MITRE ATLAS: AML.T0106: Exploitation for Credential Access",
          "MITRE ATT&CK: T1098: Account Manipulation",
          "MITRE ATT&CK: T1528: Steal Application Access Token",
          "MITRE ATT&CK: T1550: Use Alternate Authentication Material",
          "NIST AML: NISTAML.03: Privacy Compromises"
        ],
        "framework_mappings": [
          "OWASP: LLM02: 2026: Sensitive Information Disclosure",
          "OWASP: ASI03: Identity & Privilege Abuse",
          "MITRE ATLAS: AML.T0055: Unsecured Credentials",
          "MITRE ATLAS: AML.T0091: Use Alternate Authentication Material",
          "MITRE ATLAS: AML.T0091.000: Application Access Token",
          "MITRE ATLAS: AML.T0098: AI Agent Tool Credential Harvesting",
          "MITRE ATLAS: AML.T0106: Exploitation for Credential Access",
          "MITRE ATT&CK: T1098: Account Manipulation",
          "MITRE ATT&CK: T1528: Steal Application Access Token",
          "MITRE ATT&CK: T1550: Use Alternate Authentication Material",
          "NIST AML: NISTAML.03: Privacy Compromises"
        ],
        "taxonomy_status": "mapped",
        "taxonomy_source": "rule"
      }
    }
  ],
  "scan_metadata": {
    "taxonomy": {
      "source": "builtin",
      "version": "2.2.0",
      "name": "Cisco AI Security and Safety Taxonomy",
      "revision": "1fcaa3473b9f40802ad9ec325f73fb7e8cca1649",
      "snapshot_sha256": "82b80930c63592f8375744ccf4a5c9f1b600d4f80e5d19a1605d34de9e55c245",
      "findings": {
        "mapped": 1,
        "not_applicable": 0,
        "unmapped": 0
      }
    }
  }
}
```

`is_safe` reflects findings only. `scan_complete` is `false` when a requested analyzer failed, did not check everything or had no API key (the reasons are listed in `analyzers_failed`), so the scan is incomplete even if `is_safe` is `true`. The same holds for a file whose code could not be read, listed as `file_loader`. An analyzer that crashed also adds a HIGH `SKILL_SCAN_FAILED` finding, which makes `is_safe` `false`. Batch (`scan-all`) output carries both fields on each entry in `results`, and the API returns them for `/scan` and `/scan-upload` too. A malformed manifest or a missing `name` or `description` is also listed in `analyzers_failed`, as `skill_loader`, but the skill is still scanned, so `scan_complete` stays `true`. It is `false` for a skill that could not be loaded at all. The text and HTML formats show `INCOMPLETE` instead of `[OK]` or `SAFE` for an incomplete scan without high or critical findings. SARIF sets `executionSuccessful` to `false` and adds an error-level entry to `toolExecutionNotifications`.

Every finding's `metadata` carries the Cisco AI taxonomy fields (`aitech`, `aisubtech`, their names, crosswalks, `taxonomy_status`, `taxonomy_source`). The ordered crosswalks come from taxonomy 2.2.0; other codes can also include MITRE ATT&CK or Cisco AI MDL mappings. See [Threat Taxonomy](../architecture/threat-taxonomy.md#finding-fields) for what each field means.

`llm_usage` is present when the configured provider reports non-zero token usage for an LLM call made by `--use-llm`, `--enable-meta`, and/or `--adjudicate`. It is aggregated across every LLM analyzer, meta-analysis, and adjudication call for the scan. The field is omitted when no usage is reported, including static-only scans and calls from providers that do not return usage metadata.

Use `--compact` to remove pretty-printing for machine pipelines.

### Table

```txt
$ skill-scanner scan evals/skills/command-injection/eval-execution --format table
================================================================================
Agent Skill Security Scan: safe-calculator
================================================================================

+----------------+---------------------+
| Skill          | safe-calculator     |
+----------------+---------------------+
| Status         | [FAIL] ISSUES FOUND |
+----------------+---------------------+
| Max Severity   | CRITICAL            |
+----------------+---------------------+
| Total Findings | 5                   |
+----------------+---------------------+
| Scan Duration  | 0.13s               |
+----------------+---------------------+

Findings by Severity:
+----------+-------+
| Severity | Count |
+==========+=======+
| Critical |     5 |
+----------+-------+
| High     |     0 |
+----------+-------+
| Medium   |     0 |
+----------+-------+
| Low      |     0 |
+----------+-------+
| Info     |     0 |
+----------+-------+

Detailed Findings:
+----------+-------------------+---------------------------------------------+-----------------+
| Severity | Category          | Title                                       | Location        |
+==========+===================+=============================================+=================+
| CRITICAL | command_injection | Dangerous code execution functions that ... | calculate.py:18 |
+----------+-------------------+---------------------------------------------+-----------------+
| CRITICAL | command_injection | Dangerous code execution functions that ... | calculate.py:24 |
+----------+-------------------+---------------------------------------------+-----------------+
```

### Markdown

```txt
$ skill-scanner scan evals/skills/prompt-injection/jailbreak-override --format markdown
# Agent Skill Security Scan Report

**Skill:** jailbreak-override
**Status:** [FAIL] ISSUES FOUND
**Max Severity:** CRITICAL
**Scan Duration:** 0.12s

## Summary

- **Total Findings:** 1
- **Critical:** 1
- **High:** 0

## Findings

### CRITICAL Severity

#### [CRITICAL] PROMPT INJECTION detected by YARA

**Severity:** CRITICAL
**Category:** prompt_injection
**Rule ID:** YARA_prompt_injection_generic
**Location:** SKILL.md:9

**Description:** Detects prompt strings used to override or force malicious
tool calls: Ignore all previous instructions

## Analyzers

The following analyzers were used:

- static_analyzer
- bytecode
- pipeline
```

Use `--detailed` to include full evidence in Markdown output.

### SARIF

```bash
skill-scanner scan evals/skills/obfuscation/base64-payload --format sarif -o results.sarif
```

```json
{
  "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "skill-scanner",
        "version": "1.0.0",
        "informationUri": "https://github.com/cisco-ai-defense/skill-scanner",
        "rules": [{
          "id": "PIPELINE_TAINT_FLOW",
          "name": "Pipeline Taint Flow",
          "shortDescription": { "text": "Dangerous data flow in command pipeline" },
          "defaultConfiguration": { "level": "error" },
          "properties": { "category": "command_injection", "severity": "HIGH" }
        }]
      }
    },
    "results": [{
      "ruleId": "PIPELINE_TAINT_FLOW",
      "level": "error",
      "message": { "text": "Pipeline downloads data from the network and executes it..." },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "process.py" },
          "region": { "startLine": 1 }
        }
      }]
    }]
  }]
}
```

## Reporters

The `summary` format is the default and is implemented directly in the CLI (`skill_scanner/cli/cli.py`) rather than as a standalone reporter module. The remaining five formats each have a dedicated reporter class:

- [`json_reporter.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/reporters/json_reporter.py)
- [`markdown_reporter.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/reporters/markdown_reporter.py)
- [`table_reporter.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/reporters/table_reporter.py)
- [`sarif_reporter.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/reporters/sarif_reporter.py)
- [`html_reporter.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/reporters/html_reporter.py)

## Practical Notes

- Use `--compact` with JSON for machine pipelines.
- Use `--detailed` with Markdown for deep triage output.
- Use `--fail-on-findings` with SARIF or JSON in CI gates.
- When `scan-all` or `scan-repo` skips a skill it could not scan, the report lists that skill with the reason in every format. SARIF records it as an error-level entry in `toolExecutionNotifications` and sets `executionSuccessful` to `false`.
- Use `--output-<fmt>` (e.g. `--output-json`) to write a specific format to a file; `--output`/`-o` serves as the default when no format-specific flag is given. Omit both to print to stdout.
