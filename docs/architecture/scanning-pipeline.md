# Scanning Pipeline

> [!TIP]
> **TL;DR**
>
> Scans run deterministic analyzers first (static, bytecode, pipeline,
> correlation, behavioral, VirusTotal, AI Defense, trigger), apply bounded CEL
> decisions to typed facts, and only then run optional LLM analyzers with Phase
> 1 context. Post-processing applies policy overrides, analyzability scoring,
> and deduplication before producing the final report.

This page describes the execution pipeline inside `SkillScanner`.

<small>Source: [`skill_scanner/core/scanner.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/scanner.py)</small>

## Pipeline Overview

```mermaid
flowchart TD
    subgraph load [Load and Pre-process]
        L1["SkillLoader.load_skill()"] --> L2["ContentExtractor.extract_skill_archives()"]
        L2 --> L3["Merge extracted files into Skill model"]
    end

    subgraph phase1 [Phase 1: Non-LLM Analyzers]
        P1_STATIC["Static Analyzer"]
        P1_BYTECODE["Bytecode Analyzer"]
        P1_PIPELINE["Pipeline Analyzer"]
        P1_CORRELATION["Correlation Analyzer"]
        P1_BEHAVIORAL["Behavioral Analyzer"]
        P1_VT["VirusTotal Analyzer"]
        P1_AID["AI Defense Analyzer"]
        P1_TRIGGER["Trigger Analyzer"]
    end

    subgraph decision [Phase 1.5: Typed CEL Decision Layer]
        FACTS["Project bounded ScanFacts v1"] --> CEL["CEL keep / would-suppress / suppress / fallback"]
    end

    subgraph phase2 [Phase 2: LLM Analyzers with Enrichment]
        ENRICH["Build enrichment context from Phase 1"] --> P2_LLM["LLM Analyzer"]
        ENRICH --> P2_META["Meta Analyzer"]
    end

    subgraph postproc [Post-Processing]
        PP1["Suppress VT-validated binary findings"]
        PP1 --> PP2["Enforce disabled_rules"]
        PP2 --> PP3["Apply severity overrides"]
        PP3 --> PP4["Compute analyzability score"]
        PP4 --> PP5["Generate analyzability findings"]
        PP5 --> PP6["Normalize / deduplicate findings"]
        PP6 --> PP7["Annotate co-occurrence metadata"]
        PP7 --> PP8["Attach policy fingerprint"]
    end

    subgraph output [Output]
        R1["Build ScanResult"]
        R1 --> R2["Reporter: summary / JSON / Markdown / table / SARIF / HTML"]
    end

    load --> phase1
    phase1 --> decision
    decision --> phase2
    phase2 --> postproc
    postproc --> output
```

## Stage 1: Load and Pre-process

1. **Load skill package** via `SkillLoader`:
   - Validate skill directory and locate metadata file (`SKILL.md` by default, or `--skill-file`)
   - When `--lenient` is set and no `SKILL.md` exists, fall back to scanning `.md` files in the directory as instruction bodies (supports non-Codex/Cursor formats such as Claude Code commands)
   - Parse frontmatter (name, description, metadata)
   - Discover files recursively (from `.git` folders only hooks, scripts and config files with commands)
   - Classify file types (python, bash, markdown, binary, other)
   - Add the code cells of a Jupyter notebook as `<notebook>!/cells.py`, its `%%bash` cells and `!` lines as `<notebook>!/shell_magics.sh`, and Python cells that cannot be parsed as `<notebook>!/unparsed_cells.py`
   - Add the decoded text of a Python file that declares an encoding in which Python reads other code than the file shows (`# coding: utf-7`) as `<file>!/decoded-<encoding>.py`. Both texts are analyzed, and `UNUSUAL_SOURCE_ENCODING` reports the declaration
   - Extract referenced file hints from instruction content

2. **Extract archives** via `ContentExtractor`:
   - Process any archive files (ZIP, tar, etc.) embedded in the skill
   - Generate extraction findings for issues detected during extraction (zip bombs, path traversal attempts)
   - Merge extracted files back into the `Skill` model so analyzers see all content

## Stage 2: Phase 1 Analyzers (Non-LLM)

All non-LLM analyzers run in this phase. This includes both core analyzers (enabled by policy) and optional analyzers (enabled by flags/API params). The distinction between "core" and "optional" is about how they are constructed, not when they run.

**Core analyzers** (built by `build_core_analyzers`, gated by `policy.analyzers.*`):
- Static analyzer
- Bytecode analyzer
- Pipeline analyzer
- Correlation analyzer (disabled by the permissive preset)

**Optional analyzers** (added by `build_analyzers` when flags are set):
- Behavioral analyzer
- VirusTotal analyzer
- AI Defense analyzer
- Trigger analyzer

During Phase 1, the scanner also collects:
- **Validated binary files** from the VirusTotal analyzer (used to suppress duplicate findings later)
- **Unreferenced scripts** from the static analyzer (passed as enrichment context to LLM analyzers)

**When an analyzer crashes**, in this phase or in Phase 2, the findings of the others are kept. The result also gets a HIGH `SKILL_SCAN_FAILED` finding that names the analyzer, so the skill is not reported as safe, and `scan_complete` is `false`. `scan` then exits with 1 even without a gate option.

## Stage 3: Typed CEL Decision Layer

After exact candidate deduplication and finding-contract validation, the
scanner projects bounded analyzer-owned facts into
`skill_scanner.semantic.v1.ScanFacts`. CEL can gate only an existing candidate;
it cannot create findings or change rule ID, category, or severity. Incomplete
projections and runtime errors fail open. So does a Phase 1 analyzer that failed:
its facts are then missing rather than absent, and every candidate is kept.

Balanced/default and strict policies run CEL in `shadow`; permissive runs it
`off`. Every bundled gate currently has per-rule `rollout: shadow`, so no
bundled finding is suppressed until a rule is separately qualified and
promoted. See [CEL Decision Layer](cel-decision-layer.md).

## Stage 4: Phase 2 Analyzers (LLM with Enrichment)

LLM and meta analyzers are deferred to Phase 2 so they can receive enrichment context built from Phase 1 results. An analyzer is deferred if its name is `llm_analyzer` or `meta_analyzer`.

**Enrichment context** includes:
- File inventory (total files, type distribution, unreferenced scripts)
- Magic mismatches detected in Phase 1
- Top critical/high severity static findings (up to 10 summaries)

This context is passed via `set_enrichment_context()`, giving the LLM a structured picture of what deterministic analysis already found.

After LLM analysis, the scanner captures the skill-level LLM assessment and primary threats for inclusion in scan metadata.

## Stage 5: Post-Processing

Between analysis and reporting, the scanner runs a series of normalization and policy enforcement steps:

1. **VirusTotal suppression** -- `BINARY_FILE_DETECTED` findings are removed for files that VirusTotal has validated
2. **Disabled rules enforcement** -- Findings matching `policy.disabled_rules` are stripped across all analyzers
3. **Severity overrides** -- `policy.severity_overrides` are applied, promoting or demoting finding severities
4. **Analyzability scoring** -- `compute_analyzability()` evaluates how much of the skill content could actually be inspected
5. **Analyzability findings** -- Fail-closed posture: `UNANALYZABLE_BINARY` (per-file) and `LOW_ANALYZABILITY` (aggregate) findings are generated for opaque content
6. **Finding normalization** -- Duplicate findings are merged based on policy-controlled dedup settings. An LLM finding that cites a deterministic one stays separate and is linked to it through `metadata.linked_deterministic_rule_ids` and `metadata.linked_llm_rule_ids`
7. **Co-occurrence metadata** -- Same-path rule co-occurrence annotations are attached (policy-controlled via `finding_output`)
8. **Policy fingerprint** -- Traceability metadata (policy hash, LLM assessment if available) is attached to findings

## Stage 6: Cleanup and Result

- Temporary extraction directories are always cleaned up, even if an analyzer raises an exception
- A `ScanResult` is built with findings, timing, analyzer names, analyzability score/details, and scan metadata

## Stage 7: Reporting

The `ScanResult` (or `Report` for multi-skill scans) is passed to a reporter:

| Format | Reporter | Notes |
|---|---|---|
| summary | (built-in) | Human-readable console output |
| json | `JSONReporter` | Machine-readable, supports `pretty` option |
| markdown | `MarkdownReporter` | Supports `detailed` option |
| table | `TableReporter` | Tabular console output |
| sarif | `SARIFReporter` | Static Analysis Results Interchange Format |
| html | `HTMLReporter` | Styled HTML report |

## Multi-Skill Scanning

When scanning a directory of skills via `scan_directory()`, additional steps run after individual skill scans:

- **Description overlap detection** -- `TRIGGER_OVERLAP_*` findings for skills with similar descriptions
- **Cross-skill analysis** -- `CrossSkillScanner.analyze_skill_set()` checks for data relay patterns, shared external URLs, complementary triggers, and shared suspicious patterns across the skill set

These are controlled by the `--check-overlap` flag in `scan-all`.

Skills are scanned one after another. An analyzer keeps the error of its last scan on itself, so use one scanner per thread to scan in parallel.

## Control Plane Inputs

| Source | Controls |
|---|---|
| CLI flags | Analyzer toggles, output format, policy preset, rule-pack paths, and CEL mode |
| API request body | Same as CLI, plus upload and batch parameters |
| Policy preset/YAML | Thresholds, disabled rules, severity overrides, analyzer toggles, and CEL mode |
| Environment variables | LLM provider credentials, VirusTotal API key, AI Defense URL/key, custom taxonomy paths |

## Related Pages

- [Architecture Overview](index.md) -- High-level system layout and component reference
- [Analyzers Overview](analyzers/index.md) -- Capability matrix and deep dives for each analyzer
- [Analyzer Selection Guide](analyzers/meta-and-external-analyzers.md) -- Choose which optional analyzers to enable
- [Features](../features/index.md) -- Feature catalog with pipeline diagram
