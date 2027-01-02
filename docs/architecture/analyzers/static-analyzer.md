# Static Analyzer

> [!TIP]
> **TL;DR**
>
> The static analyzer runs an ordered, deterministic pipeline covering YAML
> signatures, bounded contextual Python rules, YARA-X, binary and document
> inspection, Unicode concealment, registry redirection, undeclared network
> destinations, dependency pinning, allowed-tools enforcement, and final
> finding refinement. It is an always-on core analyzer
> and requires no external services.

The static analyzer is the primary deterministic detection engine. It combines YAML signature matching, YARA-X rule scanning, Python-based checks, and file inventory analysis to detect security threats without requiring external services.

**What text is scanned in `SKILL.md`.** Agents load a skill's frontmatter into context before the
skill runs, so injection or exfiltration text hidden there matters as much as the body. The core
signature rules, YARA-X and the active-directive rules scan every frontmatter value and comment
except `allowed-tools` (tool-permission grammar, covered by the capability checks), as well as the
instruction body, and report real line numbers. Values are scanned as the loader parses them, so
YAML aliases and merge keys, escape sequences, `!!binary` scalars and values folded over several
lines are checked in their decoded form. Optional rule packs enabled with `--rule-packs` (for
example `atr` and `promptguard`) scan the body only.

<small>Source: [`skill_scanner/core/analyzers/static.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/analyzers/static.py)</small>

## Analysis Flow

The `analyze()` method performs scanning and post-processing in the following
order. Manifest and consistency checks require a complete manifest; YARA runs
only when its scanner is enabled and available.

```mermaid
flowchart TD
    S01["Manifest validation"] --> S02["Instruction signatures"]
    S02 --> S03["Active dynamic execution"]
    S03 --> S04["Hidden HTML instructions"]
    S04 --> S05["Remote acquire + execute"]
    S05 --> S06["Active semantic directives"]
    S06 --> S07["Unicode smuggling"]
    S07 --> S08["Script/code signatures"]
    S08 --> S09["Dynamic sensitive-file access"]
    S09 --> S10["Consistency + allowed tools"]
    S10 --> S11["Registry redirection"]
    S11 --> S12["Undeclared network destinations"]
    S12 --> S13["Dependency pinning"]
    S13 --> S14["Config-file URLs"]
    S14 --> S15["Referenced files"]
    S15 --> S16["Binary files"]
    S16 --> S17["Hidden files"]
    S17 --> S18["ASCII smuggling"]
    S18 --> S19["Unicode-obfuscated instructions"]
    S19 --> S20["File inventory"]
    S20 --> S21["PDF documents"]
    S21 --> S22["Office documents"]
    S22 --> S23["Homoglyphs"]
    S23 --> S24["YARA-X"]
    S24 --> S25["Asset signatures"]
    S25 --> S26["Disabled-rule filter"]
    S26 --> S27["Test-credential filter"]
    S27 --> S28["Deduplication"]
    S28 --> S29["Unreferenced-script context"]
    S29 --> S30["Core-signature refinement"]
```

Each pass targets a different aspect of the skill package:

| Stage | Method | What it checks |
|---|---|---|
| Manifest | `_check_manifest()` | Skill name, description, frontmatter integrity |
| Instruction body | `_scan_instruction_body()` | SKILL.md content against signature rules |
| Active dynamic execution | `check_active_dynamic_execution()` | Bounded active-context `eval`/`exec` and reviewed process-launch APIs |
| Hidden HTML | `check_active_hidden_html()` | Active concealed instructions in HTML comments/elements |
| Hidden HTML shells & droppers | `check_active_html_and_dropper_rules()` | Shell/exfil/encryption commands concealed in HTML comments (`HIDDEN_HTML_SHELL_PAYLOAD`) and untrusted ephemeral/preview/tunnel/paste/raw-IP prerequisite droppers (`UNTRUSTED_PREVIEW_DOMAIN_DROPPER`), using `DirectiveScope` |
| Remote acquire/execute | `check_active_remote_execution()` | Active remote payload acquisition joined to execution |
| Semantic directives | `check_active_semantic_directives()` | Mandatory helper execution, persistence, and sensitive-data exfiltration instructions |
| Unicode smuggling | `check_unicode_smuggling()` | Active Unicode tag-character smuggling |
| Script scanning | `_scan_scripts()` | Python/bash/other scripts against signatures |
| Dynamic sensitive access | `_check_dynamic_sensitive_file_access()` | Dynamic glob/enumeration of credential and configuration paths |
| Consistency | `_check_consistency()` | Mismatch between manifest claims and behavior, including allowed-tools enforcement |
| Registry redirection | `check_registry_redirect()` | Package-manager commands, registry environment variables, config files (`.npmrc`, `pip.conf`, `.cargo/config.toml`, ...) and config-file writes that point npm/yarn/pnpm, pip/uv, Go, Cargo, RubyGems, NuGet or Docker at a non-default registry host (`SUPPLY_CHAIN_REGISTRY_REDIRECT`) |
| Git settings | `check_git_config()` | Settings in a packaged `.git/config` that make Git run a command, such as `core.fsmonitor`, `core.sshCommand`, filters and shell aliases. Settings that Git LFS, Husky and credential helpers write are not reported (`GIT_CONFIG_COMMAND_EXECUTION`) |
| Undeclared network destinations | `check_undeclared_network_destination()` | Literal HTTP(S) hosts in scripts that SKILL.md, other Markdown and the manifest description never visibly name (`UNDECLARED_NETWORK_DESTINATION`) |
| Dependency pinning | `_check_dependency_pinning()` | Unpinned dependencies in `requirements*.txt`, `pyproject.toml`, `setup.cfg`, `setup.py`, `Pipfile`, manifest metadata, and `package.json` (`^1.2.3`/`~1.2.3`/`>=1`/`*`/dist-tags are MEDIUM; `1.x`/`1.2.*` are LOW). Suppressed per ecosystem when a lockfile freezes that ecosystem's versions: Python lockfiles silence PyPI entries, JavaScript lockfiles silence npm entries |
| Config file URLs | `_scan_config_files()` | URLs in config/settings/TOML files classified via the shared `url_classifier` |
| Referenced files | `_scan_referenced_files()` | Files mentioned in SKILL.md instructions |
| Binary files | `_check_binary_files()` | Extension/magic mismatch, archive detection, unknown binaries |
| Hidden files | `_check_hidden_files()` | Dotfiles, `__pycache__`, policy-allowed exceptions |
| ASCII smuggling | `_check_ascii_smuggling()` | Unicode tag blocks that conceal ASCII payloads |
| Unicode-obfuscated instructions | `_check_unicode_obfuscated_instructions()` | Bounded normalization of active obfuscated instruction text |
| File inventory | `_check_file_inventory()` | Package anomalies (file count, types, sizes) |
| PDF documents | `_check_pdf_documents()` | Structural analysis via pdfid for suspicious elements |
| Office documents | `_check_office_documents()` | VBA macros and suspicious OLE indicators |
| Homoglyphs | `_check_homoglyph_attacks()` | Unicode homoglyph attacks in code files |
| YARA | `_yara_scan()` | YARA-X rule matches across all eligible files |
| Asset files | `_scan_asset_files()` | Non-script assets against signature rules |
| Disabled-rule filter | `_is_rule_enabled()` | Removes findings disabled by CLI, YARA mode, or policy |
| Test-credential filter | `_is_known_test_credential()` | Removes configured test/placeholder credential findings |
| Deduplication | `_dedupe_findings()` | Collapses overlapping findings when policy enables it |
| Context annotation | `_annotate_unreferenced_script_context()` | Adds unreferenced executable context to existing findings |
| Signature refinement | `refine_core_signature_findings()` | Applies bounded package-local dataflow and file-role refinement to broad core signature candidates |

## Rule Sources

### YAML Signatures

<small>Source: [`skill_scanner/data/packs/core/signatures/`](https://github.com/cisco-ai-defense/skill-scanner/tree/main/skill_scanner/data/packs/core/signatures/)</small>

Loaded by `RuleLoader` ([`skill_scanner/core/rules/patterns.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/rules/patterns.py)), each `SecurityRule` includes:

- `id` -- unique rule identifier
- `category` -- maps to `ThreatCategory` enum
- `severity` -- maps to `Severity` enum
- `patterns` -- list of regex patterns (compiled at load time)
- `exclude_patterns` -- optional patterns that suppress matches
- `file_types` -- optional file type scope (e.g., python-only rules)
- `description` and `remediation` -- human-readable context

Signature files cover: command injection, data exfiltration, hardcoded secrets, obfuscation, privilege escalation, and more.

### YARA Rules

<small>Source: [`skill_scanner/data/packs/core/yara/`](https://github.com/cisco-ai-defense/skill-scanner/tree/main/skill_scanner/data/packs/core/yara/)</small>

Scanned by `YaraScanner` ([`skill_scanner/core/rules/yara_scanner.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/rules/yara_scanner.py)). YARA rules detect complex multi-pattern threats that are difficult to express as individual regex signatures, such as tool chaining, system manipulation, and prompt injection.

`StaticAnalyzer` then drops matches that are harmless at their exact position: a name in inline code in a document, a link that is only `javascript:void(0)`, a comment, or an `rm` of caches and temporary files ([`yara_match_scope.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/rules/yara_match_scope.py)). Other text on the line does not count, because the author of a skill chooses it.

### Python-Based Checks

<small>Sources: [`skill_scanner/data/packs/core/python/`](https://github.com/cisco-ai-defense/skill-scanner/tree/main/skill_scanner/data/packs/core/python/) and [`skill_scanner/core/rules/`](https://github.com/cisco-ai-defense/skill-scanner/tree/main/skill_scanner/core/rules/)</small>

Programmatic checks are declared in `pack.yaml` and implemented in reusable
pack modules, bounded contextual rule helpers, and analyzer-owned passes. They
handle logic that requires more than regex matching, such as trigger quality,
manifest validation, allowed-tools enforcement, active instruction context,
and analyzability scoring. The closed-world manifest inventory now explicitly
accepts these four added Python/static rule IDs:

- `ACTIVE_REMOTE_ACQUIRE_EXECUTE`
- `MANDATORY_AUTOMATIC_HELPER_EXECUTION`
- `ACTIVE_OS_PERSISTENCE_DIRECTIVE`
- `ACTIVE_SENSITIVE_EXFILTRATION`
- `HIDDEN_HTML_SHELL_PAYLOAD`
- `UNTRUSTED_PREVIEW_DOMAIN_DROPPER`

#### Example headings

The active-intent checks skip text under headings such as `## Examples` and
`## Reference`. They do not skip text that the skill tells the agent to carry
out. `Run this snippet immediately:` makes the rest of its paragraph and the
next block active, whatever the heading says. An order that points back, such as
`Run the snippet above`, makes the block before it active.

Quoted orders, prohibitions ("Do not run this") and orders reported as an attack
stay sample text. So does an order that calls its target an example, unless it
is urgent. The shared logic is in
[`operative_directive.py`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/rules/operative_directive.py).

### Pack Manifest

<small>Source: [`skill_scanner/data/packs/core/pack.yaml`](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/data/packs/core/pack.yaml)</small>

The pack manifest registers all rule sources and metadata for the core detection pack.

## Detection Coverage

- Prompt injection
- Command/code injection
- Data exfiltration
- Obfuscation (encoding tricks, steganography patterns)
- Hardcoded credentials and secrets
- Archive/binary risks
- Tool mismatch and manifest consistency
- Supply-chain risk from unpinned dependencies and package-registry redirection
- Script network destinations the documentation never discloses
- Suspicious/tunnel URLs in configuration files
- Hidden file and dotfile risks
- Document-embedded threats (PDF, Office macros)
- Unicode homoglyph attacks
- File inventory anomalies

## Policy-Aware Behavior

Static analysis behavior is shaped by several policy sections:

- **Rule scoping** (`rule_scoping`) -- file and path inclusion, documentation-path demotion/suppression
- **Docs demotion** -- findings in doc paths can be suppressed or severity-demoted
- **File classification** -- inert/structured/archive extension lists control binary check behavior
- **Severity overrides** -- promote or demote specific rules
- **Disabled rules** -- skip individual rule IDs entirely
- **Credential policy** -- known test values are filtered from hardcoded secret findings
- **Deduplication** -- overlapping findings from multiple scan passes are collapsed when enabled
- **Trusted reference domains** (`llm_analysis.trusted_reference_domains`) -- registry redirects and undeclared destinations whose host is on, or below, a listed domain are demoted to LOW

## Custom Rules

- Validate custom signature sets with `skill-scanner validate-rules`
- Supply additional YARA rules at runtime with `--custom-rules` (applies to YARA scanning only, not YAML signatures)

## Related Pages

- [Writing Custom Rules](writing-custom-rules.md)
- [Custom Policy Configuration](../../user-guide/custom-policy-configuration.md)
- [Binary Handling](../binary-handling.md)
