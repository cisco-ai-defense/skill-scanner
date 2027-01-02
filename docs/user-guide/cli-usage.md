# CLI Usage

This guide explains practical CLI usage patterns for local scans, CI gates, and policy-driven operation.

> [!TIP]
> **Most Common Command**
> ```bash
> skill-scanner scan ./my-skill
> ```
> Runs the default static analyzers and prints a findings summary. Add `--use-behavioral`, `--use-llm`, or `--policy strict` to deepen the analysis.

## Core Commands

- `skill-scanner scan <skill_directory>`
- `skill-scanner scan-all <skills_directory>`
- `skill-scanner diff <old.json> <new.json>`
- `skill-scanner list-analyzers`
- `skill-scanner validate-rules`
- `skill-scanner generate-policy`
- `skill-scanner configure-policy`
- `skill-scanner interactive`

## Common Workflows

### Local smoke scan

```bash
skill-scanner scan ./my-skill
```

### Recursive CI scan with failure gate

```bash
skill-scanner scan-all ./skills --recursive --fail-on-findings
```

### Compare two scans

`diff` compares two saved JSON results. Use it to fail CI only on new findings.

```bash
skill-scanner scan-all ./skills --recursive --format json --output old.json
# change the skills, then scan again with the same options
skill-scanner scan-all ./skills --recursive --format json --output new.json
skill-scanner diff old.json new.json --fail-on-severity high
```

It shows new, resolved and unchanged findings, and findings whose severity changed. Add
`--format json` for machine-readable output. Without a gate option, `diff` exits with code 0 even when there are new findings. With
`--fail-on-severity` or `--fail-on-findings`, it fails on findings that are new or whose severity went
up. It also fails when the new scan is incomplete.

Two findings match when all of these are the same:

- the skill
- the rule
- the file
- the flagged text and the description, without line numbers and counts

So a finding still matches after its line moves. Matches are counted: a second copy of an accepted
finding is new. Skills match by their path below the two scanned folders, so the checkouts can be in
different places. A skill whose folder moved matches by its name, if only one skill has that name.

Limits:

- If the flagged line, the file name or the rule changes, the finding is new and the old one is
  resolved.
- LLM findings match on the text the model quotes. The model can quote other text, or pick another
  category, in the next run. Expect some LLM findings to show as new and resolved with no change to
  the skill.
- Secrets are redacted in the results. If one secret replaces another of the same type on the same
  line, the finding is unchanged.
- "Resolved" means that the new scan does not report the finding. If the scans used different
  analyzers or policies, it may not have been checked. `diff` warns about this.
- The results do not record the scanner version, the LLM model or the extra rule packs. `diff` cannot
  warn when those differ.

See [Fail Only on New Findings](../github-actions.md#fail-only-on-new-findings) for a CI example.

### Deep analysis profile

```bash
skill-scanner scan ./my-skill \
  --use-behavioral \
  --use-llm \
  --enable-meta
```

### Security reporting (SARIF)

```bash
skill-scanner scan-all ./skills \
  --recursive \
  --format sarif \
  --output results.sarif \
  --fail-on-findings
```

### Policy-based enforcement

```bash
skill-scanner scan ./my-skill --policy strict
skill-scanner scan ./my-skill --policy ./my-org-policy.yaml
```

### CEL decision telemetry

```bash
# Balanced/default and strict already select shadow mode.
skill-scanner scan ./my-skill --cel-mode shadow --format json

# Validate bundled and administrator-approved schema-v2 packs first.
skill-scanner validate-rules --trusted-rule-pack ./org-rules
skill-scanner scan ./my-skill --trusted-rule-pack ./org-rules --cel-mode shadow
```

All bundled CEL gates currently use per-rule `rollout: shadow`, so global
`enforce` mode does not suppress them until individual promotion. ATR remains
optional with `--rule-packs atr` and is outside the current core + CEL release
gate.

### Scanning non-standard skill formats

Use `--lenient` to scan skills that don't follow the Codex/Cursor `SKILL.md` convention (e.g. Claude Code `.claude/commands/*.md`):

```bash
# Scan a directory with .md files but no SKILL.md
skill-scanner scan .claude/commands/deploy --lenient

# Discover all .md-containing directories under a path
skill-scanner scan-all .claude/commands --recursive --lenient

# Use a custom metadata file instead of SKILL.md
skill-scanner scan ./my-skill --skill-file README.md
```

## Choosing Analyzers

Not sure which flags to use? Pick the row that matches your situation:

| Scenario | Suggested flags |
|---|---|
| First test that the CLI works | default analyzers (rules only; add the judge for real use) |
| Your own skills, pre-commit, CI | `--use-llm --policy low-noise --fail-on-severity high` |
| Suspicious third-party skill | `--use-llm --policy balanced --fail-on-severity high` (review MEDIUM+) |
| Little review capacity | `--use-llm --policy quiet --fail-on-severity high` |
| High-stakes review | `--use-llm --llm-decompose --use-behavioral` |
| Binary-heavy package | `--use-virustotal` |

## Exit Code Behavior

- `0`: successful command (or no fail condition triggered)
- `1`: runtime error, or findings at or above the `--fail-on-severity` / `--fail-on-findings` threshold
- `2`: a policy or configuration error, including a requested analyzer (LLM judge, behavioral or
  meta) that cannot be built, for example a missing key or provider extra. It never falls back to
  rules only. The REST API returns HTTP 400 for the same error.

When `--fail-on-findings` is active:

- **`scan`**: exits `1` if `result.is_safe` is false (any CRITICAL or HIGH finding)
- **`scan-all`**: exits `1` if `critical_count > 0` or `high_count > 0` across all scanned skills
- **`diff`**: exits `1` if a CRITICAL or HIGH finding is new or was raised to that level, or if the new scan is incomplete

`diff` exits `2` when a file is missing or is not a usable JSON scan result.

## Detailed Reference

For exhaustive argument tables and full `--help` snapshots, see:

- [CLI Command Reference](../reference/cli-command-reference.md)

## See Also

- [Configuration Reference](../reference/configuration-reference.md) — environment variables for LLM providers, analyzers, and feature toggles
- [Python SDK](python-sdk.md) — embed scanning directly in Python applications
- [API Server](api-server.md) — REST API for upload-driven and CI/CD workflows
