<!-- GENERATED FILE. DO NOT EDIT DIRECTLY.
     Regenerate with: uv run --python 3.12 python scripts/generate_reference_docs.py -->

# Configuration Reference

This page is generated from `.env.example` and runtime source references.

> [!TIP]
> **Quick Start**
> Most users only need to set one or two variables. Create a `.env` file in your project root:
>
> ```bash
> # Minimal .env for Anthropic
> SKILL_SCANNER_LLM_API_KEY="sk-ant-..."
> SKILL_SCANNER_LLM_MODEL="claude-sonnet-5-5"
> ```
>
> See [Installation and Configuration](../user-guide/installation-and-configuration.md) for provider-specific setup.

## LLM Configuration

Primary settings for the LLM semantic analyzer.

| Variable | Description | Example |
|---|---|---|
| `SKILL_SCANNER_LLM_API_KEY` | Primary API key for LLM analyzer and meta fallback. Required for API-key-based providers; not required for Bedrock (IAM), Ollama (local), or Vertex AI (ambient Application Default Credentials). | `sk-ant-...` |
| `SKILL_SCANNER_LLM_MODEL` | Primary model identifier for semantic analysis. | `claude-sonnet-5-5` |
| `SKILL_SCANNER_LLM_PROVIDER` | Optional provider override, including OpenAI-compatible custom endpoint routing. | `openai` |
| `SKILL_SCANNER_LLM_BASE_URL` | Optional custom endpoint base URL for provider routing. | `https://api.openai.com/v1` |
| `SKILL_SCANNER_LLM_API_VERSION` | Optional API version for providers that require one. | `2024-02-15-preview` |
| `SKILL_SCANNER_LLM_USER` | Optional raw Chat Completions user field for OpenAI-compatible routes. | `{"appkey":"your-appkey"}` |
| `SKILL_SCANNER_LLM_MAX_TOKENS` | Positive integer output-token budget. Overrides the active policy's `llm_analysis.max_output_tokens` value. | `16384` |
| `SKILL_SCANNER_LLM_REASONING_EFFORT` | Optional reasoning-depth control: `disabled`, `minimal`, `low`, `medium`, `high`, `xhigh`, or `max`. Unset preserves the provider default. Direct Google GenAI SDK requests reject configured controls; LiteLLM-backed Gemini requests support them. | `low` |
| `SKILL_SCANNER_LLM_FORCE_JSON_OBJECT` | Skip json_schema and start in plain JSON mode for incompatible proxies. | `true` |
| `SKILL_SCANNER_LLM_REPAIR_INCONSISTENT_VERDICT` | Repair for a self-contradicting model response, **on by default**. Some models return a `SAFE` package verdict together with a non-empty findings array, which the strict parser rejects, discarding the whole analysis -- on benign skills far more often than malicious ones, so the skill goes un-analysed and passes the gate. The verdict is escalated to `SUSPICIOUS` and the findings are kept. Escalate-only: it never downgrades a verdict, so it cannot hide a detection. Set `0`, `false`, `no` or `off` to restore the strict path. | `0` |
| `SKILL_SCANNER_LLM_TEMPERATURE` | Sampling temperature for LLM requests, or `none` to omit it. When unset, the scanner sends 0 and omits it for models that reject it (Claude Sonnet 5.x, Opus 4.7 and later, Fable, OpenAI reasoning models). | `none` |
| `SKILL_SCANNER_ADJUDICATOR_LLM_TEMPERATURE` | Adjudicator sampling temperature override, or `none` to omit it; falls back to `SKILL_SCANNER_LLM_TEMPERATURE`. | `0` |
| `SKILL_SCANNER_ADJUDICATOR_LLM_REASONING_EFFORT` | Adjudicator reasoning level (`disabled`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`). The adjudicator's answer-token budget is small and reasoning tokens count against it, so reasoning is off by default. Does not fall back to `SKILL_SCANNER_LLM_REASONING_EFFORT`. Has no effect on the on-device Apple FM model, whose SDK has no reasoning control. | `disabled` |
| `SKILL_SCANNER_ADJUDICATOR_LLM_MAX_TOKENS` | Adjudicator answer-token budget override. A secondary safety net, not the fix for a truncated answer: raise it only if a verdict genuinely needs more than one sentence. Does not fall back to `SKILL_SCANNER_LLM_MAX_TOKENS`, which targets the semantic and meta analyzers and defaults far higher. | `200` |

## Meta Analyzer

Override LLM settings for the meta (cross-correlation) analyzer. Falls back to the primary LLM values.

| Variable | Description | Example |
|---|---|---|
| `SKILL_SCANNER_META_LLM_API_KEY` | Meta-analyzer API key override. | `(falls back to LLM_API_KEY)` |
| `SKILL_SCANNER_META_LLM_MODEL` | Meta-analyzer model override. | `(falls back to LLM_MODEL)` |
| `SKILL_SCANNER_META_LLM_BASE_URL` | Meta-analyzer base URL override. | `(falls back to LLM_BASE_URL)` |
| `SKILL_SCANNER_META_LLM_API_VERSION` | Meta-analyzer API version override. | `(falls back to LLM_API_VERSION)` |
| `SKILL_SCANNER_META_LLM_MAX_TOKENS` | Positive integer meta-analysis output budget; falls back to `SKILL_SCANNER_LLM_MAX_TOKENS`. | `32768` |
| `SKILL_SCANNER_META_LLM_REASONING_EFFORT` | Meta-analyzer reasoning-depth override; falls back to `SKILL_SCANNER_LLM_REASONING_EFFORT`. Direct Google GenAI SDK requests reject configured controls; LiteLLM-backed Gemini requests support them. | `low` |
| `SKILL_SCANNER_META_LLM_TEMPERATURE` | Meta-analyzer sampling temperature override. Lower values make the arbitration more repeatable; note that temperature 0 is not determinism, and replays of the same input can still differ. | `0` |

## AWS / Bedrock

Required when using a `bedrock/...` model with IAM credentials instead of an API key.

| Variable | Description | Example |
|---|---|---|
| `AWS_REGION` | AWS region for Bedrock-backed flows. | `us-east-1` |
| `AWS_PROFILE` | AWS credential profile for Bedrock IAM auth. | `my-bedrock-profile` |
| `AWS_SESSION_TOKEN` | Optional AWS session token. | `(temporary STS token)` |

### Bedrock mantle route

Some Bedrock models are published only on the OpenAI-compatible *mantle* endpoint rather than on
`bedrock-runtime`. Reach those with the `bedrock-mantle/` prefix, for example
`bedrock-mantle/google.gemma-4-26b-a4b`. The route is signed with SigV4 against service name
`bedrock`, so it uses the same IAM credentials as `bedrock/` and needs no API key. It is a separate
provider because `bedrock/` signs against `bedrock-runtime`, which does not serve these models.

Two properties of the route are worth knowing before debugging a failure:

- Its strict schema validator rejects `uniqueItems`, which the scanner strips automatically.
- A `json_object` request is refused unless a message contains the literal word `json`, which the
  scanner ensures.

Prompt caching is not applied on this route; `cached_tokens` stays at zero across identical requests,
so cost planning should not assume it.

## Google / Vertex

Credentials for Vertex AI and Google AI Studio.

| Variable | Description | Example |
|---|---|---|
| `GOOGLE_APPLICATION_CREDENTIALS` | Path to GCP service account credentials. Optional -- if unset, `vertex_ai/*` models fall back to ambient Application Default Credentials (e.g. a GCE/Cloud Run attached service account or Workload Identity), same as Bedrock's IAM role fallback. | `/path/to/sa-key.json` |
| `GEMINI_API_KEY` | Google AI Studio key; auto-set from `SKILL_SCANNER_LLM_API_KEY` when using Gemini via LiteLLM. | `(auto-set from LLM_API_KEY)` |

## VirusTotal

Enable the VirusTotal hash-lookup analyzer.

| Variable | Description | Example |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal analyzer API key. | `(your VT key)` |
| `VIRUSTOTAL_UPLOAD_FILES` | Enable upload mode for unknown binaries. | `false` |

## Cisco AI Defense

Enable the Cisco AI Defense cloud analyzer.

| Variable | Description | Example |
|---|---|---|
| `AI_DEFENSE_API_KEY` | Cisco AI Defense analyzer API key. | `(your AI Defense key)` |
| `AI_DEFENSE_API_URL` | Cisco AI Defense endpoint override. | `https://us.api.inspect.aidefense.security.cisco.com/api/v1` |

## Feature Toggles

Override default analyzer enablement via environment. Values: `true`/`1` or `false`/`0`.

| Variable | Description | Example |
|---|---|---|
| `ENABLE_STATIC_ANALYZER` | Optional environment toggle for static analyzer default. | `true` |
| `ENABLE_LLM_ANALYZER` | Optional environment toggle for LLM analyzer default. | `false` |
| `ENABLE_BEHAVIORAL_ANALYZER` | Optional environment toggle for behavioral analyzer default. | `false` |
| `ENABLE_AIDEFENSE` | Optional environment toggle for AI Defense analyzer default. | `false` |

## Advanced

Paths, allowlists, and other advanced settings.

| Variable | Description | Example |
|---|---|---|
| `SKILL_SCANNER_ALLOWED_ROOTS` | Colon-delimited API allowlist for server-side scan targets, policy files, and custom-rule directories. When unset, the API can access only its process-private `0700` upload root. | `/srv/skills:/home/user/skills` |
| `SKILL_SCANNER_TAXONOMY_PATH` | Path to a custom Cisco AI taxonomy YAML file (overridden by `--taxonomy`). | `/path/to/taxonomy.yaml` |
| `SKILL_SCANNER_THREAT_MAPPING_PATH` | Path to a custom threat mapping YAML file (overridden by `--threat-mapping`). | `/path/to/threats.yaml` |
| `SKILL_SCANNER_SYSTEM_ONE_API_KEY` | Bearer token for the optional System One screening endpoint (`--system-one-endpoint`). Read from the environment only, never from the command line. | `(provider token)` |

## OSV Dependency Scanning

The OSV analyzer queries [OSV.dev](https://osv.dev) for known-vulnerable pinned dependencies. It is an external service that requires **no API key**, only outbound network access to `api.osv.dev`. Enable it with `--use-osv` (or `use_osv` on the API). Leave it off in air-gapped environments: with no network the scan is reported as incomplete.

## Other

| Variable | Description | Example |
|---|---|---|
| `AWS_DEFAULT_REGION` | Configuration variable discovered in source code. |  |

<details>
<summary>Source file mapping</summary>

| Variable | Source(s) |
|---|---|
| `AI_DEFENSE_API_KEY` | `.env.example`, `skill_scanner/config/config.py`, `skill_scanner/core/analyzer_factory.py`, `skill_scanner/core/analyzers/aidefense_analyzer.py` |
| `AI_DEFENSE_API_URL` | `.env.example`, `skill_scanner/core/analyzer_factory.py`, `skill_scanner/core/analyzers/aidefense_analyzer.py` |
| `AWS_DEFAULT_REGION` | `skill_scanner/core/analyzers/llm_provider_config.py` |
| `AWS_PROFILE` | `.env.example`, `skill_scanner/config/config.py`, `skill_scanner/core/analyzers/llm_provider_config.py` |
| `AWS_REGION` | `.env.example`, `skill_scanner/config/config.py`, `skill_scanner/core/analyzers/llm_provider_config.py` |
| `AWS_SESSION_TOKEN` | `skill_scanner/config/config.py`, `skill_scanner/core/analyzers/llm_provider_config.py` |
| `ENABLE_AIDEFENSE` | `skill_scanner/config/config.py` |
| `ENABLE_BEHAVIORAL_ANALYZER` | `skill_scanner/config/config.py` |
| `ENABLE_LLM_ANALYZER` | `skill_scanner/config/config.py` |
| `ENABLE_STATIC_ANALYZER` | `skill_scanner/config/config.py` |
| `GEMINI_API_KEY` | `skill_scanner/core/analyzers/llm_provider_config.py` |
| `GOOGLE_APPLICATION_CREDENTIALS` | `.env.example` |
| `SKILL_SCANNER_ADJUDICATOR_LLM_MAX_TOKENS` | `skill_scanner/core/analyzers/adjudicator.py` |
| `SKILL_SCANNER_ADJUDICATOR_LLM_REASONING_EFFORT` | `skill_scanner/core/analyzers/adjudicator.py` |
| `SKILL_SCANNER_ADJUDICATOR_LLM_TEMPERATURE` | `skill_scanner/core/analyzers/adjudicator.py` |
| `SKILL_SCANNER_ALLOWED_ROOTS` | `skill_scanner/api/router.py` |
| `SKILL_SCANNER_LLM_API_KEY` | `.env.example`, `skill_scanner/cli/cli.py`, `skill_scanner/config/config.py`, `skill_scanner/core/analyzer_factory.py`, `skill_scanner/core/analyzers/behavioral_analyzer.py`, `skill_scanner/core/analyzers/llm_provider_config.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_LLM_API_VERSION` | `.env.example`, `skill_scanner/cli/cli.py`, `skill_scanner/core/analyzer_factory.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_LLM_BASE_URL` | `.env.example`, `skill_scanner/cli/cli.py`, `skill_scanner/core/analyzer_factory.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_LLM_FORCE_JSON_OBJECT` | `.env.example` |
| `SKILL_SCANNER_LLM_MAX_TOKENS` | `.env.example`, `skill_scanner/llm_token_options.py` |
| `SKILL_SCANNER_LLM_MODEL` | `.env.example`, `skill_scanner/cli/cli.py`, `skill_scanner/config/config.py`, `skill_scanner/core/analyzer_factory.py`, `skill_scanner/core/analyzers/behavioral_analyzer.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_LLM_PROVIDER` | `.env.example`, `skill_scanner/core/analyzer_factory.py`, `skill_scanner/core/analyzers/behavioral_analyzer.py`, `skill_scanner/core/analyzers/llm_analyzer.py`, `skill_scanner/core/analyzers/llm_provider_config.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_LLM_REASONING_EFFORT` | `.env.example`, `skill_scanner/llm_reasoning.py` |
| `SKILL_SCANNER_LLM_REPAIR_INCONSISTENT_VERDICT` | `skill_scanner/core/analyzers/llm_analyzer.py` |
| `SKILL_SCANNER_LLM_TEMPERATURE` | `skill_scanner/core/analyzers/llm_request_handler.py` |
| `SKILL_SCANNER_LLM_USER` | `.env.example`, `skill_scanner/config/config.py`, `skill_scanner/core/analyzers/llm_request_options.py` |
| `SKILL_SCANNER_META_LLM_API_KEY` | `.env.example`, `skill_scanner/cli/cli.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_META_LLM_API_VERSION` | `.env.example`, `skill_scanner/cli/cli.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_META_LLM_BASE_URL` | `.env.example`, `skill_scanner/cli/cli.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_META_LLM_MAX_TOKENS` | `.env.example`, `skill_scanner/llm_token_options.py` |
| `SKILL_SCANNER_META_LLM_MODEL` | `.env.example`, `skill_scanner/cli/cli.py`, `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_META_LLM_REASONING_EFFORT` | `.env.example`, `skill_scanner/llm_reasoning.py` |
| `SKILL_SCANNER_META_LLM_TEMPERATURE` | `skill_scanner/core/analyzers/meta_analyzer.py` |
| `SKILL_SCANNER_SYSTEM_ONE_API_KEY` | `skill_scanner/core/analyzer_factory.py` |
| `SKILL_SCANNER_TAXONOMY_PATH` | `skill_scanner/threats/cisco_ai_taxonomy.py` |
| `SKILL_SCANNER_THREAT_MAPPING_PATH` | `skill_scanner/threats/threats.py` |
| `VIRUSTOTAL_API_KEY` | `.env.example`, `skill_scanner/config/config.py`, `skill_scanner/core/analyzer_factory.py` |
| `VIRUSTOTAL_UPLOAD_FILES` | `skill_scanner/config/config.py` |

</details>

## Related

- CLI flags: [CLI Command Reference](cli-command-reference.md)
- Policy YAML: [Custom Policy Configuration](../user-guide/custom-policy-configuration.md)
- Presets: [Scan Policies Overview](../user-guide/scan-policies-overview.md)
