# API Server

The Skill Scanner API Server provides a REST interface for uploading and scanning Agent Skills packages, enabling integration with web applications, CI/CD pipelines, and other services.

> [!WARNING]
> **Development Use Only**
> This server is unauthenticated by default. Do not expose it on any interface except localhost -- the APIs can be used for denial-of-wallet attacks on your API keys or denial-of-service via uploaded zipbombs. See [API Operations](api-operations.md#security) for authentication and hardening guidance.

**Technology**: FastAPI with async support &bull; **Endpoints**: 7 REST endpoints &bull; **Docs**: auto-generated Swagger/ReDoc

## Starting the Server

```bash
skill-scanner-api                              # default: localhost:8000
skill-scanner-api --port 8080                  # custom port
skill-scanner-api --reload                     # dev mode with auto-reload
skill-scanner-api --host 127.0.0.1 --port 9000 # custom host + port
```

Or programmatically:

```python
from skill_scanner.api.api_server import run_server

run_server(host="127.0.0.1", port=8000, reload=False)
```

## Endpoints Summary

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | GET | Service metadata and links |
| `/health` | GET | Server status and available analyzers |
| `/scan` | POST | Scan a skill by local directory path |
| `/scan-upload` | POST | Upload a skill ZIP and scan it |
| `/scan-batch` | POST | Start an async batch scan |
| `/scan-batch/{scan_id}` | GET | Poll batch scan status/results |
| `/analyzers` | GET | List all available analyzers |

For full request schemas, parameters, and response formats, see **[API Endpoints Detail](api-endpoints-detail.md)**.

Upload guardrails: max upload `50 MB`, max ZIP entries `500`, max uncompressed size `200 MB`.

## Interactive Documentation

When the server is running, visit:

- **Swagger UI**: `http://localhost:8000/docs`
- **ReDoc**: `http://localhost:8000/redoc`

## Quick Test

The path-based example below requires the server to have been started with
`SKILL_SCANNER_ALLOWED_ROOTS=/path/to`. Without that opt-in, only uploaded ZIPs
inside the API's private upload root are accessible.

```bash
# Verify the server is running
curl http://localhost:8000/health

# Run a basic scan
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"skill_directory": "/path/to/skill"}'
```

For complete request/response examples in curl, Python, and JavaScript, see **[API Endpoints Detail](api-endpoints-detail.md)**. For a quick-lookup table of all endpoints and Pydantic models, see **[API Endpoint Reference](../reference/api-endpoint-reference.md)**.

## Configuration

### Environment Variables

The API server uses the same environment variables as the CLI. The most common ones:

```bash
export SKILL_SCANNER_ALLOWED_ROOTS=/srv/skills:/srv/scanner-config
export SKILL_SCANNER_LLM_API_KEY=your_key
export SKILL_SCANNER_LLM_MODEL=anthropic/claude-sonnet-5-5
export AI_DEFENSE_API_KEY=your_key
```

Filesystem access is deny-by-default. With `SKILL_SCANNER_ALLOWED_ROOTS` unset,
the API can access only its process-private `0700` upload root. Set the variable
before starting the server to allow resolved `skill_directory` or
`skills_directory` targets and file-valued policy or custom-rule paths. Uploaded
ZIPs remain confined to the private upload root.

Server bind settings are controlled by CLI flags (`--host`, `--port`) when launching `skill-scanner-api`. See **[Configuration Reference](../reference/configuration-reference.md)** for the full list of environment variables.

### CORS (for web apps)

To enable CORS, create a wrapper that imports the app from the router module and adds middleware:

```python
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from skill_scanner.api.router import router

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(router)
```

## Performance

- `/scan-batch` runs as a FastAPI background task and is polled by `scan_id`
- Batch status/results are stored in an in-memory bounded cache (`max 1000` entries, `1 hour` TTL)
- `/scan` and `/scan-upload` execute scans via threadpool workers to avoid blocking the event loop
- Throughput depends on analyzer mix, model/provider latency, and uploaded archive size

Each API worker loads packaged policy presets and compiles YARA rules on first use.
Later scans reuse them automatically. Each scan gets its own policy copy, file
limits and metadata. Custom policy files are read on each scan, and YARA rules are
compiled again when a rule file changes. Restart workers after updating packaged
rules or presets.

From a source checkout with the CEL helper installed, run
`uv run python -m scripts.benchmark_api_latency` to measure six in-process requests
per fixture. The script reports the first request and the median of the next five.
Both fixtures share a worker, so only the first starts with empty caches.
Add `--check-parity` to compare API and SDK results on the evaluation skills
instead of measuring latency.

## Next Steps

- **[API Endpoints Detail](api-endpoints-detail.md)** — full request/response schemas for every endpoint
- **[API Operations](api-operations.md)** — CI/CD, Docker, security, monitoring, and troubleshooting
- **[API Rationale](api-rationale.md)** — when to use the API vs CLI/SDK
