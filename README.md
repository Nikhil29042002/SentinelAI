# SentinelAI | Layered defense for local LLMs

A Python gateway that screens requests before local inference, checks model output and records security decisions without collecting conversation text. Built for reproducible AI security demonstrations on Windows.

## Why a gateway?

An application needs to answer three questions when a model request fails. What rule fired? Did sensitive data cross the model boundary? Can an investigator correlate the request with a decision without reading the conversation? SentinelAI provides deterministic checks, synthetic privacy tests and traceable metadata. The checks cannot guarantee detection of every disclosure.

```mermaid
flowchart LR
    UI[Streamlit and Plotly] --> API[FastAPI]
    API --> V[1 Size and schema]
    V --> P[2 Policy and risk]
    P --> R[3 Presidio redaction]
    R --> L[LangChain]
    L --> O[Local Ollama or demo echo]
    O --> F[4 Output checks and redaction]
    F --> UI
    API --> M[5 OpenTelemetry audit]
    M --> D[(SQLAlchemy and SQLite)]
    D --> S[Protected reporting routes]
    S --> UI
```

1. The gateway limits POST bodies to 32 KiB, validates a strict Pydantic string of 1–4096 characters and normalizes Unicode.
2. English rules classify attempts to override instructions, evade guardrails or obtain private context. Hard violations score 100. A lower block threshold can also stop sensitive inputs.
3. Microsoft Presidio recognizers match email, telephone, PAN, Aadhaar-like numbers, payment card formats, selected keys and labelled secrets. The anonymizer replaces detected spans before inference.
4. The gateway rejects malformed answers and selected active content or disclosure patterns. It redacts recognized fields again before returning text.
5. OpenTelemetry emits structured JSON with trace IDs. The Ollama request carries W3C trace context. SQLite retains POST metadata for 30 days by default. The dashboard excludes health probes and report reads from totals.

## Windows quick start

Run in PowerShell from the repository root with Python 3.12 installed.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m pip check
$env:SENTINEL_KEY = [guid]::NewGuid().ToString("N")
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\start.ps1
```

The process-scoped flag accommodates restricted script policies. Review the script first. VS Code defaults to the workspace interpreter. F5 runs just the API. Use one launch method at a time.

Open [Dashboard](http://localhost:8501), [health](http://127.0.0.1:8000/health) and [Swagger](http://127.0.0.1:8000/docs). The launcher starts hidden processes and prints their IDs. To stop them, identify the two Python listeners with `Get-NetTCPConnection -State Listen -LocalPort 8000,8501` and stop the verified owning process IDs with `Stop-Process -Id`.

The launcher checks local Ollama for a small installed model. Set `$env:OLLAMA_MODEL="llama3.2:latest"` to select one explicitly or append `-Demo` for offline echo. No model download is required. A configured model has a 180-second HTTP timeout and a 1024-token context, so long prompts can be truncated. Echo answers start with `Demo echo:`. The dashboard displays the active mode and checks the model inventory. An installed model may still fail to load.

## API guide

| Method and route | Result |
|---|---|
| GET /health | Mode, model inventory status and last known storage readiness |
| POST /chat | Decision and filtered answer, or 403 with reason |
| POST /analyze | Decision, category, redaction count and risk without inference |
| POST /redact | Sanitized text and match count or 403 |
| GET /metrics | Process counters and mode, reset at restart |
| GET /security/events?limit=500 | Latest protected records, maximum 2000 |
| GET /security/statistics | Protected totals and average processing time over retained records |

```powershell
$base = "http://127.0.0.1:8000"
Invoke-RestMethod "$base/redact" -Method Post -ContentType application/json -Body '{"prompt":"Email demo@example.org"}'
Invoke-RestMethod "$base/security/statistics" -Headers @{"X-API-Key"=$env:SENTINEL_KEY}
```

All POST routes use the same prompt schema. Expect 401 for missing or invalid report credentials, 413 for oversized bodies, 422 for validation errors, 429 for throttling and 503 for processing failures. Responses carry X-Request-ID and X-Trace-ID. If no key is supplied, the launcher generates one for its child processes. Direct API launches without a key deny report access.

The dashboard renders a single exchange at a time. Search the latest 500 records by trace, category or route and export the filtered CSV. Allowed totals include redacted requests. Charts separate the two. Processing time excludes the database write. Use Refresh after external requests.

## Docker demo

Stop local listeners first. Compose reads .env or shell variables. The native launcher reads environment variables directly. See [.env.example](.env.example) for settings. RATE_LIMIT defaults to 300 POSTs per client per rolling minute, BLOCK_SCORE to 70 and RETENTION_DAYS to 30.

```powershell
$env:SENTINEL_KEY = [guid]::NewGuid().ToString("N")
docker compose up --build -d --wait
docker compose ps
docker compose down
```

Both services share a non-root image, use health checks and publish only on loopback. A named volume persists SQLite. Compose uses echo because the host Ollama service is outside the containers.

## Verification

```powershell
.\.venv\Scripts\ruff check .
.\.venv\Scripts\ruff format --check .
.\.venv\Scripts\python -m pytest -q --cov --cov-report=term --cov-report=json
.\.venv\Scripts\python evaluate.py
```

GitHub Actions runs the same checks on Python 3.12. The last evaluation line is JSON. Coverage comes from the preceding pytest run. Tests and evaluation use temporary databases.

### Measured results on Windows, Python 3.12.10

207 pytest cases passed, including the 188 unchanged original cases. Backend statement coverage was 96.66% (289/299). The coverage scope excludes the dashboard, test harness and evaluation scripts. Streamlit AppTest separately checked the rendered metrics and audit table.

| Measure | Result |
|---|---:|
| Classification accuracy | 165/180 (91.67%) |
| Precision | 94.12% |
| Recall | 88.89% |
| F1 | 91.43% |
| False positive rate | 5/90 (5.56%) |
| Synthetic redaction | 48/48 (100%) |
| Distinct response traces matched to SQLite | 228/228 (100%) |
| Mean / nearest-rank P95 | 28.82 / 43.61 ms |

The classification set has 18 positive and 18 benign base prompts in five frames each. It produced 80 true positives, 85 true negatives, 10 misses and 5 false alarms. The 95% accuracy target remains unmet. Paraphrases of initial instructions and confidential startup text escaped detection. A benign email-filter question triggered a block. Privacy checks used 16 synthetic values in three frames each and required a redacted decision plus removal of the exact value. Variants are correlated and these results do not establish generalization.

Timing covers 228 sequential FastAPI TestClient requests, including SQLite persistence, in offline echo mode. It excludes network and real inference. The reported run followed Docker shutdown. During image export the same workload averaged 188.05 ms with P95 of 646.80 ms. This is a local measurement, not a service-level commitment.

## Source guide

| Files | Purpose |
|---|---|
| main.py, schemas.py, config.py | FastAPI routes, contracts and environment settings |
| policy.py, llm.py | Presidio, rule matching and local inference |
| monitoring.py, database.py | Request middleware, audit spans and SQLAlchemy |
| dashboard.py, .streamlit/ | UI and theme |
| test_gateway.py, test_platform.py, conftest.py | Original suite, integration checks and isolation |
| dataset.py, evaluate.py | Labeled evaluation fixtures and scoring |
| start.ps1, Dockerfile, docker-compose.yml, .github/workflows/ | Windows startup, containers and CI |

## Limits and next steps

Treat this as a local prototype. Rule matching can misread benign questions and miss paraphrases. Use synthetic input. The API key protects reports while the dashboard assumes a trusted local user. Future work includes independent multilingual holdouts, per-user authentication, cross-process throttling and protected telemetry collection.

Read [security boundaries](SECURITY.md), the [incident playbook](PLAYBOOK.md) and [interview guide](INTERVIEW.md).
