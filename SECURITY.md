# Security boundaries

Run SentinelAI on a trusted single-user machine with synthetic prompts. The API accepts local requests and the dashboard uses its own reporting key. Anyone who can reach the dashboard can read its reports. Keep both services bound to loopback. CORS only controls browser access. Do not expose the services through port forwarding.

## Data flow

The server processes plaintext in memory. Presidio pattern recognizers and the anonymizer replace recognized fields before inference and again before returning an answer. LangSmith tracing is disabled around model calls. Do not enable debug logging or external tracing. Check Ollama and host diagnostics separately. Model output remains untrusted text.

SQLite contains only the fields in the Event schema. Console audit output contains those fields and the database readiness flag. Neither store has application-level encryption. Restrict filesystem access. SQLite retention applies at startup and on writes. Queries hide expired rows. Manage redirected logs, backups and exports separately. Rotate the shared reporting key by stopping both processes and starting them with a new SENTINEL_KEY.

## Residual risk

Rules can miss novel phrasing, other languages, unlabelled secrets and fragmented identifiers. Number formats overlap and do not verify identity or card validity. There is no semantic classifier, tool execution or document retrieval. The process-local limiter resets on restart. A database outage permits processing with degraded monitoring. Check health and console audit records before relying on reports.

## Reporting

Use a private channel to the repository owner. Supply the commit, time, trace ID, expected behavior and minimal synthetic reproduction. Never submit real personal data or credentials. Follow [the playbook](PLAYBOOK.md).
