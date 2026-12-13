# SentinelAI response playbook

Use UTC time, request ID and X-Trace-ID. Record the version, route, model, decision, impact and remediation. Never copy private prompts or responses into an issue.

| Signal | Investigate | Recovery |
|---|---|---|
| Override, jailbreak or disclosure block | Compare category counts to request volume and recent releases. | Reproduce with synthetic text. Add a denial case and a benign counterexample. |
| Suspected disclosure | Pause model traffic. Restrict records and notify the owner. | Revoke affected credentials, add synthetic input and output tests and verify redaction before restarting. |
| Unsafe output | Check the model tag and policy version. | Reproduce with a stub and confirm the entire response is suppressed. |
| 503 or missing traces | Check /health, disk access, audit.log and ollama list. | Restore the dependency. Match one valid and one rejected trace to storage. |
| 401 or 429 | Check shared key configuration and local request volume. | Rotate both processes together for suspected key exposure. Let the rolling minute expire for bursts. |

After recovery, rerun pytest and evaluate.py, compare errors to the documented baseline and record the incident timeline.
