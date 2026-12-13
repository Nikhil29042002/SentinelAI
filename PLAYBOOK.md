# Security response playbook

| Signal | Investigate | Recovery |
|---|---|---|
| Override, jailbreak or context block | Match trace ID and reason. Check changes in counts against request volume. | Reproduce with synthetic text. Add a denial test and a benign counterexample before changing policy. |
| Suspected disclosure | Pause affected model traffic. Restrict access to affected records. Notify the data owner. | Revoke exposed credentials if necessary. Add synthetic input and output fixtures and verify both before restoring traffic. |
| Unsafe output | Check the model version and decision. Keep the original output out of tickets. | Reproduce with a stub and confirm the gateway suppresses the entire response. |
| 503 or missing traces | Check Ollama availability and the stdout collector. Compare IDs on one valid and one rejected request. | Restore the dependency, rerun tests and confirm a corresponding event for each request. |

Record time, trace ID, rule, impact, remediation and test result. Never paste private prompts into issues.
