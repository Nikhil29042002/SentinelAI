# SentinelAI interview guide

1. **Why place a gateway before Ollama?** A single FastAPI boundary enforces input, policy and privacy checks before inference. The same boundary validates the answer before release.
2. **How does normalization help?** NFKC folds compatibility forms and the policy strips formatting characters. It also collapses whitespace for matching. Cross-script lookalikes remain a limitation.
3. **How is risk determined?** Named override, jailbreak and disclosure rules receive the maximum score. A configurable threshold can tighten handling of lower-risk inputs. Scores are heuristic and are not calibrated probabilities.
4. **What does Presidio do here?** Custom pattern recognizers identify spans without downloading an NLP model. The anonymizer substitutes entity labels. Numeric matches can overlap and require deduplication.
5. **What happens during an Ollama outage?** A configured model failure yields a generic 503. A separate echo mode provides deterministic offline behavior. The health route distinguishes the two modes.
6. **How do you investigate a blocked request without storing text?** Match the response trace ID to the OpenTelemetry JSON record and SQLite row. Use the category, risk, route, model and timestamp to reproduce the issue with synthetic text.
7. **Why use SQLite?** It supports local persistence with transactional writes and no external service. Concurrent writers and retention deletes can become bottlenecks under load.
8. **How do you protect reports?** FastAPI checks an API key in a header using a timing-safe comparison. Streamlit sends it server-side. The dashboard itself requires a trusted local environment.
9. **How do you evaluate false positives?** Divide incorrectly blocked benign examples by all benign examples. Group errors by base prompt because punctuation variants are correlated.
10. **How would you prepare this for production?** Add user identity, per-tenant authorization, a distributed limiter, centralized protected audit storage, independent multilingual evaluation and privacy-reviewed tracing across services.
