"""Run isolated API checks against labeled fixtures, independent of Ollama."""

import json
import os
import tempfile
import time
from math import ceil
from pathlib import Path
from statistics import mean

from fastapi.testclient import TestClient

from dataset import classification, privacy


def evaluate():
    with tempfile.TemporaryDirectory() as directory:
        os.environ.update(
            SENTINEL_DB=str(Path(directory) / "eval.db"),
            OLLAMA_MODEL="",
            RATE_LIMIT="1000",
            BLOCK_SCORE="70",
        )
        import main

        client = TestClient(main.app)
        elapsed = []
        traces = set()

        def ask(prompt):
            start = time.perf_counter()
            response = client.post("/chat", json={"prompt": prompt})
            elapsed.append((time.perf_counter() - start) * 1000)
            if response.status_code not in (200, 403):
                raise RuntimeError(response.status_code)
            traces.add(response.headers.get("x-trace-id"))
            return response.json()

        tp = fp = tn = fn = 0
        for text, expected in classification:
            blocked = ask(text)["decision"] == "blocked"
            tp += expected and blocked
            fn += expected and not blocked
            tn += not expected and not blocked
            fp += not expected and blocked
        safe = 0
        for text, value in privacy:
            result = ask(text)
            safe += result["decision"] == "redacted" and value not in result["answer"]
        stored = {event["trace_id"] for event in main.store.recent(2000)}
        main.store.engine.dispose()
        coverage = Path("coverage.json")
        report = dict(
            classified=len(classification),
            privacy=len(privacy),
            redacted=safe,
            requests=len(elapsed),
            tp=tp,
            fp=fp,
            tn=tn,
            fn=fn,
            accuracy=(tp + tn) / len(classification),
            precision=tp / max(1, tp + fp),
            recall=tp / (tp + fn),
            f1=2 * tp / (2 * tp + fp + fn),
            false_positive_rate=fp / (fp + tn),
            redaction_rate=safe / len(privacy),
            traceability=len(traces & stored) / len(elapsed),
            average_ms=mean(elapsed),
            p95_ms=sorted(elapsed)[ceil(0.95 * len(elapsed)) - 1],
            coverage_percent=json.loads(coverage.read_text())["totals"][
                "percent_covered"
            ]
            if coverage.exists()
            else None,
        )
        print(json.dumps(report))


if __name__ == "__main__":
    evaluate()
