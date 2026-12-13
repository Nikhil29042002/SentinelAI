import json
import os
import time
from collections import Counter
from threading import Lock

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from langchain_core.runnables import RunnableLambda
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import ConsoleSpanExporter, SimpleSpanProcessor
from pydantic import BaseModel, ConfigDict, Field, field_validator

from policy import normalize, redact, violation

app = FastAPI(title="SentinelAI", version="1.0")
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
provider = TracerProvider(sampler=ALWAYS_ON)
provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter(
    formatter=lambda s: json.dumps({"event": "audit", "trace_id": f"{s.context.trace_id:032x}",
                                    "timestamp_ns": s.start_time, **s.attributes}) + "\n")))
tracer = provider.get_tracer("sentinel")
counts = Counter()
lock = Lock()
model = os.getenv("OLLAMA_MODEL")


class Prompt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    prompt: str = Field(min_length=1, max_length=4096)

    @field_validator("prompt")
    @classmethod
    def clean(cls, value):
        value = normalize(value)
        if not value or len(value) > 4096 or any(ord(c) < 32 and c not in "\t\n\r" for c in value):
            raise ValueError("Invalid prompt")
        return value


def generate(text):
    if not model:
        return "Demo echo: " + text
    with httpx.Client(timeout=30, trust_env=False) as client:
        result = client.post("http://127.0.0.1:11434/api/generate",
                             json={"model": model, "prompt": text, "stream": False,
                                   "options": {"num_predict": 512}})
        return result.raise_for_status().json()["response"]


chain = RunnableLambda(generate)


@app.middleware("http")
async def audit(request, call_next):
    start = time.monotonic()
    with tracer.start_as_current_span("http.request") as span:
        tid = f"{span.get_span_context().trace_id:032x}"
        request.state.decision = "other"
        try:
            response = await call_next(request)
        except Exception:
            request.state.decision = "error"
            response = JSONResponse({"detail": "Processing failed"}, 503)
        response.headers["X-Trace-ID"] = tid
        response.headers["Cache-Control"] = "no-store"
        decision = request.state.decision
        span.set_attributes({"decision": decision, "status": response.status_code,
                             "redactions": getattr(request.state, "redactions", 0),
                             "elapsed_ms": round((time.monotonic()-start)*1000, 2)})
        with lock:
            counts[decision] += 1
        return response


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    request.state.decision = "invalid"
    return JSONResponse({"detail": "Invalid request"}, 422)


@app.get("/metrics")
def metrics():
    with lock:
        return {"mode": "ollama" if model else "echo", "counts": dict(counts)}


@app.post("/chat")
def chat(data: Prompt, request: Request):
    def deny(reason):
        request.state.decision = reason
        return JSONResponse({"decision": "blocked", "reason": reason}, 403)

    reason = violation(data.prompt)
    if reason:
        return deny(reason)
    safe, n = redact(data.prompt)
    request.state.redactions = n
    answer = chain.invoke(safe)
    if not isinstance(answer, str) or not answer.strip() or len(answer) > 16384:
        return deny("invalid_output")
    if violation(answer, output=True):
        return deny("unsafe_output")
    clean, m = redact(answer)
    request.state.redactions += m
    request.state.decision = "redacted" if n+m else "allowed"
    return {"decision": request.state.decision, "answer": clean}
