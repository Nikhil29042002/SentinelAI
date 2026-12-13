import os
import secrets

import httpx as httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Security
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from langchain_core.runnables import RunnableLambda
from langsmith import tracing_context

import llm
from config import settings
from database import store
from monitoring import audit, counts, lock
from monitoring import provider as provider
from policy import normalize, redact, violation
from schemas import (
    Analysis,
    Answer,
    Event,
    Health,
    Metrics,
    Prompt,
    Redaction,
    Statistics,
)

app = FastAPI(title="SentinelAI", version="2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.origin],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key"],
)
app.middleware("http")(audit)
model = os.getenv("OLLAMA_MODEL") or None


def generate(text):
    return llm.generate(text, model)


chain = RunnableLambda(generate)


def authorize(
    key: str | None = Security(APIKeyHeader(name="X-API-Key", auto_error=False)),
):
    if not settings.key or not secrets.compare_digest(
        (key or "").encode(), settings.key.encode()
    ):
        raise HTTPException(401, "Authentication required")


protected = [Depends(authorize)]


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse({"detail": "Invalid request"}, 422)


@app.get("/health")
def health() -> Health:
    return Health(
        mode="ollama" if model else "echo",
        model=model or "demo",
        connected=llm.available(model),
        database=store.ready,
    )


@app.get("/metrics")
def metrics() -> Metrics:
    with lock:
        return Metrics(mode="ollama" if model else "echo", counts=dict(counts))


@app.get("/security/events", dependencies=protected)
def events(limit: int = Query(500, ge=1, le=2000)) -> list[Event]:
    return store.recent(limit)


@app.get("/security/statistics", dependencies=protected)
def statistics() -> Statistics:
    return store.statistics()


def assess(data, request):
    state = request.state
    reason = violation(data.prompt)
    safe, n = redact(data.prompt)
    state.redactions = n
    state.category = reason or ("pii" if n else "none")
    state.risk = (
        100
        if reason
        else 25
        if n
        else 55
        if "confidential" in data.prompt.casefold()
        else 0
    )
    if state.risk >= settings.threshold:
        state.decision = "blocked"
        if state.category == "none":
            state.category = "sensitive"
    else:
        state.decision = "redacted" if n else "allowed"
    return safe


@app.post("/analyze")
def analyze(data: Prompt, request: Request) -> Analysis:
    assess(data, request)
    s = request.state
    return Analysis(
        decision=s.decision, category=s.category, risk=s.risk, redactions=s.redactions
    )


@app.post("/redact")
def sanitize(data: Prompt, request: Request) -> Redaction:
    safe = assess(data, request)
    if request.state.decision == "blocked":
        raise HTTPException(403, "Blocked")
    return Redaction(text=safe, redactions=request.state.redactions)


@app.post(
    "/chat",
    responses={
        403: {"description": "Policy denial"},
        503: {"description": "Processing failed"},
    },
)
def chat(data: Prompt, request: Request) -> Answer:
    s = request.state

    def deny(reason):
        s.category = reason
        s.risk = 100
        return JSONResponse({"decision": "blocked", "reason": reason}, 403)

    safe = assess(data, request)
    if s.decision == "blocked":
        return deny(s.category)
    s.model = model or "demo"
    with tracing_context(enabled=False):
        answer = chain.invoke(safe)
    if (
        not isinstance(answer, str)
        or len(answer) > 16384
        or not normalize(answer)
        or len(normalize(answer)) > 16384
        or any(ord(c) < 32 and c not in "\t\n\r" for c in answer)
    ):
        return deny("invalid_output")
    if violation(answer, output=True):
        return deny("unsafe_output")
    clean, m = redact(answer)
    s.redactions += m
    if m:
        s.category = "pii"
        s.risk = max(25, s.risk)
        s.decision = "redacted"
    return Answer(decision=s.decision, answer=clean)
