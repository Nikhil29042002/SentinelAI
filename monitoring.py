import json
import time
from collections import Counter, deque
from datetime import UTC, datetime
from threading import Lock
from uuid import uuid4

from fastapi.responses import JSONResponse
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import ConsoleSpanExporter, SimpleSpanProcessor
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from starlette.concurrency import run_in_threadpool

from config import settings
from database import store
from schemas import Event

provider = TracerProvider(sampler=ALWAYS_ON)
provider.add_span_processor(
    SimpleSpanProcessor(
        ConsoleSpanExporter(
            formatter=lambda s: json.dumps({"event": "audit", **s.attributes}) + "\n"
        )
    )
)
tracer = provider.get_tracer("sentinel")
counts = Counter()
lock = Lock()
windows = {}
routes = {"/chat", "/analyze", "/redact"}


def limited(host):
    now = time.perf_counter()
    with lock:
        window = windows.setdefault(host, deque())
        while window and window[0] <= now - 60:
            window.popleft()
        if len(window) >= settings.limit:
            return True
        window.append(now)
        return False


async def dispatch(request, call_next):
    if request.url.path.rstrip("/") in routes and request.method == "POST":
        if limited(request.client.host if request.client else "unknown"):
            return JSONResponse({"detail": "Rate limit exceeded"}, 429)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 32768:
                return JSONResponse({"detail": "Request too large"}, 413)
            body.extend(chunk)
        # Starlette replays the bounded body to FastAPI's JSON parser.
        request._body = bytes(body)
    return await call_next(request)


async def audit(request, call_next):
    start = time.perf_counter()
    state = request.state
    with tracer.start_as_current_span("http.request") as span:
        tid = f"{span.get_span_context().trace_id:032x}"
        rid = uuid4().hex
        try:
            response = await dispatch(request, call_next)
        except Exception:
            response = JSONResponse({"detail": "Processing failed"}, 503)
        response.headers.update(
            {"X-Trace-ID": tid, "X-Request-ID": rid, "Cache-Control": "no-store"}
        )
        status = response.status_code
        route = request.url.path.rstrip("/")
        category = getattr(state, "category", "none")
        if status >= 500:
            category = "error"
        elif status >= 400 and category == "none":
            category = {429: "rate_limit", 401: "unauthorized"}.get(status, "invalid")
        decision = {403: "blocked", 429: "limited", 401: "unauthorized"}.get(
            status,
            "error"
            if status >= 500
            else "invalid"
            if status >= 400
            else getattr(state, "decision", "other"),
        )
        event = Event(
            request_id=rid,
            trace_id=tid,
            status=status,
            category=category,
            decision=decision,
            timestamp=datetime.now(UTC).isoformat(),
            model=getattr(state, "model", "none"),
            route=route if route in routes else "other",
            risk=getattr(state, "risk", 0),
            redactions=getattr(state, "redactions", 0),
            elapsed_ms=round((time.perf_counter() - start) * 1000, 2),
        )
        if route in routes and request.method == "POST":
            await run_in_threadpool(store.record, event)
        span.set_attributes({**event.model_dump(), "database_ready": store.ready})
        with lock:
            counts[category if decision == "blocked" else decision] += 1
        return response
