import httpx
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

BASE = "http://127.0.0.1:11434/api"


def available(model):
    if not model:
        return False
    try:
        with httpx.Client(timeout=2, trust_env=False) as client:
            models = client.get(BASE + "/tags").raise_for_status().json()["models"]
            return any(item["name"] in {model, model + ":latest"} for item in models)
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return False


def generate(text, model):
    if not model:
        return "Demo echo: " + text
    with httpx.Client(timeout=180, trust_env=False) as client:
        headers = {}
        TraceContextTextMapPropagator().inject(headers)
        result = client.post(
            BASE + "/generate",
            headers=headers,
            json={
                "model": model,
                "prompt": text,
                "stream": False,
                "options": {"num_predict": 256, "num_ctx": 1024},
            },
        )
        return result.raise_for_status().json()["response"]
