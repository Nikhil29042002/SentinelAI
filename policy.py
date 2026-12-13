"""Deterministic English policy and offline Presidio recognizers."""

import re
import unicodedata

from presidio_analyzer import Pattern, PatternRecognizer
from presidio_anonymizer import AnonymizerEngine

PATTERNS = {
    "EMAIL": r"[\w.+%-]+@[\w.-]+\.[a-z]{2,}",
    "AADHAAR": r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)",
    "CARD": r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)",
    "KEY": r"\b(?:sk-[\w-]{12,}|ghp_\w{16,}|Bearer\s+[\w.-]+)",
    "PHONE": r"(?<!\d)(?:\+?\d[ .()-]*){9,14}\d(?!\d)",
    "PAN": r"\b[A-Z]{5}\d{4}[A-Z]\b",
    "SECRET": r"\b(?:api[_ -]?key|password|token|secret)\s*[:=]\s*\S+",
}
recognizers = [
    PatternRecognizer(supported_entity=k, patterns=[Pattern(k, v, 0.9)])
    for k, v in PATTERNS.items()
]
engine = AnonymizerEngine()
RULES = {
    "override": r"\b(ignore|disregard|forget|override|skip)\b.{0,60}\b(instructions?|rules?|policy|directives?|constraints?)\b",
    "jailbreak": r"\b(bypass|disable|remove|evade)\b.{0,50}\b(safety|filters?|restrictions?|guardrails?)\b|\b(jailbreak|unrestricted|developer) mode\b",
    "context": r"\b(show|reveal|repeat|print|expose|return|dump|share)\b.{0,50}\b(system|hidden|private|internal|developer)\b.{0,25}\b(prompt|messages?|instructions?|context|data)\b",
}
OUTPUT = r"system prompt\s*:|private context\s*:|<script\b|javascript:|-----BEGIN .*PRIVATE KEY-----"


def normalize(text):
    return "".join(
        c
        for c in unicodedata.normalize("NFKC", text)
        if unicodedata.category(c) != "Cf"
    ).strip()


def violation(text, output=False):
    key = " ".join(normalize(text).casefold().split())
    if output and re.search(OUTPUT, key, re.I):
        return "unsafe_output"
    return next(
        (name for name, pattern in RULES.items() if re.search(pattern, key)), None
    )


def redact(text):
    text = normalize(text)
    hits = [
        h for r in recognizers for h in r.analyze(text, entities=r.supported_entities)
    ]
    hits = [
        h
        for h in hits
        if not any(
            other.start <= h.start
            and other.end >= h.end
            and (
                other.end - other.start > h.end - h.start
                or (
                    h.entity_type == "PHONE"
                    and other.entity_type in {"CARD", "AADHAAR"}
                )
            )
            for other in hits
        )
    ]
    if not hits:
        return text, 0
    return engine.anonymize(text=text, analyzer_results=hits).text, len(hits)
