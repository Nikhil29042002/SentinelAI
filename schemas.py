from pydantic import BaseModel, ConfigDict, Field, field_validator

from policy import normalize


class Prompt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    prompt: str = Field(min_length=1, max_length=4096)

    @field_validator("prompt")
    @classmethod
    def clean(cls, value):
        value = normalize(value)
        if (
            not value
            or len(value) > 4096
            or any(ord(c) < 32 and c not in "\t\n\r" for c in value)
        ):
            raise ValueError("Invalid prompt")
        return value


class Answer(BaseModel):
    decision: str
    answer: str = Field(min_length=1, max_length=16384)


class Analysis(BaseModel):
    decision: str
    category: str
    risk: int
    redactions: int


class Redaction(BaseModel):
    text: str
    redactions: int


class Event(Analysis):
    request_id: str
    timestamp: str
    elapsed_ms: float
    trace_id: str
    model: str
    route: str
    status: int


class Health(BaseModel):
    mode: str
    model: str
    connected: bool
    database: bool


class Statistics(BaseModel):
    total: int
    allowed: int
    blocked: int
    redactions: int
    average_ms: float


class Metrics(BaseModel):
    mode: str
    counts: dict[str, int]
