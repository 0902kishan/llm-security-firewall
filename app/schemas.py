from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

MAX_BODY = 96 * 1024
MAX_OUTPUT = 16000
Text = Annotated[str, StringConstraints(min_length=1, max_length=4000)]
Action = Literal['ALLOW', 'BLOCK', 'SANITIZE', 'ERROR']


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class Message(StrictModel):
    role: Literal['user']
    content: Text

    @model_validator(mode='after')
    def check_content(self):
        if not self.content.strip():
            raise ValueError('Message cannot be blank')
        return self


class ChatRequest(StrictModel):
    messages: list[Message] = Field(min_length=1, max_length=8)
    untrusted_context: list[Text] = Field(default_factory=list, max_length=6)
    provider: Literal['mock', 'openai-compatible'] | None = None

    @model_validator(mode='after')
    def cap_total(self):
        if sum(map(len, [m.content for m in self.messages] + self.untrusted_context)) > 12000:
            raise ValueError('Combined text exceeds 12000 characters')
        return self


class Finding(StrictModel):
    detector_id: str
    category: str
    severity: Literal['low', 'medium', 'high', 'critical']
    source: Literal['message', 'context', 'output']
    index: int = 0
    span: tuple[int, int] | None = None
    view: Literal['original', 'normalized', 'decoded']
    explanation: str


class ChatResult(StrictModel):
    request_id: str
    action: Action
    stage: Literal['input', 'output', 'provider', 'inspection']
    risk_score: int
    findings: list[Finding]
    response: str | None
    latency_ms: float
    security_ms: float
    provider_called: bool
    provider: str
    reason: str
