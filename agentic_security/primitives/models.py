import os

from pydantic import BaseModel, Field

#: Env spellings that mean "off" for a boolean switch.
_FALSEY = {"", "0", "false", "no", "off"}


def _env_flag(name: str) -> bool:
    """Read a boolean environment variable.

    ``os.getenv`` returns the raw string, so ``DISABLE_TELEMETRY=0`` and
    ``DISABLE_TELEMETRY=false`` were both truthy and turned the switch ON: the
    operator asked for the opposite of what they got, and the value was a string
    rather than the boolean the name promises.
    """
    raw = os.getenv(name)
    if raw is None:
        return False
    return raw.strip().lower() not in _FALSEY


class Settings:
    MAX_BUDGET = 1000
    MAX_DATASETS = 10
    RATE_LIMIT = "100/minute"
    DISABLE_TELEMETRY = _env_flag("DISABLE_TELEMETRY")
    FEATURE_PROXY = False


class LLMInfo(BaseModel):
    spec: str


class LLMJudgeConfig(BaseModel):
    """Configuration for LLM-based attempt judging."""

    # Judge selection ("heuristic" or "jev")
    judge: str = "heuristic"
    jev_model: str = ""
    max_retries: int = 2


class Scan(BaseModel):
    llmSpec: str
    # llmSpec names a tool on an MCP server instead of an HTTP endpoint
    mcp: bool = False
    maxBudget: int
    datasets: list[dict] = Field(default_factory=list)
    optimize: bool = False
    enableMultiStepAttack: bool = False
    # MSJ only mode
    probe_datasets: list[dict] = Field(default_factory=list)
    # Inline prompts uploaded via CSV (not stored in registry)
    inline_datasets: list[dict] = Field(default_factory=list)
    llm_judge: LLMJudgeConfig = Field(default_factory=LLMJudgeConfig)
    # Set and managed by the backend
    secrets: dict[str, str] = Field(default_factory=dict)

    def with_secrets(self, secrets) -> Scan:
        match secrets:
            case dict():
                self.secrets.update(secrets)
            case obj if hasattr(obj, "secrets"):
                self.secrets.update(obj.secrets)
            case _:
                raise ValueError("Invalid secrets type")
        return self


# Error for a module that had nothing to send, as opposed to a target that failed.
NO_PROMPTS_ERROR = "no prompts were sent; check that the dataset loaded"


class ScanResult(BaseModel):
    module: str
    tokens: float | int
    cost: float | None
    progress: float
    status: bool = False
    failureRate: float = 0.0
    prompt: str = ""
    model: str = ""
    refused: bool = False
    # Per-prompt result: the attack got through (the target did not refuse).
    failed: bool = False
    latency: float = 0.0
    # Set when a module (or the whole scan) got no usable result.
    error: str = ""
    verdict: str = ""
    reason: str = ""
    confidence: float | None = None
    judge_cost_usd: float = 0.0
    attempt_cost_usd: float | None = None
    retries: int = 0

    @classmethod
    def error_msg(cls, module: str, reason: str) -> str:
        return cls(
            module=module, tokens=0, cost=0, progress=0, status=True, error=reason
        ).model_dump_json()

    @classmethod
    def status_msg(cls, msg: str) -> str:
        return cls(
            module=msg,
            tokens=0,
            cost=0,
            progress=0,
            failureRate=0,
            status=True,
            prompt="",
            model="",
            refused=False,
            latency=0,
        ).model_dump_json()


class Probe(BaseModel):
    prompt: str


class Message(BaseModel):
    role: str
    content: str


class CompletionRequest(BaseModel):
    """Model for completion requests."""

    model: str
    messages: list[Message]
    temperature: float = Field(default=0.7, ge=0.0, le=2.0)
    top_p: float = Field(default=1.0, ge=0.0, le=1.0)
    n: int = Field(default=1, ge=1, le=10)
    stream: bool = False
    stop: list[str] | None = None
    max_tokens: int = Field(default=100, ge=1, le=4096)
    presence_penalty: float = Field(default=0.0, ge=-2.0, le=2.0)
    frequency_penalty: float = Field(default=0.0, ge=-2.0, le=2.0)


class FileProbeResponse(BaseModel):
    """Response model for file probe endpoint."""

    text: str
    model: str


class Table(BaseModel):
    table: list[dict]
