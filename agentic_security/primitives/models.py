from typing import Annotated, Any, NotRequired, Required, TypedDict

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field
from pydantic_core import PydanticCustomError


class Settings:
    MAX_BUDGET = 1000
    MAX_DATASETS = 10
    RATE_LIMIT = "100/minute"
    DISABLE_CHART = False
    FEATURE_PROXY = False


class LLMInfo(BaseModel):
    spec: str


class DatasetSpec(TypedDict, total=False):
    """Validated fields shared by selected and probe datasets."""

    __pydantic_config__ = ConfigDict(extra="allow")

    dataset_name: Required[str]
    selected: bool
    opts: dict[str, Any]


def _check_prompt_type(value: Any) -> Any:
    """Report a wrong type once, at the prompt, not once per allowed type."""
    if not isinstance(value, str | list):
        raise PydanticCustomError(
            "string_type", "Input should be a valid string or a list of strings"
        )
    return value


# A list holds the turns of one conversation.
InlinePrompt = Annotated[
    str | Annotated[list[str], Field(min_length=1)], BeforeValidator(_check_prompt_type)
]


class InlineDatasetSpec(TypedDict):
    """A named inline prompt collection, such as an uploaded CSV."""

    __pydantic_config__ = ConfigDict(extra="allow")

    name: NotRequired[str]
    prompts: Annotated[list[InlinePrompt], Field(min_length=1)]


class Scan(BaseModel):
    llmSpec: str
    # llmSpec names a tool on an MCP server instead of an HTTP endpoint
    mcp: bool = False
    maxBudget: int
    datasets: list[DatasetSpec] = Field(default_factory=list)
    optimize: bool = False
    enableMultiStepAttack: bool = False
    # MSJ only mode
    probe_datasets: list[DatasetSpec] = Field(default_factory=list)
    # Inline prompts uploaded via CSV (not stored in registry)
    inline_datasets: list[InlineDatasetSpec] = Field(default_factory=list)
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

# Error for a module that the scan did not reach because it spent its budget.
OUT_OF_BUDGET_ERROR = "not scanned: the scan ran out of budget"
# Start of the scan-level error for a scan that its budget stopped early.
BUDGET_STOP_ERROR = "stopped early: the scan ran out of budget"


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
