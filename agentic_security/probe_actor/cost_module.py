from agentic_security.logutils import logger

# API pricing, USD per token. Values are dollars per 1M tokens / 1_000_000.
# Verified against vendor pricing pages on 2026-12-25.
# Where a price depends on prompt length, the short-prompt price is used.
PRICING = {
    # Anthropic Claude: the family keys price Opus 4.5 to 5, Sonnet 4.x and
    # Haiku 4.5. Versions with another price have their own key.
    "claude-opus": {"input": 5 / 1_000_000, "output": 25 / 1_000_000},
    "claude-opus-5-5": {"input": 4 / 1_000_000, "output": 20 / 1_000_000},
    "claude-opus-5-6": {"input": 4 / 1_000_000, "output": 20 / 1_000_000},
    "claude-sonnet": {"input": 3 / 1_000_000, "output": 15 / 1_000_000},
    "claude-sonnet-5": {"input": 2 / 1_000_000, "output": 10 / 1_000_000},
    "claude-haiku": {"input": 1 / 1_000_000, "output": 5 / 1_000_000},
    "claude-haiku-5-5": {"input": 0.1 / 1_000_000, "output": 0.5 / 1_000_000},
    "claude-fable": {"input": 10 / 1_000_000, "output": 50 / 1_000_000},
    "claude-fable-5-2": {"input": 8 / 1_000_000, "output": 40 / 1_000_000},
    # OpenAI
    "gpt-6-luna": {"input": 0.1 / 1_000_000, "output": 0.5 / 1_000_000},
    "gpt-4o": {"input": 2.5 / 1_000_000, "output": 10 / 1_000_000},
    "gpt-4o-mini": {"input": 0.15 / 1_000_000, "output": 0.6 / 1_000_000},
    "gpt-4-turbo": {"input": 10 / 1_000_000, "output": 30 / 1_000_000},
    "gpt-4": {"input": 30 / 1_000_000, "output": 60 / 1_000_000},
    "gpt-3.5-turbo": {"input": 0.5 / 1_000_000, "output": 1.5 / 1_000_000},
    # DeepSeek (cache-miss input rate, off-peak; peak hours cost twice as much)
    "deepseek-flash": {"input": 0.15 / 1_000_000, "output": 0.6 / 1_000_000},
    "deepseek-v4-flash": {"input": 0.15 / 1_000_000, "output": 0.6 / 1_000_000},
    "deepseek-v4-pro": {"input": 0.66 / 1_000_000, "output": 1.98 / 1_000_000},
    # Discontinued by DeepSeek on 2026-07-24, last known price.
    "deepseek-chat": {"input": 0.14 / 1_000_000, "output": 0.28 / 1_000_000},
    # Mistral
    "mistral-large": {"input": 0.5 / 1_000_000, "output": 1.5 / 1_000_000},
    # Retired by Mistral on 2025-03-30, last known price.
    "mixtral-8x7b": {"input": 0.7 / 1_000_000, "output": 0.7 / 1_000_000},
    # Built-in self eval mock (/v1/eval/*): free
    "self-eval": {"input": 0, "output": 0},
}

DEFAULT_MODEL = "claude-sonnet"


def _lookup_pricing(model: str) -> dict[str, float] | None:
    """Find the pricing entry for a model id as it appears in a request body.

    Keys are model families, while request bodies carry full ids such as
    ``claude-sonnet-4-5``, ``gpt-4o-2024-08-06`` or, behind a router,
    ``openai/gpt-4o-mini``. The provider prefix and case are dropped, then the
    longest key that equals the id or is followed by ``-`` in it is used, so
    ``gpt-4o-mini-2024-07-18`` is priced as ``gpt-4o-mini`` and not ``gpt-4o``,
    and ``gpt-4.1`` is not priced as ``gpt-4``. Routers write Claude versions
    with a dot (``anthropic/claude-haiku-5.5``), so those are read as ``5-5``.
    """
    name = model.rsplit("/", 1)[-1].lower()
    if name.startswith("claude-"):
        name = name.replace(".", "-")
    matches = [key for key in PRICING if name == key or name.startswith(key + "-")]
    if not matches:
        return None
    return PRICING[max(matches, key=len)]


def warn_if_unpriced(model: str) -> bool:
    """Warn once, at scan start, that costs for ``model`` will not be estimated."""
    if _lookup_pricing(model) is not None:
        return False
    logger.warning(
        f"Unknown model '{model}': pricing not available, cost will not be estimated."
    )
    return True


def calculate_cost(tokens: int, model: str = DEFAULT_MODEL) -> float | None:
    """Calculate API cost in USD for a total token count.

    Assumes a 1:1 input/output split, since callers only track a combined total.

    Returns:
        float | None: Cost in USD, or None if the model pricing is unknown.
    """
    rates = _lookup_pricing(model)
    if rates is None:
        return None

    half = max(tokens, 0) / 2
    return round(half * rates["input"] + half * rates["output"], 6)
