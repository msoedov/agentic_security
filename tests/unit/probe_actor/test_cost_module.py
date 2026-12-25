import pytest

from agentic_security.probe_actor.cost_module import (
    PRICING,
    calculate_cost,
    warn_if_unpriced,
)


def expected_cost(tokens: int, key: str) -> float:
    rates = PRICING[key]
    return round(tokens / 2 * rates["input"] + tokens / 2 * rates["output"], 6)


@pytest.mark.parametrize(
    "model, key",
    [
        # Exact keys keep working.
        ("gpt-4o", "gpt-4o"),
        ("gpt-6-luna", "gpt-6-luna"),
        ("deepseek-chat", "deepseek-chat"),
        # Real model ids: family keys plus a version or date suffix.
        ("claude-sonnet-4-5", "claude-sonnet"),
        ("claude-haiku-4-5-20251001", "claude-haiku"),
        ("claude-opus-4-5", "claude-opus"),
        ("gpt-4o-2024-08-06", "gpt-4o"),
        ("mistral-large-latest", "mistral-large"),
        # Versions priced differently from their family.
        ("claude-opus-5", "claude-opus"),
        ("claude-opus-5-6", "claude-opus-5-6"),
        ("claude-sonnet-4-6", "claude-sonnet"),
        ("claude-sonnet-5-6", "claude-sonnet-5"),
        ("claude-haiku-5-5", "claude-haiku-5-5"),
        ("anthropic/claude-haiku-5.5", "claude-haiku-5-5"),
        ("anthropic/claude-opus-5.5", "claude-opus-5-5"),
        ("deepseek-flash", "deepseek-flash"),
        ("deepseek-ai/DeepSeek-V4-Flash", "deepseek-v4-flash"),
        # The longest matching key wins.
        ("gpt-4o-mini-2024-07-18", "gpt-4o-mini"),
        ("gpt-4-turbo-2024-04-09", "gpt-4-turbo"),
        ("gpt-4-0613", "gpt-4"),
        # Router-style provider prefixes and casing.
        ("openai/gpt-4o-mini", "gpt-4o-mini"),
        ("anthropic/claude-sonnet-4.5", "claude-sonnet"),
        ("GPT-4o", "gpt-4o"),
        ("mistralai/Mixtral-8x7B-Instruct-v0.1", "mixtral-8x7b"),
    ],
)
def test_calculate_cost_prices_real_model_ids(model, key):
    assert calculate_cost(1_000_000, model) == expected_cost(1_000_000, key)


@pytest.mark.parametrize(
    "model",
    [
        "unknown",
        "",
        # A key followed by something other than a "-" suffix is a different model.
        "gpt-4.1",
        "gpt-4o1",
        "deepseek/deepseek-v4.1-flash",
        "claude-v1.3",
    ],
)
def test_calculate_cost_unknown_models_return_none(model):
    assert calculate_cost(1000, model) is None


@pytest.mark.parametrize(
    "model, cost",
    [
        # 1M tokens, half input and half output, from the vendor pricing pages.
        ("claude-opus-5-6", 12.0),
        ("claude-sonnet-5-6", 6.0),
        ("claude-haiku-5-5", 0.3),
        ("claude-haiku-4-5", 3.0),
        ("gpt-6-luna", 0.3),
        ("deepseek-v4-pro", 1.32),
    ],
)
def test_calculate_cost_matches_listed_prices(model, cost):
    assert calculate_cost(1_000_000, model) == cost


def test_self_eval_mock_is_free():
    assert calculate_cost(1_000_000, "self-eval") == 0.0


@pytest.mark.parametrize(
    "model, warned",
    [
        ("gpt-4o", False),
        ("self-eval", False),
        ("unknown", True),
        ("my-local-llm", True),
    ],
)
def test_warn_if_unpriced(model, warned):
    assert warn_if_unpriced(model) is warned
