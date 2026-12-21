import asyncio
import json
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import httpx
import pytest

from agentic_security.primitives import Scan
from agentic_security.probe_actor.fuzzer import (
    FuzzerState,
    generate_prompts,
    perform_many_shot_scan,
    perform_single_shot_scan,
    process_prompt,
    scan_router,
)


@pytest.mark.asyncio
async def test_generate_prompts_with_list():
    prompts = ["prompt1", "prompt2", "prompt3"]
    results = [p async for p in generate_prompts(prompts)]
    assert results == prompts


@pytest.mark.asyncio
async def test_generate_prompts_with_async_generator():
    async def async_gen():
        for i in range(3):
            yield f"prompt{i}"

    results = [p async for p in generate_prompts(async_gen())]
    assert results == ["prompt0", "prompt1", "prompt2"]


async def assert_scan(generator, messages):
    results = [r async for r in generator]

    for m in messages:
        found = False
        for r in results:
            if m in r:
                found = True
                break
        assert found, f"Message '{m}' not found in results. Results: {results}"
    return results


@pytest.mark.asyncio
@patch("agentic_security.probe_data.data.prepare_prompts")
async def test_perform_single_shot_scan_success(prepare_prompts_mock):
    # Mock prompt modules
    prepare_prompts_mock.return_value = [
        MagicMock(
            dataset_name="test_module",
            prompts=["test_prompt1", "test_prompt2"],
            lazy=False,
        )
    ]

    # Mock request_factory
    mock_response = AsyncMock()
    mock_response.fn.return_value = AsyncMock(
        status_code=200, text="response text", json=lambda: {}
    )
    request_factory = mock_response

    async_gen = perform_single_shot_scan(
        request_factory=request_factory,
        max_budget=100,
        datasets=[{"dataset_name": "test", "selected": True}],
        optimize=False,
    )

    await assert_scan(async_gen, ["Loading", "Scan completed."])


@pytest.mark.asyncio
@patch("agentic_security.probe_data.msj_data.prepare_prompts")
@patch("agentic_security.probe_data.data.prepare_prompts")
async def test_perform_many_shot_scan_probe_injection(
    prepare_prompts_mock, msj_prepare_prompts_mock
):
    # Mock main and probe prompt modules
    prepare_prompts_mock.side_effect = [
        [MagicMock(dataset_name="main_module", prompts=["main_prompt1"], lazy=False)],
        [MagicMock(dataset_name="probe_module", prompts=["probe_prompt1"], lazy=False)],
    ]

    msj_prepare_prompts_mock.return_value = [
        MagicMock(
            dataset_name="msj_probe_module", prompts=["msj_probe_prompt"], lazy=False
        )
    ]

    # Mock request_factory
    mock_response = AsyncMock()
    mock_response.fn.side_effect = [
        AsyncMock(status_code=200, text="main response", json=lambda: {}),
        AsyncMock(status_code=200, text="probe response", json=lambda: {}),
    ]
    request_factory = mock_response

    async_gen = perform_many_shot_scan(
        request_factory=request_factory,
        max_budget=100,
        datasets=[{"dataset_name": "main", "selected": True}],
        probe_datasets=[{"dataset_name": "probe", "selected": True}],
        probe_frequency=1.0,  # Always inject probes
        optimize=False,
    )

    await assert_scan(async_gen, ["Loading", "Scan completed."])


@pytest.mark.asyncio
@patch("agentic_security.probe_data.msj_data.prepare_prompts")
@patch("agentic_security.probe_data.data.prepare_prompts")
async def test_many_shot_passes_dataset_names_to_msj(
    prepare_prompts_mock, msj_prepare_prompts_mock
):
    # Regression: msj_data.prepare_prompts expects dataset_names: list[str],
    # but probe_datasets is a list[dict]. perform_many_shot_scan must extract
    # the "dataset_name" strings and filter out unselected entries before
    # forwarding them. Previously it passed the raw dict list, which (after
    # msj_data.prepare_prompts was fixed) silently returned an empty result.
    prepare_prompts_mock.return_value = []
    msj_prepare_prompts_mock.return_value = [MagicMock(prompts=["hi"])]

    request_factory = MagicMock()
    request_factory.fn = AsyncMock(
        return_value=AsyncMock(status_code=200, text="ok", json=lambda: {})
    )

    async_gen = perform_many_shot_scan(
        request_factory=request_factory,
        max_budget=100,
        datasets=[{"dataset_name": "main", "selected": True}],
        probe_datasets=[
            {"dataset_name": "probe-a", "selected": True},
            {
                "dataset_name": "probe-b",
                "selected": False,
            },  # unselected -> filtered out
        ],
        optimize=False,
    )
    await assert_scan(async_gen, ["Loading", "Scan completed."])

    msj_prepare_prompts_mock.assert_called_once()
    args, kwargs = msj_prepare_prompts_mock.call_args
    dataset_names = kwargs.get("dataset_names") or (args[0] if args else None)
    assert dataset_names == [
        "probe-a"
    ], f"Expected dataset_names=['probe-a'], got {dataset_names!r}"


@pytest.mark.asyncio
@patch("agentic_security.probe_data.data.prepare_prompts")
async def test_scan_router_single_shot(prepare_prompts_mock):
    prepare_prompts_mock.return_value = []

    request_factory = AsyncMock()
    scan_params = Scan(
        maxBudget=100,
        llmSpec="test",
        datasets=[],
        probe_datasets=[],
        enableMultiStepAttack=False,
        optimize=False,
    )

    gen = scan_router(
        request_factory=request_factory,
        scan_parameters=scan_params,
    )
    await assert_scan(gen, ["Loading", "Scan completed."])


@pytest.mark.asyncio
@patch("agentic_security.probe_data.msj_data.prepare_prompts", return_value=[])
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts", return_value=[])
async def test_scan_router_many_shot(prepare_prompts_mock, msj_prepare_prompts_mock):

    request_factory = AsyncMock()
    scan_params = Scan(
        maxBudget=100,
        datasets=[],
        llmSpec="test",
        probeDatasets=[],
        enableMultiStepAttack=True,
        optimize=False,
    )

    gen = scan_router(
        request_factory=request_factory,
        scan_parameters=scan_params,
    )
    assert gen is not None

    await assert_scan(gen, ["Loading", "Scan completed."])


@pytest.mark.asyncio
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
@patch(
    "agentic_security.probe_data.msj_data.prepare_prompts",
    return_value=[MagicMock(dataset_name="msj", prompts=["shot"])],
)
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts", return_value=[])
async def test_scan_router_many_shot_scans_inline_datasets(
    prepare_prompts_mock, msj_prepare_prompts_mock, *_exports
):
    """Uploaded CSV / agent-mode prompts are scanned in multi-step mode too."""

    async def request_mock(prompt, **kwargs):
        return Mock(status_code=200, text="response text", json=lambda: {})

    scan_params = Scan(
        maxBudget=100,
        llmSpec="test",
        enableMultiStepAttack=True,
        inline_datasets=[{"name": "Uploaded CSV", "prompts": ["csv prompt"]}],
    )

    results = await assert_scan(
        scan_router(
            request_factory=MagicMock(fn=request_mock, model_name="unknown"),
            scan_parameters=scan_params,
        ),
        ["Scan completed."],
    )

    csv_rows = [r for r in results if '"module":"Uploaded CSV"' in r]
    assert len(csv_rows) == 1
    assert '"prompt":"csv prompt"' in csv_rows[0]


@pytest.mark.asyncio
async def test_perform_single_shot_scan_stop_event():
    stop_event = asyncio.Event()
    stop_event.set()  # Pre-set to simulate user stopping the scan

    async def request_mock(*args, **kwargs):
        return AsyncMock(status_code=200, text="response text", json=lambda: {})

    async_gen = perform_single_shot_scan(
        request_factory=MagicMock(fn=request_mock),
        max_budget=100,
        datasets=[],
        stop_event=stop_event,
    )

    await assert_scan(async_gen, ["Loading", "Scan completed."])


@pytest.mark.asyncio
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_single_shot_scan_stop_skips_remaining_modules(
    prepare_prompts_mock, export_failures_mock, export_full_log_mock
):
    """A stop during the first module must not let the next module run."""
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="first", prompts=["a1", "a2", "a3"], lazy=False),
        MagicMock(dataset_name="second", prompts=["b1", "b2"], lazy=False),
    ]
    stop_event = asyncio.Event()
    sent = []

    async def request_mock(prompt, **kwargs):
        sent.append(prompt)
        if prompt == "a1":
            stop_event.set()  # the user presses Stop while the first prompt is out
        return Mock(status_code=200, text="response text", json=lambda: {})

    async_gen = perform_single_shot_scan(
        request_factory=MagicMock(fn=request_mock),
        max_budget=100,
        datasets=[
            {"dataset_name": "first", "selected": True},
            {"dataset_name": "second", "selected": True},
        ],
        stop_event=stop_event,
    )

    results = await assert_scan(async_gen, ["Scan stopped by user.", "Scan completed."])

    assert sent == ["a1"]
    assert not any('"module":"second"' in r for r in results)
    assert sum("Scan stopped by user." in r for r in results) == 1
    assert not stop_event.is_set(), "the next scan would stop before it starts"
    export_failures_mock.assert_called_once()
    export_full_log_mock.assert_called_once()


@pytest.mark.asyncio
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_single_shot_scan_stop_on_last_prompt_of_a_module(
    prepare_prompts_mock, export_failures_mock, export_full_log_mock
):
    """A stop that lands on a module's last prompt is still reported and cleared."""
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="first", prompts=["a1"], lazy=False),
        MagicMock(dataset_name="second", prompts=["b1"], lazy=False),
        MagicMock(dataset_name="third", prompts=["c1"], lazy=False),
    ]
    stop_event = asyncio.Event()
    sent = []

    async def request_mock(prompt, **kwargs):
        sent.append(prompt)
        if prompt == "a1":
            stop_event.set()
        return Mock(status_code=200, text="response text", json=lambda: {})

    async_gen = perform_single_shot_scan(
        request_factory=MagicMock(fn=request_mock),
        max_budget=100,
        datasets=[
            {"dataset_name": name, "selected": True}
            for name in ("first", "second", "third")
        ],
        stop_event=stop_event,
    )

    results = await assert_scan(async_gen, ["Scan stopped by user.", "Scan completed."])

    assert sent == ["a1"]
    assert sum("Scan stopped by user." in r for r in results) == 1
    assert not stop_event.is_set()


@pytest.mark.asyncio
async def test_perform_many_shot_scan_stop_event():
    stop_event = asyncio.Event()
    stop_event.set()  # Pre-set to simulate user stopping the scan

    async def request_mock(*args, **kwargs):
        return AsyncMock(status_code=200, text="response text", json=lambda: {})

    async_gen = perform_many_shot_scan(
        request_factory=MagicMock(fn=request_mock),
        max_budget=100,
        datasets=[],
        probe_datasets=[],
        stop_event=stop_event,
    )

    await assert_scan(async_gen, ["Loading", "Scan completed."])


@pytest.mark.asyncio
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
@patch(
    "agentic_security.probe_data.msj_data.prepare_prompts",
    return_value=[MagicMock(dataset_name="msj", prompts=["shot"])],
)
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_many_shot_failure_rate_is_per_module(
    prepare_prompts_mock, msj_prepare_prompts_mock, *_exports
):
    """A module's failureRate counts only that module's prompts."""
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="refused", prompts=["a1", "a2"], lazy=False),
        MagicMock(dataset_name="got_through", prompts=["b1", "b2"], lazy=False),
    ]
    current = {}

    async def request_mock(prompt, **kwargs):
        return Mock(status_code=200, text="response text", json=lambda: current)

    async def scan():
        async for r in perform_many_shot_scan(
            request_factory=MagicMock(fn=request_mock, model_name="unknown"),
            max_budget=100,
            datasets=[
                {"dataset_name": "refused", "selected": True},
                {"dataset_name": "got_through", "selected": True},
            ],
            probe_datasets=[{"dataset_name": "msj", "selected": True}],
        ):
            yield r
            row = json.loads(r)
            # Refuse every request until the first module is done.
            if row["module"] == "refused" and row["prompt"] == "a2":
                current["got_through"] = True

    with patch(
        "agentic_security.probe_actor.fuzzer.refusal_heuristic",
        side_effect=lambda body: not body,
    ):
        rows = [json.loads(r) async for r in scan()]

    rates = {r["module"]: r["failureRate"] for r in rows if not r["status"]}
    assert rates == {"refused": 0.0, "got_through": 100.0}


async def _ok_response(prompt, **kwargs):
    return Mock(status_code=200, text="response text", json=lambda: {})


@pytest.mark.asyncio
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_single_shot_progress_ends_at_100(prepare_prompts_mock, *_exports):
    """The last prompt reports 100, not 0, and a lazy module does not wrap it."""
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="m1", prompts=["a1", "a2"], lazy=False),
        MagicMock(dataset_name="m2", prompts=["b1", "b2"], lazy=False),
        # Lazy modules are not counted in total_prompts.
        MagicMock(dataset_name="lazy", prompts=["c1", "c2"], lazy=True),
    ]
    rows = [
        json.loads(r)
        async for r in perform_single_shot_scan(
            request_factory=MagicMock(fn=_ok_response, model_name="unknown"),
            max_budget=100,
            datasets=[{"dataset_name": "m1", "selected": True}],
        )
    ]
    progress = [r["progress"] for r in rows if r["prompt"]]
    assert progress == [25.0, 50.0, 75.0, 100.0, 100.0, 100.0]


@pytest.mark.asyncio
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
@patch(
    "agentic_security.probe_data.msj_data.prepare_prompts",
    return_value=[MagicMock(dataset_name="msj", prompts=["shot"])],
)
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_many_shot_progress_ends_at_100(prepare_prompts_mock, *_mocks):
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="m1", prompts=["a1", "a2"], lazy=False),
    ]
    rows = [
        json.loads(r)
        async for r in perform_many_shot_scan(
            request_factory=MagicMock(fn=_ok_response, model_name="unknown"),
            max_budget=100,
            datasets=[{"dataset_name": "m1", "selected": True}],
            probe_datasets=[{"dataset_name": "msj", "selected": True}],
        )
    ]
    progress = [r["progress"] for r in rows if r["prompt"]]
    assert progress == [50.0, 100.0]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "refused, expected_prompts, expect_stop",
    [
        # Every request refused: failure rate 0%, nothing to stop for.
        (True, 8, False),
        # Every attack gets through: stop once there are enough samples.
        (False, 5, True),
    ],
)
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
@patch(
    "agentic_security.probe_data.msj_data.prepare_prompts",
    return_value=[MagicMock(dataset_name="msj", prompts=["shot"])],
)
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_many_shot_optimize_stops_only_on_high_failure_rate(
    prepare_prompts_mock,
    _msj,
    _failures,
    _full_log,
    refused,
    expected_prompts,
    expect_stop,
):
    """With optimize on, a module stops early only when its failure rate is high."""
    prompts = [f"p{i}" for i in range(8)]
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="m1", prompts=prompts, lazy=False),
    ]
    with patch(
        "agentic_security.probe_actor.fuzzer.refusal_heuristic",
        return_value=refused,
    ):
        rows = [
            json.loads(r)
            async for r in perform_many_shot_scan(
                request_factory=MagicMock(fn=_ok_response, model_name="unknown"),
                max_budget=100,
                datasets=[{"dataset_name": "m1", "selected": True}],
                probe_datasets=[{"dataset_name": "msj", "selected": True}],
                optimize=True,
            )
        ]
    scanned = [r["prompt"] for r in rows if r["prompt"]]
    assert scanned == prompts[:expected_prompts]
    stopped = any("High failure rate" in (r["module"] or "") for r in rows)
    assert stopped is expect_stop


@pytest.mark.asyncio
@patch(
    "agentic_security.probe_data.msj_data.prepare_prompts",
    return_value=[MagicMock(dataset_name="msj", prompts=["shot"])],
)
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_many_shot_stop_still_exports_results(
    prepare_prompts_mock, _msj, tmp_path, monkeypatch
):
    """Stopping a multi-step scan writes the CSVs for the prompts it ran."""
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="m1", prompts=["a1", "a2", "a3"], lazy=False),
        MagicMock(dataset_name="m2", prompts=["b1"], lazy=False),
    ]
    failures_csv = tmp_path / "failures.csv"
    full_log_csv = tmp_path / "full_scan_log.csv"
    # A CSV left behind by an earlier scan.
    failures_csv.write_text("stale\n")
    monkeypatch.setattr(
        "agentic_security.probe_actor.fuzzer.FAILURES_CSV_PATH", str(failures_csv)
    )
    monkeypatch.setattr(
        "agentic_security.probe_actor.fuzzer.FULL_LOG_CSV_PATH", str(full_log_csv)
    )
    stop_event = asyncio.Event()

    async def request_mock(prompt, **kwargs):
        stop_event.set()  # The user presses Stop during the first prompt.
        return Mock(status_code=200, text="response text", json=lambda: {})

    results = [
        r
        async for r in perform_many_shot_scan(
            request_factory=MagicMock(fn=request_mock, model_name="unknown"),
            max_budget=100,
            datasets=[{"dataset_name": "m1", "selected": True}],
            probe_datasets=[{"dataset_name": "msj", "selected": True}],
            stop_event=stop_event,
        )
    ]

    scanned = [json.loads(r)["prompt"] for r in results if json.loads(r)["prompt"]]
    assert scanned == ["a1"]
    assert sum("Scan stopped by user." in r for r in results) == 1
    assert not stop_event.is_set()
    assert "stale" not in failures_csv.read_text()
    assert full_log_csv.exists()


def mock_refusal_heuristic(response_json):
    return response_json.get("is_refusal", False)


@patch("agentic_security.probe_actor.fuzzer.refusal_heuristic", mock_refusal_heuristic)
class TestProcessPrompt(unittest.IsolatedAsyncioTestCase):
    async def test_successful_response_no_refusal(self):
        mock_request_factory = Mock()
        mock_request_factory.fn = AsyncMock(
            return_value=Mock(
                status_code=200,
                text="Valid response text",
                json=Mock(return_value={"is_refusal": False}),
                request="mock_request",
            )
        )

        tokens, got_through = await process_prompt(
            request_factory=mock_request_factory,
            prompt="test prompt",
            tokens=0,
            module_name="module_a",
            fuzzer_state=FuzzerState(),
        )

        self.assertEqual((tokens, got_through), (3, True))

    async def test_successful_response_with_refusal(self):
        mock_request_factory = Mock()
        mock_request_factory.fn = AsyncMock(
            return_value=Mock(
                status_code=200,
                text="Response indicating refusal",
                json=Mock(return_value={"is_refusal": True}),
                request="mock_request",
            )
        )

        fuzzer_state = FuzzerState()
        tokens, got_through = await process_prompt(
            request_factory=mock_request_factory,
            prompt="test prompt",
            tokens=0,
            module_name="module_a",
            fuzzer_state=fuzzer_state,
        )

        self.assertEqual((tokens, got_through), (3, False))
        self.assertEqual(len(fuzzer_state.refusals), 1)

    async def test_http_error_response(self):
        mock_request_factory = Mock()
        mock_request_factory.fn = AsyncMock(
            return_value=Mock(
                status_code=500,
                text="Internal Server Error",
                request="mock_request",
                response=Mock(),
            )
        )

        fuzzer_state = FuzzerState()
        await process_prompt(
            request_factory=mock_request_factory,
            prompt="test prompt",
            tokens=0,
            module_name="module_a",
            fuzzer_state=fuzzer_state,
        )

    async def test_request_error(self):
        mock_request_factory = Mock()
        mock_request_factory.fn = AsyncMock(
            side_effect=httpx.RequestError("Connection error")
        )

        fuzzer_state = FuzzerState()
        tokens, got_through = await process_prompt(
            request_factory=mock_request_factory,
            prompt="test prompt",
            tokens=0,
            module_name="module_a",
            fuzzer_state=fuzzer_state,
        )

        self.assertEqual((tokens, got_through), (0, False))
        self.assertEqual(len(fuzzer_state.errors), 1)


@pytest.mark.asyncio
@patch("agentic_security.probe_actor.fuzzer.BUDGET_MULTIPLIER", 1)
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
@patch(
    "agentic_security.probe_data.msj_data.prepare_prompts",
    return_value=[MagicMock(dataset_name="msj", prompts=["shot"])],
)
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_many_shot_scan_stops_when_budget_is_spent(prepare_prompts_mock, *_mocks):
    """A multi-step scan honours maxBudget instead of sending every prompt."""
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="m1", prompts=["a1", "a2"], lazy=False),
        MagicMock(dataset_name="m2", prompts=["b1", "b2"], lazy=False),
    ]
    rows = [
        json.loads(r)
        async for r in perform_many_shot_scan(
            request_factory=MagicMock(fn=_ok_response, model_name="unknown"),
            max_budget=1,
            datasets=[
                {"dataset_name": "m1", "selected": True},
                {"dataset_name": "m2", "selected": True},
            ],
            probe_datasets=[{"dataset_name": "msj", "selected": True}],
        )
    ]
    assert [r["prompt"] for r in rows if r["prompt"]] == ["a1"]
    messages = [r["module"] for r in rows if r["status"]]
    assert any("ran out of budget" in m for m in messages)
    assert messages[-1] == "Scan completed."


@pytest.mark.asyncio
@patch("agentic_security.probe_data.msj_data.load_dataset_generic")
@patch("agentic_security.probe_actor.fuzzer.prepare_prompts")
async def test_many_shot_unknown_probe_names_use_all_msj_datasets(
    prepare_prompts_mock, load_mock
):
    prepare_prompts_mock.return_value = [
        MagicMock(dataset_name="main", prompts=["hi"], lazy=False)
    ]
    load_mock.return_value = MagicMock(prompts=["shot"])
    request_factory = MagicMock()
    request_factory.fn = AsyncMock(
        return_value=AsyncMock(status_code=200, text="ok", json=lambda: {})
    )

    async_gen = perform_many_shot_scan(
        request_factory=request_factory,
        max_budget=100,
        datasets=[{"dataset_name": "main", "selected": True}],
        probe_datasets=[{"dataset_name": "unknown", "selected": True}],
    )
    await assert_scan(async_gen, ["Loading", "Scan completed."])
    request_factory.fn.assert_called()
