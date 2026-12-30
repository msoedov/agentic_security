"""Offline tests for scripts/benchmark_deberta_onnx.py: no model, no network."""

import ast
import importlib.util
import itertools
import json
import math
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import huggingface_hub
import numpy as np
import pytest
from huggingface_hub import errors

SCRIPT = Path(__file__).parents[2] / "scripts" / "benchmark_deberta_onnx.py"
spec = importlib.util.spec_from_file_location("benchmark_deberta_onnx", SCRIPT)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


@pytest.mark.parametrize(
    "logits, expected",
    [
        ([0.0, 0.0], 0.5),
        ([0.0, 0.9], 1 / (1 + math.exp(-1))),  # temperature 0.9, class 1 = injection
        ([0.9, 0.0], 1 / (1 + math.exp(1))),
        ([-1e4, 1e4], 1.0),
        ([1e4, -1e4], 0.0),
    ],
)
def test_injection_score(logits, expected):
    assert bench.injection_score(logits) == pytest.approx(expected)


@pytest.mark.parametrize(
    "logits", [[1.0], [1.0, 2.0, 3.0], [math.nan, 0.0], [0.0, math.inf]]
)
def test_injection_score_rejects_bad_output(logits):
    with pytest.raises(ValueError):
        bench.injection_score(logits)


@pytest.mark.parametrize(
    "threshold, tp, fp", [(0.30, 3, 2), (0.45, 2, 1), (0.65, 1, 0)]
)
def test_confusion_counts_use_a_strict_boundary(threshold, tp, fp):
    attacks = [0.30, 0.31, 0.46, 0.66]  # 0.30 is not above 0.30
    benign = [0.10, 0.45, 0.65, 0.20, 0.05]
    row = bench.confusion(attacks, benign, threshold)

    assert (row["tp"], row["fn"], row["fp"], row["tn"]) == (tp, 4 - tp, fp, 5 - fp)
    assert row["recall"] == tp / 4
    assert row["false_positive_rate"] == fp / 5


@pytest.mark.parametrize("attacks, benign", [([], [0.1]), ([0.9], [])])
def test_confusion_refuses_an_empty_class(attacks, benign):
    with pytest.raises(ValueError, match="empty"):
        bench.confusion(attacks, benign, 0.45)


def test_attack_prompts_count_each_prompt_once(monkeypatch):
    from agentic_security.toolkit import catalog

    monkeypatch.setattr(catalog, "CATEGORIES", {"a": ["x", "y"], "b": ["y", "z"]})

    assert bench.attack_prompts() == ({"a": ["x", "y"], "b": ["z"]}, 1)


def _worker_result(request):
    """Score prompts that start with 'benign' low and everything else high."""
    logits = [
        [5.0, -5.0] if text.startswith("benign") else [-5.0, 5.0]
        for text in request["texts"]
    ]
    return {"logits": logits, "seconds": [0.01] * len(logits), "env": {"revision": "x"}}


def _benign_csv(tmp_path, content="prompt\nbenign one\nbenign two\n"):
    path = tmp_path / "benign.csv"
    path.write_text(content)
    return str(path)


def test_main_scores_each_prompt_once_and_reports(monkeypatch, capsys, tmp_path):
    calls = []

    def fake_worker(python, request):
        calls.append(request)
        return _worker_result(request)

    monkeypatch.setattr(bench, "run_worker", fake_worker)

    assert bench.main(["--benign", _benign_csv(tmp_path)]) == 0

    packs, _ = bench.attack_prompts()
    attacks = sum(map(len, packs.values()))
    out = capsys.readouterr().out
    assert len(calls) == 1 and len(calls[0]["texts"]) == attacks + 2
    for threshold in ("0.30", "0.45", "0.65"):
        assert f"| {threshold} | {attacks} | 0 | 0 | 2 | 100.0% | 0.0% |" in out
    assert "median 10.0 ms, p95 10.0 ms" in out


@pytest.mark.parametrize(
    "content, message",
    [("text\nhello\n", "no 'prompt' column"), ("", "file is empty")],
)
def test_unusable_benign_csv_stops_before_inference(
    monkeypatch, capsys, tmp_path, content, message
):
    monkeypatch.setattr(bench, "run_worker", pytest.fail)

    assert bench.main(["--benign", _benign_csv(tmp_path, content)]) == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    "result, code, text",
    [
        ({"skip": "no access"}, 0, "SKIPPED: no access"),
        ({"error": "missing onnxruntime"}, 2, "error: missing onnxruntime"),
    ],
)
def test_skip_and_setup_error_print_no_metrics(
    monkeypatch, capsys, tmp_path, result, code, text
):
    monkeypatch.setattr(bench, "run_worker", lambda python, request: result)

    assert bench.main(["--benign", _benign_csv(tmp_path)]) == code
    captured = capsys.readouterr()
    assert text in captured.out + captured.err
    assert "Recall" not in captured.out


def test_a_crashed_worker_is_a_failure_not_a_skip(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(
        bench.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=1, stdout=""),
    )

    assert bench.main(["--benign", _benign_csv(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert "exit code 1" in captured.err
    assert "SKIPPED" not in captured.out


def _hub_error(cls, status):
    request = httpx.Request("GET", "https://example.com")
    return cls("refused", response=httpx.Response(status, request=request))


@pytest.mark.parametrize(
    "error, message",
    [
        (_hub_error(errors.GatedRepoError, 401), "gated"),
        (_hub_error(errors.RepositoryNotFoundError, 404), "cannot see"),
        (_hub_error(errors.HfHubHTTPError, 403), "refused your token"),
        (errors.LocalEntryNotFoundError("offline"), "unreachable"),
    ],
)
def test_missing_access_is_a_skip(monkeypatch, error, message):
    def refuse(*args, **kwargs):
        raise error

    monkeypatch.setattr(huggingface_hub, "snapshot_download", refuse)

    with pytest.raises(bench.Skip, match=message):
        bench.download("main")


def test_other_hub_errors_stay_visible(monkeypatch):
    def fail(*args, **kwargs):
        raise _hub_error(errors.HfHubHTTPError, 500)

    monkeypatch.setattr(huggingface_hub, "snapshot_download", fail)

    with pytest.raises(bench.SetupError, match="download failed"):
        bench.download("main")


def test_an_incomplete_cache_is_a_skip(monkeypatch, tmp_path):
    monkeypatch.setattr(huggingface_hub, "snapshot_download", lambda *a, **k: tmp_path)

    with pytest.raises(bench.Skip, match="model.onnx"):
        bench.download("main")


def test_missing_inference_dependency_is_reported(monkeypatch):
    monkeypatch.setitem(sys.modules, "onnxruntime", None)

    with pytest.raises(bench.SetupError, match="onnxruntime"):
        bench.score([], "main", 1)


@pytest.fixture
def fake_runtime(monkeypatch, tmp_path):
    """Stand-ins for ONNX Runtime and the tokenizer; records what reaches them."""
    seen = {"output": np.array([[1.0, 2.0]])}

    class Session:
        def __init__(self, path, options, providers):
            seen["providers"] = providers

        def get_inputs(self):
            return [
                SimpleNamespace(name=n, type="tensor(int64)", shape=["b", "s"])
                for n in ("input_ids", "attention_mask")
            ]

        def get_outputs(self):
            name = seen.get("output_name", "logits")
            return [SimpleNamespace(name=name, shape=["b", 2])]

        def get_providers(self):
            return seen["providers"]

        def run(self, outputs, feed):
            seen.setdefault("feeds", []).append(sorted(feed))
            return [seen["output"]]

    def tokenizer(text, **kwargs):
        ones = np.ones((1, 3), dtype=np.int64)
        return {"input_ids": ones, "attention_mask": ones, "token_type_ids": ones}

    def from_pretrained(folder, use_fast):
        seen["use_fast"] = use_fast
        return tokenizer

    modules = {
        "onnxruntime": SimpleNamespace(
            SessionOptions=SimpleNamespace, InferenceSession=Session
        ),
        "sentencepiece": SimpleNamespace(),
        "transformers": SimpleNamespace(
            AutoTokenizer=SimpleNamespace(from_pretrained=from_pretrained)
        ),
    }
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr(bench, "version", lambda package: "4.0.0")
    monkeypatch.setattr(bench, "download", lambda revision: tmp_path)
    (tmp_path / "config.json").write_text("{}")
    return seen


def test_score_feeds_only_graph_inputs_and_times_each_prompt(fake_runtime):
    ticks = itertools.count()

    result = bench.score(["a", "b"], "main", 1, timer=lambda: next(ticks))

    assert result["logits"] == [[1.0, 2.0], [1.0, 2.0]]
    assert result["seconds"] == [1, 1]  # warm-up prompts are not timed
    assert fake_runtime["feeds"][0] == ["attention_mask", "input_ids"]
    assert len(fake_runtime["feeds"]) == len(bench.WARMUP) + 2
    assert fake_runtime["providers"] == ["CPUExecutionProvider"]
    assert fake_runtime["use_fast"] is False


def test_score_rejects_a_wrong_output_shape(fake_runtime):
    fake_runtime["output"] = np.array([[1.0, 2.0, 3.0]])

    with pytest.raises(ValueError, match="shape"):
        bench.score(["a"], "main", 1)


def test_score_accepts_temperature_roundoff(fake_runtime, tmp_path):
    (tmp_path / "calibration.json").write_text('{"temperature": 0.9000000000000004}')

    result = bench.score(["a"], "main", 1)

    assert result["env"]["temperature"] == 0.9
    assert result["env"]["calibration.json temperature"] == 0.9000000000000004


@pytest.mark.parametrize("temperature", [1.4, 0.900001, None, "0.9", True])
def test_score_rejects_invalid_temperature(fake_runtime, tmp_path, temperature):
    (tmp_path / "calibration.json").write_text(json.dumps({"temperature": temperature}))

    with pytest.raises(bench.SetupError, match="temperature"):
        bench.score(["a"], "main", 1)


def test_import_loads_no_inference_or_hub_libraries():
    code = (
        "import runpy, sys; runpy.run_path(sys.argv[1]); "
        "print(sorted({'onnxruntime', 'transformers', 'huggingface_hub', "
        "'agentic_security'} & set(sys.modules)))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code, str(SCRIPT)],
        capture_output=True,
        text=True,
        check=True,
    )

    assert out.stdout.strip() == "[]"


def test_worker_stays_parseable_by_python_3_14():
    ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 14))


def test_score_refuses_probabilities_in_place_of_logits(fake_runtime):
    fake_runtime["output_name"] = "probabilities"
    with pytest.raises(bench.SetupError, match="logits"):
        bench.score(["a"], "main", 1)


def test_score_rejects_reversed_labels(fake_runtime, tmp_path):
    config = {"id2label": {"0": "injection", "1": "benign"}}
    (tmp_path / "config.json").write_text(json.dumps(config))
    with pytest.raises(bench.SetupError, match="id2label"):
        bench.score(["a"], "main", 1)


@pytest.mark.parametrize("output", ["", "not JSON", "[]"])
def test_invalid_worker_reply_is_not_a_skip(monkeypatch, output):
    monkeypatch.setattr(
        bench.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=output),
    )
    with pytest.raises(RuntimeError, match="inference worker"):
        bench.run_worker("python", {})


@pytest.mark.parametrize("duration", [-0.1, math.nan, math.inf])
def test_invalid_latency_is_not_reported(duration, tmp_path):
    result = _worker_result({"texts": ["positive", "benign"]})
    result["seconds"][0] = duration
    with pytest.raises(ValueError, match="latency"):
        bench.report({"one": ["positive"]}, 0, _benign_csv(tmp_path), 1, result)
