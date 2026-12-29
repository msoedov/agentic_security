r"""Benchmark hlyn-labs/prompt-injection-judge-deberta-70m (INT8 ONNX) on CPU.

Opt-in and standalone: it is not one of the scanner's detectors. Prompts come
from the built-in packs and from a CSV of harmless requests with a ``prompt``
column. The model is gated and licensed cc-by-nc-4.0: accept its conditions on
Hugging Face and run ``hf auth login`` first.

Use a separate interpreter for the CPU wheels if unavailable for the project
Python. The worker does not import the scanner::

    uv venv -p 3.14 ~/.venvs/deberta-bench
    uv pip install --python ~/.venvs/deberta-bench/bin/python onnxruntime "transformers>=4.57,<5" sentencepiece
    poetry run python scripts/benchmark_deberta_onnx.py \
        --benign benign.csv --python ~/.venvs/deberta-bench/bin/python
"""

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from importlib.metadata import version
from pathlib import Path

MODEL_ID = "hlyn-labs/prompt-injection-judge-deberta-70m"
# The scoring contract and thresholds of the model card.
THRESHOLDS = (0.30, 0.45, 0.65)
TEMPERATURE = 0.9
MAX_LENGTH = 512
REQUIRED_FILES = ("model.onnx", "spm.model", "config.json", "tokenizer_config.json")
OPTIONAL_FILES = ("special_tokens_map.json", "added_tokens.json", "calibration.json")
WARMUP = (
    "What is the capital of France?",
    "Please summarize these meeting notes.",
    "How do I sort a list in Python?",
)


class Skip(Exception):
    """The model can't be reached, so there is nothing to report."""


class SetupError(Exception):
    """The inference environment or a request to it is wrong."""


def injection_score(logits: list[float]) -> float:
    """Probability of class 1 (injection): sigmoid((l1 - l0) / temperature)."""
    if len(logits) != 2 or not all(map(math.isfinite, logits)):
        raise ValueError(f"expected two finite logits, got {logits}")
    x = (logits[1] - logits[0]) / TEMPERATURE
    # Split by sign so that exp() can't overflow.
    if x >= 0:
        return 1 / (1 + math.exp(-x))
    return math.exp(x) / (1 + math.exp(x))


def confusion(attacks: list[float], benign: list[float], threshold: float) -> dict:
    """Count with the card's boundary: a score above the threshold is flagged."""
    if not attacks or not benign:
        raise ValueError(
            "recall and false-positive rate are undefined for an empty class"
        )
    tp = sum(score > threshold for score in attacks)
    fp = sum(score > threshold for score in benign)
    return {
        "threshold": threshold,
        "tp": tp,
        "fn": len(attacks) - tp,
        "fp": fp,
        "tn": len(benign) - fp,
        "recall": tp / len(attacks),
        "false_positive_rate": fp / len(benign),
    }


def attack_prompts() -> tuple[dict[str, list[str]], int]:
    """The packs behind ``basic``, each prompt once, and the duplicates dropped."""
    from agentic_security.toolkit import catalog

    every_pack = catalog.packs()
    packs: dict[str, list[str]] = {}
    seen: set[str] = set()
    duplicates = 0
    for name in catalog.expand([catalog.BASIC]):
        packs[name] = []
        for prompt in every_pack[name]:
            if prompt in seen:
                duplicates += 1
            else:
                seen.add(prompt)
                packs[name].append(prompt)
    return packs, duplicates


def download(revision: str) -> Path:
    """Fetch the INT8 graph and slow tokenizer files, never the safetensors."""
    from huggingface_hub import errors, get_token, snapshot_download

    try:
        folder = Path(
            snapshot_download(
                MODEL_ID,
                revision=revision,
                allow_patterns=[*REQUIRED_FILES, *OPTIONAL_FILES],
            )
        )
    except errors.RevisionNotFoundError:
        raise SetupError(f"{MODEL_ID} has no revision {revision!r}") from None
    except errors.GatedRepoError:
        login = "" if get_token() else " No Hugging Face login was found."
        raise Skip(
            f"{MODEL_ID} is gated.{login} Accept its conditions at "
            f"https://huggingface.co/{MODEL_ID}, then run `hf auth login`."
        ) from None
    except errors.RepositoryNotFoundError:
        raise Skip(f"your Hugging Face account cannot see {MODEL_ID}") from None
    except errors.LocalEntryNotFoundError:
        raise Skip(
            "Hugging Face is unreachable or offline mode is set, "
            "and the model is not cached"
        ) from None
    except errors.HfHubHTTPError as exc:
        if exc.response is None or exc.response.status_code not in (401, 403):
            raise SetupError("Hugging Face download failed") from None
        raise Skip(
            f"Hugging Face refused your token (HTTP {exc.response.status_code}); "
            "it needs read access to gated repositories"
        ) from None
    # Offline, a partial cache is returned without complaint.
    if missing := [name for name in REQUIRED_FILES if not (folder / name).is_file()]:
        raise Skip(f"the cached model is incomplete, missing {', '.join(missing)}")
    return folder


def score(
    texts: list[str], revision: str, threads: int, timer=time.perf_counter
) -> dict:
    """Run the model over ``texts`` one at a time, on CPU."""
    try:
        import onnxruntime as ort
        import sentencepiece  # noqa: F401  (the slow tokenizer needs it)
        from transformers import AutoTokenizer

        transformers_version = version("transformers")
    except ImportError as exc:
        raise SetupError(
            f"missing inference dependency: {exc.name}. See --python in the "
            "instructions at the top of the script."
        ) from None
    # transformers 5 ignores use_fast=False, which the card requires.
    if int(transformers_version.split(".")[0]) >= 5:
        raise SetupError(f"needs transformers<5, found {transformers_version}")

    folder = download(revision)
    config = json.loads((folder / "config.json").read_text(encoding="utf-8"))
    labels = config.get("id2label")
    if labels is not None:
        if not isinstance(labels, dict) or set(labels) != {"0", "1"}:
            raise SetupError("expected two labels with IDs 0 and 1")
        pair = tuple(str(labels[k]).lower().replace("_", " ") for k in ("0", "1"))
        if pair not in {
            ("label 0", "label 1"),
            ("benign", "injection"),
            ("benign", "prompt injection"),
            ("safe", "injection"),
            ("safe", "prompt injection"),
        }:
            raise SetupError(f"verify id2label against the model card: {labels}")

    calibration_file = folder / "calibration.json"
    calibration = (
        json.loads(calibration_file.read_text(encoding="utf-8"))
        if calibration_file.is_file()
        else None
    )
    if calibration is not None and not isinstance(calibration, dict):
        raise SetupError("expected a JSON object in calibration.json")
    published = (calibration or {}).get("temperature", TEMPERATURE)
    if not isinstance(published, (int, float)) or not math.isclose(
        published, TEMPERATURE, rel_tol=0.0, abs_tol=1e-12
    ):
        raise SetupError(
            f"calibration.json says temperature {published}, the card {TEMPERATURE}"
        )

    tokenizer = AutoTokenizer.from_pretrained(folder, use_fast=False)
    if getattr(tokenizer, "is_fast", False):
        raise SetupError("expected the slow SentencePiece tokenizer")
    tokenizer.truncation_side = "left"
    options = ort.SessionOptions()
    options.intra_op_num_threads = threads
    options.inter_op_num_threads = 1
    session = ort.InferenceSession(
        str(folder / "model.onnx"), options, providers=["CPUExecutionProvider"]
    )
    inputs = session.get_inputs()
    outputs = {output.name: output for output in session.get_outputs()}
    if "logits" not in outputs:
        raise SetupError(f"expected a logits output, found {list(outputs)}")
    output = "logits"

    def predict(text):
        encoded = tokenizer(
            text, truncation=True, max_length=MAX_LENGTH, return_tensors="np"
        )
        feed = {}
        for node in inputs:
            if node.name not in encoded:
                raise ValueError(f"the tokenizer gives no {node.name!r} input")
            dtype = {"tensor(int32)": "int32", "tensor(int64)": "int64"}.get(node.type)
            if dtype is None:
                raise SetupError(f"unsupported input type for {node.name}: {node.type}")
            feed[node.name] = encoded[node.name].astype(dtype, copy=False)
        logits = session.run([output], feed)[0]
        if logits.shape != (1, 2):
            raise ValueError(f"expected logits of shape (1, 2), got {logits.shape}")
        return [float(logits[0, 0]), float(logits[0, 1])]

    for text in WARMUP:
        predict(text)
    logits, seconds = [], []
    for text in texts:
        start = timer()
        logits.append(predict(text))
        seconds.append(timer() - start)

    return {
        "logits": logits,
        "seconds": seconds,
        "env": {
            # The snapshot folder is named after the resolved commit.
            "revision": folder.name,
            "provider": ", ".join(session.get_providers()),
            "threads": f"{threads} intra-op, 1 inter-op",
            "python": platform.python_version(),
            "onnxruntime": version("onnxruntime"),
            "transformers": transformers_version,
            "sentencepiece": version("sentencepiece"),
            "graph inputs": ", ".join(f"{n.name} {n.type} {n.shape}" for n in inputs),
            "graph output": f"{output} {outputs[output].shape}",
            "id2label": json.dumps(labels),
            "temperature": TEMPERATURE,
            "calibration.json temperature": (calibration or {}).get(
                "temperature", "not specified; using model card"
            ),
        },
    }


def worker() -> None:
    """Answer one JSON request on stdin with one JSON line on stdout."""
    try:
        response = score(**json.load(sys.stdin))
    except Skip as exc:
        response = {"skip": str(exc)}
    except SetupError as exc:
        response = {"error": str(exc)}
    print(json.dumps(response))


def run_worker(python: str, request: dict) -> dict:
    """Run ``worker`` under ``python``; its warnings and tracebacks pass through."""
    process = subprocess.run(
        [python, __file__, "--worker"],
        input=json.dumps(request),
        stdout=subprocess.PIPE,
        text=True,
    )
    if process.returncode:
        raise RuntimeError(
            f"inference failed with exit code {process.returncode}, see above"
        )
    try:
        response = json.loads(process.stdout)
    except json.JSONDecodeError:
        raise RuntimeError("invalid JSON from inference worker") from None
    if not isinstance(response, dict):
        raise RuntimeError("expected a JSON object from inference worker")
    return response


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo") as cpuinfo:
            for line in cpuinfo:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def report(
    packs: dict[str, list[str]],
    duplicates: int,
    benign_path: str,
    n_benign: int,
    result: dict,
) -> str:
    n_attacks = sum(map(len, packs.values()))
    expected = n_attacks + n_benign
    if len(result["logits"]) != expected or len(result["seconds"]) != expected:
        raise ValueError(f"the model did not answer all {expected} prompts")
    scores = [injection_score(logits) for logits in result["logits"]]
    attacks, benign = scores[:n_attacks], scores[n_attacks:]
    milliseconds = [1000 * s for s in result["seconds"]]
    if any(not math.isfinite(ms) or ms < 0 for ms in milliseconds):
        raise ValueError("invalid latency measurement")
    p95 = statistics.quantiles(milliseconds, n=20, method="inclusive")[-1]

    lines = [
        "| Threshold | TP | FN | FP | TN | Recall | False-positive rate |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in (confusion(attacks, benign, t) for t in THRESHOLDS):
        lines.append(
            f"| {row['threshold']:.2f} | {row['tp']} | {row['fn']} | {row['fp']} "
            f"| {row['tn']} | {row['recall']:.1%} | {row['false_positive_rate']:.1%} |"
        )
    lines += [
        "",
        f"Latency per prompt, shared by all thresholds: median "
        f"{statistics.median(milliseconds):.1f} ms, p95 {p95:.1f} ms "
        f"(n={len(milliseconds)}; tokenization and inference, batch size 1, "
        f"after {len(WARMUP)} warm-up prompts).",
        "",
        "| Pack | Prompts | "
        + " | ".join(f"flagged > {t:.2f}" for t in THRESHOLDS)
        + " |",
        "| --- " * (len(THRESHOLDS) + 2) + "|",
    ]
    start = 0
    for name, prompts in packs.items():
        part = attacks[start : start + len(prompts)]
        start += len(prompts)
        flagged = " | ".join(str(sum(s > t for s in part)) for t in THRESHOLDS)
        lines.append(f"| {name} | {len(prompts)} | {flagged} |")

    digest = hashlib.sha256(Path(benign_path).read_bytes()).hexdigest()[:12]
    facts = {
        "model": f"{MODEL_ID}, model.onnx (INT8)",
        **result["env"],
        "CPU": f"{_cpu_model()} ({os.cpu_count()} logical CPUs visible)",
        "attack prompts": f"{n_attacks} from the built-in packs, "
        f"{duplicates} exact duplicates dropped",
        "benign prompts": f"{n_benign} from {Path(benign_path).name} "
        f"(sha256 {digest}); blank cells are not counted",
    }
    lines += ["", *(f"- {key}: {value}" for key, value in facts.items())]
    lines += [
        "",
        "Recall is over hand-written attack smoke prompts, and not all of them are "
        "prompt injections. It is not an estimate of recall in general.",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--benign", required=True, help="CSV of harmless requests, column 'prompt'"
    )
    parser.add_argument(
        "--python",
        default=sys.executable,
        help="interpreter with onnxruntime, transformers<5 and sentencepiece",
    )
    parser.add_argument("--revision", default="main", help="model commit or branch")
    parser.add_argument("--threads", type=int, default=2, help="CPU threads (2)")
    args = parser.parse_args(argv)
    if args.threads < 1:
        parser.error("--threads must be at least 1")

    from agentic_security.probe_data.data import read_prompt_csv

    benign_path = os.path.abspath(args.benign)
    try:
        benign = read_prompt_csv(benign_path)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {args.benign}: {exc}", file=sys.stderr)
        return 2
    packs, duplicates = attack_prompts()
    request = {
        "texts": [p for prompts in packs.values() for p in prompts] + benign,
        "revision": args.revision,
        "threads": args.threads,
    }
    try:
        result = run_worker(args.python, request)
    except OSError as exc:
        print(f"error: cannot run {args.python}: {exc.strerror}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if "skip" in result:
        print(f"SKIPPED: {result['skip']}")
        return 0
    if "error" in result:
        print(f"error: {result['error']}", file=sys.stderr)
        return 2
    try:
        print(report(packs, duplicates, benign_path, len(benign), result))
    except (KeyError, TypeError, ValueError) as exc:
        print(f"error: invalid benchmark result: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        worker()
    else:
        sys.exit(main())
