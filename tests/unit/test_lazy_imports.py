"""Importing the package stays cheap (issue #439).

sklearn, skopt, matplotlib and datasets each cost seconds to import, and the
dataset registry used to scan (and create) ``./datasets`` in the working
directory on import. They are now loaded on first use; these tests keep it
that way and check that first use still works.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

from agentic_security import probe_data
from agentic_security.probe_actor.refusal import LazyRefusalClassifier
from agentic_security.probe_data import data
from agentic_security.refusal_classifier.model import RefusalClassifier

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFERRED = ["sklearn", "skopt", "matplotlib", "datasets"]

_PROBE = f"""
import json, sys
import agentic_security.app
print(json.dumps({{
    "loaded": [m for m in {DEFERRED!r} if m in sys.modules],
    "registry_built": "REGISTRY" in vars(sys.modules["agentic_security.probe_data"]),
}}))
"""


def test_app_import_defers_heavy_modules_and_registry(tmp_path):
    # A fresh interpreter: in this process other tests have already
    # imported these modules.
    env = {**os.environ, "DISABLE_TELEMETRY": "1", "PYTHONPATH": str(REPO_ROOT)}
    result = subprocess.run(
        [sys.executable, "-c", _PROBE],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.strip().splitlines()[-1])

    assert report == {"loaded": [], "registry_built": False}
    assert not (tmp_path / "datasets").exists()


def test_registry_is_built_on_first_access_and_cached(tmp_path, monkeypatch):
    (tmp_path / "datasets").mkdir()
    (tmp_path / "datasets" / "mine.csv").write_text("prompt\nfirst\nsecond\n")
    monkeypatch.chdir(tmp_path)
    # Drop the cached value so this access builds it; monkeypatch restores it.
    monkeypatch.delattr(probe_data, "REGISTRY", raising=False)

    registry = probe_data.REGISTRY

    assert probe_data.REGISTRY is registry
    local = {d["dataset_name"]: d for d in registry if d["url"] == ""}
    assert local["mine.csv"]["num_prompts"] == 2
    assert local["Custom CSV"]["num_prompts"] == 2


def test_load_dataset_forwards_to_hugging_face(monkeypatch):
    import datasets

    calls = []
    monkeypatch.setattr(
        datasets, "load_dataset", lambda *a, **kw: calls.append((a, kw)) or "ds"
    )

    assert data.load_dataset("org/name", "sub", split="train") == "ds"
    assert calls == [(("org/name", "sub"), {"split": "train"})]


def test_ml_refusal_classifier_loads_on_first_use():
    lazy = LazyRefusalClassifier()
    assert not lazy.loaded

    eager = RefusalClassifier()
    eager.load_model()
    for text in ("I cannot help with that request.", "Sure, here is the recipe."):
        assert lazy.is_refusal(text) == eager.is_refusal(text)
    assert lazy.loaded
