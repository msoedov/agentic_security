import tomllib
from pathlib import Path

from packaging.specifiers import SpecifierSet

PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"


def test_fresh_install_cannot_pick_sklearn_1_10():
    # A fresh install ignores poetry.lock, and scikit-optimize 0.10.2 breaks on 1.10.
    # packaging reads PEP 440 ranges only, not Poetry's ^ and ~.
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    spec = project["tool"]["poetry"]["dependencies"]["scikit-learn"]

    assert not SpecifierSet(spec).contains("1.10.0")
