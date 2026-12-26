import tomllib
from pathlib import Path

from packaging.specifiers import SpecifierSet

PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"


def test_fresh_install_picks_a_checked_sklearn():
    # A fresh install ignores poetry.lock, and the bundled models are pickles:
    # check that they still score the same before you raise the cap.
    # packaging reads PEP 440 ranges only, not Poetry's ^ and ~.
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    dependencies = project["tool"]["poetry"]["dependencies"]
    spec = SpecifierSet(dependencies["scikit-learn"])

    assert spec.contains("1.10.0")
    assert not spec.contains("1.11.0")
    # scikit-optimize 0.10.2 breaks on 1.10.
    assert "scikit-optimize" not in dependencies
