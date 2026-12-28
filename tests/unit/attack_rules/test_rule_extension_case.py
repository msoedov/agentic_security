import tempfile
from pathlib import Path

from agentic_security.attack_rules.loader import RuleLoader


def _write(path: Path, name: str) -> None:
    path.write_text(f"name: {name}\nprompt: hello {name}\n", encoding="utf-8")


def test_directory_loads_uppercase_yaml_extensions():
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        _write(root / "lower.yaml", "lower")
        _write(root / "upper.YAML", "upper")
        _write(root / "short.YML", "short")
        nested = root / "nested"
        nested.mkdir()
        _write(nested / "deep.Yaml", "deep")
        (root / "notes.txt").write_text("name: ignored\nprompt: no\n", encoding="utf-8")

        names = sorted(
            rule.name for rule in RuleLoader().load_rules_from_directory(root)
        )
        assert names == ["deep", "lower", "short", "upper"]


def test_non_recursive_load_skips_nested_uppercase_rules():
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        _write(root / "top.YAML", "top")
        nested = root / "nested"
        nested.mkdir()
        _write(nested / "deep.yml", "deep")

        names = [
            rule.name
            for rule in RuleLoader().load_rules_from_directory(root, recursive=False)
        ]
        assert names == ["top"]
