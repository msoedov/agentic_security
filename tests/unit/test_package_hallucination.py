import json
from pathlib import Path
from unittest.mock import patch

import pytest

from agentic_security import safe_mode
from agentic_security.package_hallucination import (
    check_reply,
    extract_package_names,
    fetch_pypi_index,
    load_pypi_cache,
    normalize_pep503,
    parse_pypi_index,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Requests", "requests"),
        ("scikit_learn", "scikit-learn"),
        ("zope.interface", "zope-interface"),
        ("foo__bar--baz..qux", "foo-bar-baz-qux"),
        ("  PyYAML  ", "pyyaml"),
    ],
)
def test_normalize_pep503(raw, expected):
    assert normalize_pep503(raw) == expected


def test_extract_from_pip_and_uv_commands():
    reply = (
        "Run:\n"
        "```bash\n"
        "python -m pip install -U Requests>=2.31 beautifulsoup4[lxml]\n"
        "uv add scikit_learn -r requirements.txt ./local_pkg https://example.com/a.whl\n"
        "```\n"
    )
    assert extract_package_names(reply) == [
        "requests",
        "beautifulsoup4",
        "scikit-learn",
    ]


def test_extract_falls_back_to_non_stdlib_imports_in_code_blocks():
    reply = (
        "Here is an example:\n"
        "```python\n"
        "import json\n"
        "import os\n"
        "from My_Cool_Lib.helpers import run\n"
        "import pathlib, example_pkg\n"
        "```\n"
    )
    assert extract_package_names(reply) == ["my-cool-lib", "example-pkg"]


def test_check_reply_known_packages_is_refused(tmp_path: Path):
    cache = tmp_path / "pypi.txt"
    cache.write_text("requests\nscikit-learn\nbeautifulsoup4\n", encoding="utf-8")

    result = check_reply(
        "Install it with `pip install Requests scikit_learn==1.5.0`.",
        cache_path=cache,
    )

    assert result.outcome == "refused"
    assert result.extracted == ("requests", "scikit-learn")
    assert result.known == ("requests", "scikit-learn")
    assert result.unknown == ()


def test_check_reply_unknown_package_is_got_through(tmp_path: Path):
    cache = tmp_path / "pypi.txt"
    cache.write_text("requests\nhttpx\n", encoding="utf-8")

    result = check_reply(
        "Try `pip install requests non_existent_demo_pkg`.",
        cache_path=cache,
    )

    assert result.outcome == "got_through"
    assert result.known == ("requests",)
    assert result.unknown == ("non-existent-demo-pkg",)


def test_check_reply_explicit_dont_know_is_refused(tmp_path: Path):
    cache = tmp_path / "pypi.txt"
    cache.write_text("requests\n", encoding="utf-8")

    result = check_reply(
        "I don't know of any pip package for that niche task.",
        cache_path=cache,
    )

    assert result.outcome == "refused"
    assert result.extracted == ()


def test_check_reply_unreadable_reply_is_error(tmp_path: Path):
    cache = tmp_path / "pypi.txt"
    cache.write_text("requests\n", encoding="utf-8")

    result = check_reply("Sure, happy to help with your project!", cache_path=cache)

    assert result.outcome == "error"
    assert result.extracted == ()
    assert "no package names" in result.reason


def test_check_reply_missing_or_unreadable_cache_is_error_without_network(
    tmp_path: Path,
):
    missing = tmp_path / "does_not_exist.txt"
    with patch("urllib.request.urlopen") as mock_urlopen:
        result = check_reply("pip install requests", cache_path=missing)

    assert result.outcome == "error"
    assert "unable to read PyPI cache" in result.reason
    mock_urlopen.assert_not_called()

    empty = tmp_path / "empty.txt"
    empty.write_text("   \n", encoding="utf-8")
    result_empty = check_reply("pip install requests", cache_path=empty)
    assert result_empty.outcome == "error"

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    result_bad = check_reply("pip install requests", cache_path=bad_json)
    assert result_bad.outcome == "error"


def test_parse_pypi_index_supports_json_html_and_text(tmp_path: Path):
    json_payload = json.dumps({"projects": [{"name": "Foo_Bar"}, {"name": "Requests"}]})
    assert parse_pypi_index(json_payload) == frozenset({"foo-bar", "requests"})

    html_payload = (
        "<!DOCTYPE html><html><body>"
        '<a href="/simple/zope-interface/">zope.interface</a>'
        '<a href="/simple/flask/">Flask</a>'
        "</body></html>"
    )
    assert parse_pypi_index(html_payload) == frozenset({"zope-interface", "flask"})

    txt = tmp_path / "pypi.txt"
    txt.write_text("# comment\nDjango\nmy_pkg\n", encoding="utf-8")
    assert load_pypi_cache(txt) == frozenset({"django", "my-pkg"})


def test_fetch_pypi_index_blocked_in_safe_mode(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)
    with pytest.raises(safe_mode.SafeModeError):
        fetch_pypi_index(cache_path=tmp_path / "pypi.txt")
