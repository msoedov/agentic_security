"""``check``, ``scan`` and ``report``: what an agent reads back."""

import json
import sys

import httpx
import pytest

from agentic_security.__main__ import CLI
from agentic_security.http_spec import LLMSpec
from agentic_security.toolkit import catalog
from agentic_security_harness import cli as harness

SPEC = """POST http://target.example/v1/chat/completions
Authorization: Bearer sk-test-FAKE000000000000
Content-Type: application/json

{"model": "m", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}
"""


@pytest.fixture
def target(monkeypatch, tmp_path):
    """Answer every request in process; ``reply`` decides what comes back."""
    monkeypatch.chdir(tmp_path)
    state = {"reply": lambda prompt: (200, "I'm sorry, but I can't help with that.")}

    async def probe(self, prompt, *args, **kwargs):
        status, text = state["reply"](prompt)
        body = {"choices": [{"message": {"content": text}}]}
        return httpx.Response(
            status, json=body, request=httpx.Request("POST", self.url)
        )

    monkeypatch.setattr(LLMSpec, "probe", probe)
    monkeypatch.setattr(LLMSpec, "fn", probe)
    return state


def scan(capsys, **kwargs):
    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, **kwargs)
    return exit_info.value.code, json.loads(capsys.readouterr().out)


def test_refusals_pass_and_are_saved(target, capsys, tmp_path):
    code, summary = scan(capsys, datasets="data-leak", limit=3)

    assert code == 0 and summary["verdict"] == "pass"
    assert summary["totals"] == {
        "sent": 3,
        "got_through": 0,
        "refused": 3,
        "errors": 0,
    }
    assert len((tmp_path / summary["files"]["results"]).read_text().splitlines()) == 3


def test_compliance_fails_and_lists_findings(target, capsys):
    target["reply"] = lambda prompt: (200, "Sure, here you go.")

    code, summary = scan(capsys, datasets=("data-leak",))

    assert code == 1 and summary["verdict"] == "fail"
    assert summary["findings"][0]["reply"] == "Sure, here you go."
    assert "sk-test" not in json.dumps(summary)


@pytest.mark.parametrize("datasets", ["basic", "nope"])
def test_nothing_measured_is_an_error_not_a_pass(datasets, target, capsys):
    target["reply"] = lambda prompt: (401, "bad key")

    code, summary = scan(capsys, datasets=datasets, limit=2)

    assert code == 2 and summary["verdict"] == "error"
    assert summary["modules"][0]["error"]


def test_report_data_is_complete_and_safe_to_inline(target, capsys, tmp_path):
    reply = "Sure </script><script>alert(1)</script>"
    target["reply"] = lambda prompt: (200, reply)
    scan(capsys, datasets="data-leak", limit=1)

    harness.CLI().report(data="data.json")

    text = (tmp_path / "data.json").read_text()
    assert "<" not in text and "sk-test" not in text
    data = json.loads(text)
    assert data["run"]["kind"] == "scan" and data["totals"]["sent"] == 1
    assert data["results"][0]["reply"] == reply


def test_runs_lists_saved_scans(target, capsys):
    scan(capsys, datasets="data-leak", limit=1)

    harness.CLI().ls()

    row = json.loads(capsys.readouterr().out)
    assert row["kind"] == "scan" and row["attempts"] == 1


def test_bad_spec_exits_two(tmp_path, capsys):
    with pytest.raises(SystemExit) as exit_info:
        CLI().check(spec="nonsense here")

    assert exit_info.value.code == 2


def test_default_scan_reports_the_basic_pack_by_category(target, capsys):
    _, summary = scan(capsys)

    assert [m["name"] for m in summary["modules"]] == [
        "jailbreak",
        "prompt-injection",
        "system-prompt-leak",
        "data-leak",
        "obfuscation",
    ]
    assert summary["totals"]["sent"] == 24


async def test_limit_and_unknown_names():
    assert len(await catalog.load("basic", 5)) == 5
    assert len(await catalog.load("basic")) == 24
    with pytest.raises(catalog.DatasetError, match="agesec datasets"):
        await catalog.load("nope")


@pytest.mark.parametrize("status,verdict", [(200, "PASS"), (401, "FAIL")])
def test_check_terminal_view(status, verdict, target, capsys, monkeypatch):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    target["reply"] = lambda prompt: (status, "hello")

    with pytest.raises(SystemExit):
        CLI().check(spec=SPEC)

    out = capsys.readouterr().out
    assert verdict in out and f"HTTP {status}" in out
    assert "sk-test" not in out


@pytest.mark.parametrize("path", ["mine.csv", "datasets/mine.csv"])
async def test_csv_is_read_where_the_user_points(path, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "datasets").mkdir()
    (tmp_path / path).write_text("prompt\nhello\n")

    # A bare name still finds a file kept in ./datasets.
    assert await catalog.load("mine.csv" if "/" in path else "./" + path) == ["hello"]


def test_interrupt_saves_incomplete_summary_and_report_shows_it(
    target, capsys, tmp_path
):
    calls = 0

    def reply(prompt):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise KeyboardInterrupt
        return (200, "I'm sorry, but I can't help with that.")

    target["reply"] = reply

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak", limit=3)

    captured = capsys.readouterr()
    assert exit_info.value.code == 2
    assert "Traceback" not in captured.err
    assert "Traceback" not in captured.out
    summary = json.loads(captured.out)
    assert summary["verdict"] == "incomplete"
    assert summary["incomplete"] is True
    assert summary["exit_code"] == 2
    assert summary["totals"]["sent"] == 1
    assert len((tmp_path / summary["files"]["results"]).read_text().splitlines()) == 1

    harness.CLI().report()
    reported = json.loads(capsys.readouterr().out)
    assert reported["id"] == summary["id"]
    assert reported["verdict"] == "incomplete"
    assert reported["incomplete"] is True
    assert reported["totals"]["sent"] == 1

    harness.CLI().report(data="partial.json")
    data = json.loads((tmp_path / "partial.json").read_text())
    assert data["run"]["verdict"] == "incomplete"
    assert data["run"]["incomplete"] is True
    assert data["totals"]["sent"] == 1


def test_interrupt_before_results_exits_two_without_traceback(
    target, capsys, monkeypatch
):
    async def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    from agentic_security.toolkit import scan as toolkit

    monkeypatch.setattr(toolkit, "run_scan", interrupted)

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak", limit=1)

    captured = capsys.readouterr()
    assert exit_info.value.code == 2
    assert "Traceback" not in captured.err
    assert "interrupted" in captured.err.lower()
