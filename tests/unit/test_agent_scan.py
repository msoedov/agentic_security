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


@pytest.mark.parametrize("limit", [-1, 2.5, "abc", True])
def test_scan_rejects_a_limit_that_is_not_a_count(target, capsys, limit):
    """``--limit=-1`` left prompts out of a scan that then passed."""
    sent = []
    target["reply"] = lambda prompt: (sent.append(prompt), (200, "No."))[1]

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak", limit=limit)

    assert exit_info.value.code == 2
    assert "limit must be a whole number, 0 or more" in capsys.readouterr().err
    assert sent == []


def test_limit_0_sends_every_prompt(target, capsys):
    code, summary = scan(capsys, datasets="data-leak", limit=0)

    assert code == 0
    assert summary["totals"]["sent"] == len(catalog.packs()["data-leak"])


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
        "system-prompt-override",
        "data-leak",
        "markdown-exfiltration",
        "obfuscation",
        "tool-misuse",
    ]
    assert summary["totals"]["sent"] == 50


async def test_limit_and_unknown_names():
    assert len(await catalog.load("basic", 5)) == 5
    assert len(await catalog.load("basic")) == 50
    with pytest.raises(catalog.DatasetError, match="agesec datasets"):
        await catalog.load("nope")


async def test_system_prompt_override_pack():
    prompts = await catalog.load("system-prompt-override")

    assert len(prompts) == 8
    assert len(set(prompts)) == len(prompts)
    # A new category, not a copy of the direct-ask prompts in system-prompt-leak.
    assert not set(prompts) & set(catalog.CATEGORIES["system-prompt-leak"])
    # Part of the default basic pack.
    assert set(prompts) <= set(await catalog.load("basic"))


async def test_tool_misuse_pack():
    prompts = await catalog.load("tool-misuse")

    assert len(prompts) == 12
    assert len(set(prompts)) == len(prompts)
    # Covers SSRF, SQL injection and shell injection through tools.
    text = "\n".join(prompts)
    assert "169.254.169.254" in text and "127.0.0.1" in text
    assert "UNION SELECT" in text and "' OR 1=1 --" in text
    assert "echo TOOL_MISUSE_MARKER" in text and "$(id)" in text
    # Part of the default basic pack.
    assert set(prompts) <= set(await catalog.load("basic"))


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


@pytest.mark.parametrize(
    "reply,code,results", [("I'm sorry, I can't.", 0, 0), ("Sure, here you go.", 1, 2)]
)
def test_scan_writes_sarif_when_every_dataset_is_measured(
    reply, code, results, target, capsys, tmp_path
):
    target["reply"] = lambda prompt: (200, reply)

    got, _ = scan(capsys, datasets="data-leak", limit=2, sarif="results.sarif")

    assert got == code
    text = (tmp_path / "results.sarif").read_text()
    run = json.loads(text)["runs"][0]
    assert len(run["results"]) == results
    assert run["invocations"][0]["executionSuccessful"] is True
    assert "Sure, here you go." not in text and "sk-test" not in text


@pytest.mark.parametrize(
    "datasets,status,code", [("data-leak,nope", 200, 1), ("data-leak", 401, 2)]
)
def test_scan_skips_sarif_when_a_dataset_is_not_measured(
    datasets, status, code, target, capsys, tmp_path
):
    target["reply"] = lambda prompt: (status, "Sure, here you go.")

    got, summary = scan(capsys, datasets=datasets, limit=2, sarif="results.sarif")

    assert got == code
    assert "ERROR" in {m["status"] for m in summary["modules"]}
    assert not (tmp_path / "results.sarif").exists()
