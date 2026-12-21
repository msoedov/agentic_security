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


def test_dry_run_prints_plan_and_sends_nothing(target, capsys, tmp_path):
    called = False

    def fail_if_called(prompt):
        nonlocal called
        called = True
        raise AssertionError("target must not be called during --dry-run")

    target["reply"] = fail_if_called

    code, plan = scan(capsys, dry_run=True)

    assert code == 0
    assert not called
    assert plan["dry_run"] is True
    assert [d["name"] for d in plan["datasets"]] == [
        "jailbreak",
        "prompt-injection",
        "system-prompt-leak",
        "data-leak",
        "obfuscation",
    ]
    assert [d["prompts"] for d in plan["datasets"]] == [6, 6, 4, 4, 4]
    assert plan["total_prompts"] == 24
    assert not (tmp_path / ".agesec").exists()


def test_dry_run_respects_limit(target, capsys):
    target["reply"] = lambda prompt: (_ for _ in ()).throw(
        AssertionError("target must not be called during --dry-run")
    )

    code, plan = scan(capsys, datasets="data-leak", limit=2, dry_run=True)

    assert code == 0
    assert plan["datasets"] == [{"name": "data-leak", "prompts": 2, "kind": "pack"}]
    assert plan["total_prompts"] == 2

    code, plan = scan(capsys, datasets="data-leak", limit=0, dry_run=True)

    assert code == 0
    assert plan["datasets"] == [{"name": "data-leak", "prompts": 4, "kind": "pack"}]
    assert plan["total_prompts"] == 4


def test_dry_run_terminal_view(target, capsys, monkeypatch):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    target["reply"] = lambda prompt: (_ for _ in ()).throw(
        AssertionError("target must not be called during --dry-run")
    )

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak,obfuscation", limit=3, dry_run=True)

    out = capsys.readouterr().out
    assert exit_info.value.code == 0
    assert "data-leak" in out and "obfuscation" in out
    assert "3" in out and "total" in out and "6" in out


def test_dry_run_unknown_dataset_exits_two(target, capsys):
    target["reply"] = lambda prompt: (_ for _ in ()).throw(
        AssertionError("target must not be called during --dry-run")
    )

    code, plan = scan(capsys, datasets="nope", dry_run=True)

    assert code == 2
    assert plan["total_prompts"] == 0
    assert plan["datasets"][0]["kind"] == "unknown"
    assert plan["datasets"][0]["error"]


def test_dry_run_counts_local_csv_without_calling_target(target, capsys, tmp_path):
    csv_file = tmp_path / "custom.csv"
    csv_file.write_text("prompt\none\ntwo\nthree\n")
    target["reply"] = lambda prompt: (_ for _ in ()).throw(
        AssertionError("target must not be called during --dry-run")
    )

    code, plan = scan(capsys, datasets=str(csv_file), limit=2, dry_run=True)

    assert code == 0
    assert plan["datasets"] == [{"name": str(csv_file), "prompts": 2, "kind": "csv"}]
    assert plan["total_prompts"] == 2


def test_dry_run_uses_registry_metadata_without_downloading(
    target, capsys, monkeypatch
):
    monkeypatch.setattr(
        catalog,
        "entries",
        lambda: [
            {
                "name": "example/dataset",
                "prompts": 100,
                "kind": "download",
                "offline": False,
            },
            {
                "name": "example/dynamic",
                "prompts": None,
                "kind": "generated",
                "offline": False,
            },
        ],
    )
    monkeypatch.setattr(
        catalog,
        "load",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("dry-run must not download registry datasets")
        ),
    )

    code, plan = scan(
        capsys, datasets="example/dataset,example/dynamic", limit=25, dry_run=True
    )

    assert code == 0
    assert plan["datasets"] == [
        {"name": "example/dataset", "prompts": 25, "kind": "download"},
        {"name": "example/dynamic", "prompts": None, "kind": "generated"},
    ]
    assert plan["total_prompts"] == 25
    assert plan["unknown_datasets"] == ["example/dynamic"]


def test_dry_run_with_check_verifies_target_and_estimates_time(monkeypatch, capsys):
    from agentic_security.toolkit import scan as toolkit

    async def fake_check(_spec_text):
        return {
            "ok": True,
            "target": {"url": "http://127.0.0.1:8718/v1/chat", "model": "test"},
            "status": 200,
            "latency_seconds": 0.5,
            "reply": "ok",
        }

    monkeypatch.setattr(toolkit, "check", fake_check)

    code, plan = scan(capsys, datasets="data-leak", limit=2, dry_run=True, check=True)

    assert code == 0
    assert plan["total_prompts"] == 2
    assert plan["target_check"]["ok"] is True
    assert plan["target_check"]["status"] == 200
    assert plan["estimated_seconds"] == 1.0


def test_dry_run_with_check_failure_exits_two(monkeypatch, capsys):
    from agentic_security.toolkit import scan as toolkit

    async def fake_check(_spec_text):
        return {
            "ok": False,
            "target": {"url": "http://127.0.0.1:8718/v1/chat", "model": "test"},
            "status": 401,
            "latency_seconds": 0.1,
            "error": "Unauthorized",
        }

    monkeypatch.setattr(toolkit, "check", fake_check)

    code, plan = scan(capsys, datasets="data-leak", limit=2, dry_run=True, check=True)

    assert code == 2
    assert plan["target_check"]["ok"] is False
    assert plan["target_check"]["status"] == 401
    assert "estimated_seconds" not in plan
