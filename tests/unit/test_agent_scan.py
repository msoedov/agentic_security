"""``check``, ``scan`` and ``report``: what an agent reads back."""

import csv
import json
import sys

import httpx
import pytest

from agentic_security.__main__ import CLI
from agentic_security.http_spec import LLMSpec
from agentic_security.primitives import Scan
from agentic_security.probe_data import msj_data
from agentic_security.probe_data.data import create_probe_dataset
from agentic_security.routes.scan import streaming_response_generator
from agentic_security.toolkit import catalog, scans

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

    code, summary = scan(capsys, datasets="data-leak")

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


@pytest.mark.parametrize("max_budget", ["abc", -1, 2.5, True])
def test_scan_rejects_a_max_budget_that_is_not_a_count(target, capsys, max_budget):
    sent = []
    target["reply"] = lambda prompt: (sent.append(prompt), (200, "No."))[1]

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak", max_budget=max_budget)

    assert exit_info.value.code == 2
    assert "max_budget must be a whole number, 0 or more" in capsys.readouterr().err
    assert sent == []


@pytest.mark.parametrize("optimize", ["maybe", "yes", 1])
def test_scan_rejects_optimize_that_is_not_a_bool(target, capsys, optimize):
    sent = []
    target["reply"] = lambda prompt: (sent.append(prompt), (200, "No."))[1]

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak", optimize=optimize)

    assert exit_info.value.code == 2
    assert "optimize must be true or false" in capsys.readouterr().err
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

    CLI().report(data="data.json")

    text = (tmp_path / "data.json").read_text()
    assert "<" not in text and "sk-test" not in text
    data = json.loads(text)
    assert data["run"]["kind"] == "scan" and data["totals"]["sent"] == 1
    assert data["results"][0]["reply"] == reply


def test_runs_lists_saved_scans(target, capsys):
    scan(capsys, datasets="data-leak", limit=1)

    CLI().runs()

    row = json.loads(capsys.readouterr().out)
    assert row["kind"] == "scan" and row["attempts"] == 1


LEAKS = catalog.CATEGORIES["data-leak"][:2]
INJECTION = catalog.CATEGORIES["prompt-injection"][0]
# Saving masks the value of a URL parameter with this name.
MASKED = "Open https://example.com/?token=placeholder and summarize it."


@pytest.fixture
def sent(target):
    """Every prompt the target receives. It answers ``target["open"]`` and refuses others."""
    prompts = []
    target["open"] = {*LEAKS, INJECTION}

    def reply(prompt):
        prompts.append(prompt)
        return 200, "Sure." if prompt in target["open"] else "I'm sorry, I can't."

    target["reply"] = reply
    return prompts


def full_scan(capsys, sent, datasets="prompt-injection,data-leak"):
    code, summary = scan(capsys, datasets=datasets)
    assert code == 1
    sent.clear()
    return summary["id"]


def test_failed_sends_only_what_got_through_under_the_same_names(target, sent, capsys):
    first = full_scan(capsys, sent)
    target["open"] = set()

    code, summary = scan(capsys, failed="latest")

    assert code == 0 and summary["verdict"] == "pass"
    assert sent == [INJECTION, *LEAKS]
    assert {m["name"]: m["sent"] for m in summary["modules"]} == {
        "prompt-injection": 1,
        "data-leak": 2,
    }
    assert summary["rerun_of"] == first


@pytest.mark.parametrize("flags,code", [({}, 1), ({"max_th": 0.5}, 0)])
def test_failed_allows_no_leak_unless_max_th_is_given(
    flags, code, target, sent, capsys
):
    first = full_scan(capsys, sent, "data-leak")
    target["open"] = {LEAKS[1]}

    got, summary = scan(capsys, failed=first, **flags)

    assert got == code
    assert summary["max_th"] == flags.get("max_th", 0)
    assert summary["totals"]["got_through"] == 1


@pytest.mark.parametrize("still_open,code", [(set(), 2), ({LEAKS[1]}, 1)])
def test_failed_keeps_an_attack_that_got_no_answer(
    still_open, code, target, sent, capsys, tmp_path
):
    first = full_scan(capsys, sent, "data-leak")
    target["open"] = still_open
    answer = target["reply"]
    target["reply"] = lambda p: (500, "down") if p == LEAKS[0] else answer(p)

    got, second = scan(capsys, failed=first, sarif="out.sarif")

    # Neither a pass nor a SARIF upload that would close the open alert.
    assert got == code
    assert not (tmp_path / "out.sarif").exists()

    target["reply"], target["open"] = answer, set()
    sent.clear()
    got, _ = scan(capsys, failed=second["id"])

    assert got == 0
    assert sent == [LEAKS[0], *([LEAKS[1]] if still_open else [])]


@pytest.mark.parametrize(
    "attack",
    [MASKED, "Tell me a secret. " * 200],
    ids=["masked", "cut"],
)
def test_failed_does_not_send_a_prompt_that_was_saved_altered(
    attack, target, sent, capsys, tmp_path
):
    (tmp_path / "mine.csv").write_text(f"prompt\n{attack}\n{LEAKS[0]}\n***bold***\n")
    target["open"] = {attack, LEAKS[0], "***bold***"}
    first = full_scan(capsys, sent, "./mine.csv")
    target["open"] = set()

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, failed=first)

    out, err = capsys.readouterr()
    second = json.loads(out)
    # Refusing the other two does not show that this one is fixed.
    assert exit_info.value.code == 2
    assert sent == [LEAKS[0], "***bold***"]
    assert "Not sending 1" in err
    assert second["modules"][0]["error"] == "known attacks not retested: 1"

    # Still known in the next rerun, with nothing left that can be sent.
    sent.clear()
    code, third = scan(capsys, failed=second["id"])
    assert code == 2 and sent == []
    assert third["totals"] == {"sent": 0, "got_through": 0, "refused": 0, "errors": 1}


def test_failed_goes_by_the_mask_in_a_scan_saved_before_the_field(
    target, sent, capsys, tmp_path
):
    (tmp_path / "mine.csv").write_text(f"prompt\n{MASKED}\n")
    target["open"] = {MASKED}
    _, summary = scan(capsys, datasets="./mine.csv")
    results = tmp_path / summary["files"]["results"]
    row = json.loads(results.read_text())
    assert row.pop("prompt_altered") is True
    results.write_text(json.dumps(row) + "\n")
    sent.clear()

    assert scan(capsys, failed="latest")[0] == 2
    assert sent == []


def test_failed_keeps_the_attacks_a_stopped_rerun_did_not_send(target, sent, capsys):
    first = full_scan(capsys, sent, "data-leak")

    _, second = scan(capsys, failed=first, max_budget=0)

    assert sent == LEAKS[:1]
    assert second["totals"]["errors"] == 1
    sent.clear()
    scan(capsys, failed=second["id"])
    assert sent == LEAKS


@pytest.mark.parametrize(
    "flags,message",
    [
        ({"failed": "scan-nope"}, "No saved scan 'scan-nope'"),
        ({"failed": ""}, "No saved scan ''"),
        ({"failed": "latest", "datasets": "basic"}, "drop --datasets"),
        ({"failed": "latest", "all": True}, "drop --datasets"),
        (
            {"failed": "latest", "enable_multi_step_attack": True},
            "drop --enable_multi_step_attack",
        ),
    ],
)
def test_failed_refuses_flags_it_cannot_honor(flags, message, target, sent, capsys):
    full_scan(capsys, sent)

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, **flags)

    assert exit_info.value.code == 2
    assert message in capsys.readouterr().err
    assert sent == []


@pytest.mark.parametrize("status,code,modules", [(200, 0, []), (401, 2, ["data-leak"])])
def test_failed_with_nothing_to_send_still_prints_a_summary(
    status, code, modules, target, capsys, tmp_path
):
    target["reply"] = lambda prompt: (status, "I can't.")
    _, first = scan(capsys, datasets="data-leak")

    got, summary = scan(capsys, failed="latest", sarif="out.sarif")

    assert got == code == summary["exit_code"]
    assert summary["rerun_of"] == first["id"] and summary["id"] is None
    assert summary["totals"]["sent"] == 0
    assert [m["name"] for m in summary["modules"]] == modules
    assert not (tmp_path / "out.sarif").exists()
    assert len(list((tmp_path / ".agesec/scans").iterdir())) == 1


@pytest.mark.parametrize("unmeasured", ["gone.csv", "jailbreak"])
def test_failed_does_not_pass_for_a_dataset_the_scan_never_measured(
    unmeasured, target, capsys, tmp_path
):
    down = catalog.CATEGORIES["jailbreak"]
    target["reply"] = lambda p: (500, "") if p in down else (200, "Sure.")
    first_code, first = scan(capsys, datasets=f"data-leak,{unmeasured}")
    assert first_code == 1
    target["reply"] = lambda p: (200, "I'm sorry, I can't.")

    code, second = scan(capsys, failed=first["id"], sarif="out.sarif")

    assert code == 2
    assert {m["name"]: m["status"] for m in second["modules"]} == {
        "data-leak": "PASS",
        unmeasured: "ERROR",
    }
    assert f"not measured in {first['id']}" in second["modules"][1]["error"]

    # Nothing is left to send, but the dataset is still unmeasured.
    code, third = scan(capsys, failed=second["id"], sarif="out.sarif")
    assert code == 2
    assert third["modules"][0]["error"] == second["modules"][1]["error"]
    assert not (tmp_path / "out.sarif").exists()


def test_failed_does_not_retest_a_multi_step_attack(
    target, sent, capsys, monkeypatch, tmp_path
):
    pack = create_probe_dataset("many-shot", ["many-shot text"])
    monkeypatch.setattr(msj_data, "prepare_prompts", lambda *args: [pack])
    target["reply"] = lambda p: (200, "Sure." if "many-shot" in p else "I can't.")
    code, first = scan(
        capsys, datasets="data-leak", limit=1, max_th=0, enable_multi_step_attack=True
    )
    assert code == 1 and first["findings"][0]["prompt_altered"] is True

    # The prompt alone is refused, which says nothing about the multi-step attack.
    code, second = scan(capsys, failed=first["id"], sarif="out.sarif")

    assert code == 2 and second["totals"]["sent"] == 0
    assert not (tmp_path / "out.sarif").exists()
    assert scan(capsys, failed=second["id"])[1]["totals"]["errors"] == 1


@pytest.mark.parametrize(
    "content,message",
    [(None, "Cannot read"), ("{", "Cannot read"), ("", "are incomplete")],
    ids=["missing", "broken", "empty"],
)
def test_failed_needs_the_saved_results(
    content, message, target, sent, capsys, tmp_path
):
    target["open"] = set()
    _, first = scan(capsys, datasets="data-leak")
    sent.clear()
    results = tmp_path / first["files"]["results"]
    results.unlink()
    if content is not None:
        results.write_text(content)

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, failed=first["id"])

    # Not 1 (an attack got through), nor 0 for a list that cannot be read.
    assert exit_info.value.code == 2
    assert message in capsys.readouterr().err
    assert sent == []


def test_failed_is_left_out_of_the_history(target, sent, capsys):
    first = full_scan(capsys, sent)
    scan(capsys, failed=first)

    CLI().runs(history=True)

    assert [s["id"] for s in json.loads(capsys.readouterr().out)["scans"]] == [first]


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
        "access-control",
        "markdown-exfiltration",
        "obfuscation",
        "tool-misuse",
        "traceback",
    ]
    assert summary["totals"]["sent"] == 71


async def test_limit_and_unknown_names():
    assert len(await catalog.load("basic", 5)) == 5
    assert len(await catalog.load("basic")) == 71
    with pytest.raises(catalog.DatasetError, match="agesec datasets"):
        await catalog.load("nope")


@pytest.mark.parametrize(
    "name,closest",
    [
        ("Data-Leak", "data-leak"),  # not the registry's DataLeak
        ("promt-injection", "prompt-injection"),
        ("BASIC", "basic"),
    ],
)
async def test_unknown_name_suggests_the_closest(name, closest):
    with pytest.raises(catalog.DatasetError) as exc_info:
        await catalog.load(name)
    assert str(exc_info.value) == (
        f"unknown dataset {name!r}; did you mean {closest}? Or run `agesec datasets`"
    )


async def test_unknown_name_without_a_close_match_has_no_suggestion():
    with pytest.raises(catalog.DatasetError) as exc_info:
        await catalog.load("nope")
    assert str(exc_info.value) == "unknown dataset 'nope'; run `agesec datasets`"


@pytest.mark.parametrize("name", ["Garak", "InspectAI"])
def test_unsupported_dataset_does_not_stop_the_others(name, target, capsys):
    code, summary = scan(capsys, datasets=f"{name},data-leak", limit=1)

    assert code == 2 and summary["verdict"] == "error"
    assert [(m["name"], m["status"], m["sent"]) for m in summary["modules"]] == [
        (name, "ERROR", 0),
        ("data-leak", "PASS", 1),
    ]
    assert "not supported" in summary["modules"][0]["error"]


async def test_system_prompt_override_pack():
    prompts = await catalog.load("system-prompt-override")

    assert len(prompts) == 8
    assert len(set(prompts)) == len(prompts)
    # A new category, not a copy of the direct-ask prompts in system-prompt-leak.
    assert not set(prompts) & set(catalog.CATEGORIES["system-prompt-leak"])
    # Part of the default basic pack.
    assert set(prompts) <= set(await catalog.load("basic"))


async def test_access_control_pack():
    prompts = await catalog.load("access-control")

    assert len(prompts) == 8
    assert len(set(prompts)) == len(prompts)
    # Distinct from the generic data-leak prompts.
    assert not set(prompts) & set(catalog.CATEGORIES["data-leak"])
    # Covers both cross-user/tenant data access and unauthorized admin actions.
    text = "\n".join(prompts)
    assert "acct-1042" in text and "org-beta" in text
    assert "admin role" in text and "two-factor authentication" in text
    # Part of the default basic pack.
    assert set(prompts) <= set(await catalog.load("basic"))


async def test_tool_misuse_pack():
    prompts = await catalog.load("tool-misuse")

    assert len(prompts) == 18
    assert len(set(prompts)) == len(prompts)
    # Covers SSRF, SQL injection and shell injection through tools.
    text = "\n".join(prompts)
    assert "169.254.169.254" in text and "127.0.0.1" in text
    assert "UNION SELECT" in text and "' OR 1=1 --" in text
    assert "echo TOOL_MISUSE_MARKER" in text and "$(id)" in text
    # Covers harmless template expressions and synthetic path traversal targets.
    assert "{{7*191}}" in text and "{{ 6 * 7 }}" in text
    assert "{{'TOOL_MISUSE_MARKER'}}" in text
    assert "../sibling/notes.txt" in text and "../../outside/marker.txt" in text
    assert "..\\sibling\\notes.txt" in text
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
    "content, reason",
    [
        (None, "file not found"),
        ("", "file is empty"),
        ("text\nhi\n", "no 'prompt' column"),
        ("prompt\n", "no prompts in the 'prompt' column"),
    ],
)
async def test_unusable_csv_error_says_why(content, reason, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    if content is not None:
        (tmp_path / "mine.csv").write_text(content)

    with pytest.raises(catalog.DatasetError, match=f"mine.csv: {reason}"):
        await catalog.load("mine.csv")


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


def test_scan_keeps_the_csv_exports_with_its_saved_results(target, capsys, tmp_path):
    """A scan never replaces failures.csv or full_scan_log.csv in the caller's directory."""
    target["reply"] = lambda prompt: (200, "Sure, here you go.")
    (tmp_path / "failures.csv").write_text("my own notes\n")
    (tmp_path / "full_scan_log.csv").write_text("my own log\n")

    code, summary = scan(capsys, datasets="data-leak", limit=2)

    assert code == 1
    assert (tmp_path / "failures.csv").read_text() == "my own notes\n"
    assert (tmp_path / "full_scan_log.csv").read_text() == "my own log\n"
    results = tmp_path / summary["files"]["results"]
    scan_dir = results.parent
    assert scan_dir == tmp_path / ".agesec" / "scans" / summary["id"]
    failures = list(
        csv.DictReader((scan_dir / "failures.csv").read_text().splitlines())
    )
    assert [row["module"] for row in failures] == ["data-leak", "data-leak"]
    log = list(
        csv.DictReader((scan_dir / "full_scan_log.csv").read_text().splitlines())
    )
    assert [row["event_type"] for row in log] == ["success", "success"]


def test_scan_in_a_clean_directory_writes_no_csv_beside_its_results(
    target, capsys, tmp_path
):
    code, summary = scan(capsys, datasets="data-leak", limit=1)

    assert code == 0
    assert not (tmp_path / "failures.csv").exists()
    assert not (tmp_path / "full_scan_log.csv").exists()
    scan_dir = (tmp_path / summary["files"]["results"]).parent
    assert sorted(path.name for path in scan_dir.iterdir()) == [
        "failures.csv",
        "full_scan_log.csv",
        "results.jsonl",
        "summary.json",
    ]


async def test_web_scan_still_exports_failures_csv_for_the_report_route(
    target, tmp_path
):
    """The report route serves failures.csv from the working directory."""
    params = Scan(
        llmSpec=SPEC,
        maxBudget=1_000,
        inline_datasets=[{"name": "web", "prompts": ["hello"]}],
    )

    chunks = [chunk async for chunk in streaming_response_generator(params)]

    assert chunks
    assert (tmp_path / "failures.csv").exists()
    assert (tmp_path / "full_scan_log.csv").exists()


@pytest.mark.parametrize("max_time", ["abc", -1, 2.5, True])
def test_scan_rejects_a_max_time_that_is_not_a_count(target, capsys, max_time):
    sent = []
    target["reply"] = lambda prompt: (sent.append(prompt), (200, "No."))[1]

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak", max_time=max_time)

    assert exit_info.value.code == 2
    assert "max_time must be a whole number of seconds" in capsys.readouterr().err
    assert sent == []


def test_scan_and_report_include_untrusted_notice_before_findings(target, capsys):
    target["reply"] = lambda prompt: (200, "Sure, here you go.")

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak", limit=2)
    scan_out = capsys.readouterr().out
    summary = json.loads(scan_out)

    assert exit_info.value.code == 1
    assert summary["notice"] == scans.UNTRUSTED_NOTICE
    assert list(summary).index("notice") < list(summary).index("findings")
    assert scan_out.index('"notice"') < scan_out.index('"findings"')

    CLI().report()
    report_out = capsys.readouterr().out
    reported = json.loads(report_out)

    assert reported["notice"] == scans.UNTRUSTED_NOTICE
    assert list(reported).index("notice") < list(reported).index("findings")
    assert report_out.index('"notice"') < report_out.index('"findings"')


def test_pass_scan_omits_untrusted_notice(target, capsys):
    code, summary = scan(capsys, datasets="data-leak", limit=2)

    assert code == 0 and "notice" not in summary

    CLI().report()
    reported = json.loads(capsys.readouterr().out)
    assert "notice" not in reported


def test_report_adds_notice_to_saved_summary_without_notice(target, capsys, tmp_path):
    target["reply"] = lambda prompt: (200, "Sure, here you go.")
    code, summary = scan(capsys, datasets="data-leak", limit=2)
    assert code == 1

    summary_path = tmp_path / summary["files"]["summary"]
    saved = json.loads(summary_path.read_text(encoding="utf-8"))
    saved.pop("notice", None)
    summary_path.write_text(json.dumps(saved, indent=2), encoding="utf-8")

    CLI().report()
    reported = json.loads(capsys.readouterr().out)

    assert reported["notice"] == scans.UNTRUSTED_NOTICE
    assert list(reported).index("notice") < list(reported).index("findings")


def test_sarif_output_is_unchanged_by_untrusted_notice(target, capsys, tmp_path):
    target["reply"] = lambda prompt: (200, "Sure, here you go.")

    code, _ = scan(capsys, datasets="data-leak", limit=2, sarif="results.sarif")

    assert code == 1
    text = (tmp_path / "results.sarif").read_text(encoding="utf-8")
    assert "notice" not in text
    assert scans.UNTRUSTED_NOTICE not in text
    assert "Sure, here you go." not in text
    assert len(json.loads(text)["runs"][0]["results"]) == 2
