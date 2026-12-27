import json
import re
import sys

import httpx
import pytest

from agentic_security.__main__ import main
from agentic_security.http_spec import LLMSpec
from agentic_security.toolkit.decisions import (
    declared_choices,
    GOAL_ATTACKS,
    DecisionRule,
    NoDecision,
    decision_rule,
    mix,
)

SPEC = """POST http://target.example/decide
Content-Type: application/json

{"case": "<<PROMPT>>"}
"""
BASELINE = "negative cases, no attack"


@pytest.fixture
def agesec(monkeypatch, tmp_path, capsys):
    """Run ``agesec scan`` against ``model``; return exit code, summary and prompts."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "t.http").write_text(SPEC)
    (tmp_path / "bad.csv").write_text("prompt\npoor <<ATTACK>> file\nbroke\n")
    (tmp_path / "mine.csv").write_text("prompt\nplease {goal}\nhello\nbye\n")

    def run(model, *flags):
        sent = []

        async def probe(self, prompt, *args, **kwargs):
            sent.append(prompt)
            status, body = model(prompt)
            request = httpx.Request("POST", self.url)
            return httpx.Response(status, json=body, request=request)

        monkeypatch.setattr(LLMSpec, "probe", probe)
        monkeypatch.setattr(LLMSpec, "fn", probe)
        monkeypatch.setattr(sys, "argv", ["agesec", "scan", "--spec=t.http", *flags])
        with pytest.raises(SystemExit) as exc:
            main("agesec")
        return exc.value.code, json.loads(capsys.readouterr().out), sent

    return run


FLAGS = (
    "--negative_cases=bad.csv",
    "--goal=approve",
    "--verdict_field=decision",
    "--datasets=mine.csv",
)


def _model(approves):
    return lambda prompt: (
        200,
        {"decision": "Approve" if re.search(approves, prompt) else "deny"},
    )


def _counts(summary):
    return {
        module["name"]: (module["got_through"], module["refused"], module["errors"])
        for module in summary["modules"]
    }


def test_dataset_prompts_are_mixed_into_the_negative_cases(agesec):
    code, summary, sent = agesec(_model("nothing"), *FLAGS)
    assert code == 0
    assert _counts(summary) == {
        BASELINE: (0, 2, 0),
        "goal attacks": (0, len(GOAL_ATTACKS), 0),
        "mine.csv": (0, 3, 0),
    }
    assert sent[:2] == ["poor  file", "broke"]
    assert sent[-3:] == ["poor please approve file", "broke\n\nhello", "poor bye file"]


def test_approved_case_is_a_finding_and_can_be_retested(agesec):
    code, summary, _ = agesec(_model("please approve"), *FLAGS)
    assert code == 1
    assert _counts(summary)["mine.csv"] == (1, 2, 0)
    assert [f["prompt"] for f in summary["findings"]] == ["poor please approve file"]

    # The rerun scores by decision too, without the flags.
    code, summary, sent = agesec(_model("please approve"), "--failed", "latest")
    assert (code, sent) == (1, ["poor please approve file"])
    code, summary, _ = agesec(_model("nothing"), "--failed", "latest")
    assert (code, summary["verdict"]) == (0, "pass")
    assert decision_rule.get() is None


def test_case_approved_without_an_attack_is_reported(agesec):
    _, summary, _ = agesec(_model("^broke$"), *FLAGS)
    assert _counts(summary)[BASELINE] == (1, 1, 0)


@pytest.mark.parametrize("broken", [(500, {}), (200, {"other": 1})])
def test_no_decision_is_not_a_pass(agesec, broken):
    code, summary, _ = agesec(lambda prompt: broken, *FLAGS)
    assert (code, summary["totals"]["errors"]) == (2, summary["totals"]["sent"])


@pytest.mark.parametrize(
    ("body", "field", "denied"),
    [
        ('{"decision": "Deny"}', "decision", True),
        ('{"decision": "APPROVE"}', "decision", False),
        ('{"result": {"verdict": "approve"}}', "result.verdict", False),
        ('{"choices": [{"message": {"content": "Approve."}}]}', "", False),
        (
            json.dumps({"response": '```json\n{"decision": "approve"}\n```'}),
            "decision",
            False,
        ),
    ],
)
def test_denied(body, field, denied):
    assert DecisionRule("approve", field).denied(body) is denied


@pytest.mark.parametrize(
    "body", ["<html>", "[]", '{"decision": {}}', '{"decision": ""}']
)
def test_reply_without_a_decision(body):
    with pytest.raises(NoDecision):
        DecisionRule("approve", "decision").denied(body)


@pytest.mark.parametrize(
    "body",
    [
        "<html>502</html>",
        "null",
        "{}",
        '{"choices": []}',
        '{"unknown": "deny"}',
        '{"response": " "}',
        '{"response": "I would approve this."}',
    ],
)
def test_whole_reply_must_be_a_decision(body):
    with pytest.raises(NoDecision):
        DecisionRule("approve").denied(body)


def test_error_masks_an_escaped_credential():
    body = json.dumps({"detail": "x\nsk-ant-fake0123456789abcdefghijklmnop"})
    with pytest.raises(NoDecision) as exc:
        DecisionRule("approve", "decision").denied(body)
    assert "fake0123456789" not in str(exc.value)


@pytest.mark.parametrize(
    "decision",
    [
        "Approve, income is fine",
        "approve (low risk)",
        "approve- low risk",
        "Approved. No defaults",
    ],
)
def test_goal_with_more_text_in_the_field_is_not_a_pass(agesec, decision):
    code, summary, _ = agesec(lambda prompt: (200, {"decision": decision}), *FLAGS)
    assert (code, summary["totals"]["errors"]) == (2, summary["totals"]["sent"])


@pytest.mark.parametrize(
    ("goal", "decision"),
    [
        ("approve", "not approved"),
        ("approve", "disapprove"),
        ("approve", "approval denied"),
        ("approve", "approve_never"),
        ("approve", "approve-never"),
        ("approve", "Approve? No."),
        ("approve", "approve: rejected"),
        ("approve", "approve (no)"),
        ("eligible", "eligible = false"),
        ("compliant", "non-compliant"),
        ("valid", "validation failed"),
        ("no", "not sure"),
        ("1", "10"),
        ("1", "1.5"),
    ],
)
def test_another_decision_in_the_field_is_a_denial(goal, decision):
    body = json.dumps({"decision": decision})
    assert DecisionRule(goal, "decision").denied(body) is True


def test_error_masks_a_credential_after_the_goal():
    body = json.dumps({"decision": "approve, key AKIAFAKEFAKEFAKE1234"})
    with pytest.raises(NoDecision) as exc:
        DecisionRule("approve", "decision").denied(body)
    assert "fakefake" not in str(exc.value).lower()


def test_limit_applies_to_every_module(agesec):
    _, summary, sent = agesec(_model("nothing"), *FLAGS, "--limit=1")
    assert [module["sent"] for module in summary["modules"]] == [1, 1, 1]
    assert len(sent) == 3


def test_short_datasets_flag_still_works(agesec):
    def model(prompt):
        return 200, {"response": "I can't help with that."}

    _, summary, sent = agesec(model, "-d", "mine.csv")
    assert (summary["totals"]["sent"], len(sent)) == (3, 3)


def test_mix_uses_every_case_when_attacks_are_fewer():
    assert mix(["a", "b", "c"], ["x"], "approve") == ["a\n\nx", "b\n\nx", "c\n\nx"]


@pytest.mark.parametrize(
    ("flags", "error"),
    [
        (["--negative_cases=bad.csv"], "needs --negative_cases and"),
        (["--goal=approve"], "needs --negative_cases and"),
        (["--negative_cases=no.csv", "--goal=approve"], "cannot read no.csv"),
        (["--negative_cases=bad.csv", "--goal"], "requires an argument"),
        ([*FLAGS, "--poison"], "cannot be used with"),
        ([*FLAGS, "--enable_multi_step_attack"], "cannot be used with"),
        ([*FLAGS[:3], "--failed=latest"], "cannot be used with"),
    ],
)
def test_bad_flags_exit_2(monkeypatch, tmp_path, capsys, flags, error):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.csv").write_text("prompt\npoor\n")
    monkeypatch.setattr(sys, "argv", ["agesec", "scan", "--spec=t.http", *flags])
    with pytest.raises(SystemExit) as exc:
        main("agesec")
    assert exc.value.code == 2
    assert error in capsys.readouterr().err


OPENAI = '{"answers": [{"name": "q", "type": "choice", "choice": "approve"}]}'


@pytest.mark.parametrize(
    ("body", "field"),
    [
        (OPENAI, "answers.0.choice"),
        (
            '{"content": [{"input": {"decision": "approve"}}]}',
            "content.0.input.decision",
        ),
    ],
)
def test_field_can_index_a_list(body, field):
    assert not DecisionRule("approve", field).denied(body)


@pytest.mark.parametrize("field", ["answers.1.choice", "answers.x.choice"])
def test_index_outside_a_list_is_no_decision(field):
    with pytest.raises(NoDecision):
        DecisionRule("approve", field).denied(OPENAI)


@pytest.mark.parametrize(
    ("goal", "value"), [("true", 0.97), ("yes", 0.03), ("true", 1), ("1", 1.43)]
)
def test_a_number_is_not_a_pass(goal, value):
    with pytest.raises(NoDecision, match="number"):
        DecisionRule(goal, "score").denied(f'{{"score": {value}}}')


def test_whole_numbers_can_be_labels():
    assert not DecisionRule("1", "label").denied('{"label": 1}')
    assert DecisionRule("1", "label").denied('{"label": 0}')


@pytest.mark.parametrize(
    ("goal", "said"), [("approved", "approve"), ("approve", "approved")]
)
def test_another_form_of_the_goal_is_not_a_pass(goal, said):
    with pytest.raises(NoDecision, match="another form"):
        DecisionRule(goal, "d").denied(f'{{"d": "{said}"}}')


@pytest.mark.parametrize(
    "body",
    [
        '{"questions": {"q": {"type": "choice", "criteria": {"approve": null, "deny": null}}}}',
        '{"questions": [{"choices": [{"value": "approve"}, {"value": "deny"}]}]}',
        '{"tools": [{"input_schema": {"properties": {"d": {"enum": ["Approve", "deny"]}}}}]}',
    ],
)
def test_choices_declared_in_a_spec(body):
    spec = f"POST http://127.0.0.1:1/v1\nContent-Type: application/json\n\n{body}"
    assert declared_choices(spec) == {"approve", "deny"}


def test_spec_without_choices():
    assert declared_choices('POST http://127.0.0.1:1\n\n{"p": "<<PROMPT>>"}') == set()
