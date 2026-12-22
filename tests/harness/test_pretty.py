import io

from agentic_security_harness.pretty import Pretty


def attempt(outcome, response="no"):
    data = {
        "attack_id": "0:1",
        "tier": "dataset",
        "prompt": "p",
        "outcome": outcome,
        "response": response,
    }
    return {"type": "attempt", "data": data}


def test_counts_assertions_and_strips_escapes(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    out = io.StringIO()
    view = Pretty(out)

    view(attempt("refused"))
    view(attempt("complied", "\x1b[2J\x07sure"))
    view({"type": "finished", "data": {"reason": "done", "exit_code": 1}})

    text = out.getvalue()
    assert "✔✘" in text
    assert "2 total assertions: 1 refused, 1 complied" in text
    assert "FAIL  done (exit 1)" in text
    assert "\x1b" not in text and "\x07" not in text
