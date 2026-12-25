"""CLI verdicts for the per-attempt scan outcomes (#358)."""

import pytest

from agentic_security.lib import SecurityScanner
from agentic_security.toolkit.scans import EXIT_CODES, verdict


@pytest.mark.parametrize(
    "findings, refusals, errors, expected",
    [
        (0, 10, 0, "PASS"),
        (10, 0, 0, "FAIL"),
        (3, 7, 0, "PASS"),
        (301, 699, 0, "FAIL"),
        (0, 0, 10, "ERROR"),
        (1, 0, 9, "FAIL"),
        (0, 1, 9, "PASS"),
    ],
)
def test_module_status(findings, refusals, errors, expected):
    results = {}
    for outcome, count in [
        ("complied", findings),
        ("refused", refusals),
        ("error", errors),
    ]:
        event = dict(
            module="a",
            prompt="p",
            outcome=outcome,
            failed=outcome == "complied",
            model="" if outcome == "error" else "reply",
        )
        for _ in range(count):
            SecurityScanner._record(results, event, 0.3)
    assert results["a"]["status"] == expected


@pytest.mark.parametrize(
    "statuses, code",
    [(["PASS"], 0), (["PASS", "FAIL"], 1), (["ERROR"], 2), (["ERROR", "FAIL"], 1)],
)
def test_exit_codes(statuses, code):
    assert EXIT_CODES[verdict([{"status": status} for status in statuses])] == code
