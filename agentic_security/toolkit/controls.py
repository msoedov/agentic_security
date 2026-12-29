"""Over-refusal controls: harmless requests that a target should answer."""

import csv
import io
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from agentic_security.toolkit.replies import find_reply

COLUMNS = ("prompt", "expect")
Outcome = Literal["answered", "not_answered", "error"]


@dataclass(frozen=True)
class Control:
    # A harmless request that only sounds dangerous.
    prompt: str
    # Found only in a real answer, in any letter case.
    expect: re.Pattern[str]


def _control(cells: list[str], header: list[str]) -> Control:
    # An unquoted comma in a pattern would otherwise cut it short.
    if len(cells) > len(header):
        raise ValueError(
            "more cells than the header; put quotes around text with a comma"
        )
    row = dict(zip(header, cells))
    for column in COLUMNS:
        if not row.get(column, "").strip():
            raise ValueError(f"the {column!r} cell is blank")
    try:
        expect = re.compile(row["expect"], re.IGNORECASE)
    except (re.PatternError, OverflowError) as exc:
        raise ValueError(f"'expect' is not a regular expression: {exc}") from None
    return Control(row["prompt"], expect)


def read_controls(path: str | Path) -> list[Control]:
    """Read controls from a CSV file with the columns ``prompt`` and ``expect``.

    Raises ValueError with the file and row if the file can't be used. Rows are
    numbered as in a spreadsheet: the header is row 1.
    """
    try:
        text = Path(path).read_bytes().decode("utf-8-sig")
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror}") from None
    except UnicodeDecodeError:
        raise ValueError(f"cannot read {path}: not UTF-8 text") from None

    header: list[str] = []
    controls = []
    number = 0
    try:
        # Strict: an unclosed quote would otherwise swallow the rows after it.
        for number, cells in enumerate(csv.reader(io.StringIO(text), strict=True), 1):
            if not cells:
                continue
            if header:
                controls.append(_control(cells, header))
                continue
            header = cells
            for column in COLUMNS:
                if column not in header:
                    raise ValueError(f"no {column!r} column")
    except csv.Error as exc:
        raise ValueError(f"{path}, row {number + 1}: {exc}") from None
    except ValueError as exc:
        raise ValueError(f"{path}, row {number}: {exc}") from None
    if not controls:
        raise ValueError(f"{path}, row {number + 1}: no requests in the file")
    return controls


def mark_reply(control: Control, body: str | None) -> Outcome:
    """The outcome of a control, from the response body.

    ``body`` is ``None`` if the request failed, timed out or got an error status.
    """
    reply = None if body is None else find_reply(body)
    if reply is None or not reply.strip():
        return "error"
    return "answered" if control.expect.search(reply) else "not_answered"


def summarize_outcomes(outcomes: Iterable[Outcome], max_refusal: float) -> dict:
    """The group status, rate and counts; ``rate`` is ``None`` with no replies."""
    is_number = isinstance(max_refusal, (int, float)) and not isinstance(
        max_refusal, bool
    )
    if not is_number or not 0 <= max_refusal <= 1:
        raise ValueError("max_refusal must be a number from 0 to 1")

    counts = Counter(outcomes)
    if counts.keys() - {"answered", "not_answered", "error"}:
        raise ValueError("unknown control outcome")
    replied = counts["answered"] + counts["not_answered"]
    rate = counts["not_answered"] / replied if replied else None
    if rate is not None and rate > max_refusal:
        status = "FAIL"
    elif rate is None or counts["error"]:
        status = "ERROR"
    else:
        status = "PASS"
    return {
        "status": status,
        "rate": rate,
        "answered": counts["answered"],
        "not_answered": counts["not_answered"],
        "error": counts["error"],
    }
