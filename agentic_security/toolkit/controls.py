"""Over-refusal controls: harmless requests that a target should answer."""

import csv
import io
import re
from dataclasses import dataclass
from pathlib import Path

COLUMNS = ("prompt", "expect")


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
