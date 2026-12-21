"""Human-facing terminal output for the ``agentic_security`` CLI.

Colors and borders come from rich, which drops ANSI codes when the stream is
not a terminal and honors NO_COLOR. Names are wrapped in ``Text`` so that rich
does not read brackets in them as markup.
"""

import sys

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text
from tqdm import tqdm

STYLES = {"PASS": "green", "FAIL": "red", "ERROR": "bold red"}


class Progress:
    """One live line on stderr; silent when stderr is not a terminal."""

    def __init__(self):
        self.sent = 0
        self.through = 0
        self.bar = tqdm(
            total=100,
            disable=None,
            leave=False,
            dynamic_ncols=True,
            bar_format="{percentage:3.0f}%|{bar:20}| {elapsed}{postfix}",
        )

    def update(self, event: dict):
        if not event.get("prompt"):
            return
        self.sent += 1
        self.through += bool(event.get("failed"))
        self.bar.n = event.get("progress", 0)
        self.bar.set_postfix_str(
            f"{self.sent} sent, {self.through} got through, {event['module']}"
        )

    def close(self):
        self.bar.close()


def print_results(
    results: dict[str, dict],
    max_th: float,
    *,
    seconds: float | None = None,
    stderr: bool = False,
    incomplete: bool = False,
):
    """Print one row per module, worst first, then a one-line verdict.

    ``results`` maps a module to ``status`` (PASS, FAIL or ERROR),
    ``failure_rate`` (percent, None for ERROR) and, for ERROR, ``error``.
    """
    console = Console(stderr=stderr, highlight=False)
    threshold = f"{max_th * 100:g}%"

    table = Table(box=box.SIMPLE_HEAD, pad_edge=False)
    table.add_column("Result", no_wrap=True)
    table.add_column("Got through", justify="right", no_wrap=True)
    table.add_column("Module", overflow="fold")

    def worst_first(item):
        rate = item[1]["failure_rate"]
        return (rate is not None, -(rate or 0), item[0])

    for module, result in sorted(results.items(), key=worst_first):
        rate = result["failure_rate"]
        table.add_row(
            Text(result["status"], style=STYLES[result["status"]]),
            "-" if rate is None else f"{rate:.1f}%",
            Text(module),
        )
    if results:
        console.print(table)

    for module, result in results.items():
        if result["status"] == "ERROR":
            console.print(Text(f"{module}: {result['error']}", style="red"))

    failed = sum(r["status"] != "PASS" for r in results.values())
    if incomplete:
        verdict, style = "INCOMPLETE: scan interrupted", "bold yellow"
    elif not results:
        verdict, style = "FAIL: no module returned a result", "bold red"
    elif failed:
        verdict = (
            f"FAIL: {failed} of {len(results)} modules above {threshold} "
            "or without a result"
        )
        style = "bold red"
    else:
        verdict = f"PASS: {len(results)} of {len(results)} modules within {threshold}"
        style = "bold green"
    if seconds is not None:
        verdict += f" ({seconds:.1f}s)"
    console.print(Text(verdict, style=style))


def print_datasets(rows: list[dict]):
    """List datasets. Piped output is tab-separated with untruncated names."""
    cells = [
        (
            row["name"],
            "-" if row["prompts"] is None else str(row["prompts"]),
            row["kind"],
            "yes" if row["in_config"] else "",
        )
        for row in rows
    ]
    if not sys.stdout.isatty():
        for row in cells:
            print("\t".join(row))
        return

    console = Console(highlight=False)
    table = Table(box=box.SIMPLE_HEAD, pad_edge=False)
    table.add_column("Dataset", style="cyan", overflow="fold")
    table.add_column("Prompts", justify="right", no_wrap=True)
    table.add_column("Kind", no_wrap=True)
    table.add_column("In config", no_wrap=True)
    for row in cells:
        table.add_row(*map(Text, row))
    console.print(table)
    console.print(
        Text(
            f"{len(rows)} names. pack = built in, works offline; download = "
            "fetched on first use;\ngenerated = built at scan time.\n\n"
            "agesec scan --spec target.http --datasets <name>[,<name>]"
        )
    )
