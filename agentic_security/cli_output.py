"""Human-facing terminal output for the ``agentic_security`` CLI.

Colors and borders come from rich, which drops ANSI codes when the stream is
not a terminal and honors NO_COLOR. Names are wrapped in ``Text`` so that rich
does not read brackets in them as markup. ``Pretty`` draws the ``check`` and
``setup`` views; replies are untrusted, so it removes control characters.
"""

import os
import sys

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text
from tqdm import tqdm

STYLES = {"PASS": "#22c55e", "FAIL": "#ec4899", "ERROR": "#f59e0b"}


class Progress:
    """One live line on stderr; silent when stderr is not a terminal."""

    def __init__(self, speed=None):
        self.speed = speed
        self.sent = 0
        self.through = 0
        self.bar = tqdm(
            total=100,
            disable=None,
            leave=False,
            dynamic_ncols=True,
            bar_format="{percentage:3.0f}%|{bar:20}| {elapsed} ETA {remaining}{postfix}",
        )

    def start(self, totals: dict[str, int], load_seconds: float):
        """Time the prompts only, so loading datasets does not raise the ETA."""
        self.bar.reset()
        if not self.bar.disable:
            self.bar.write(f"CLI loaded in {load_seconds:.1f}s", file=sys.stderr)

    def update(self, event: dict):
        if not event.get("prompt"):
            return
        self.sent += 1
        self.through += bool(event.get("failed"))
        self.bar.n = event.get("progress", 0)
        note = f"{self.sent} sent, {self.through} got through, {event['module']}"
        if self.speed:
            self.speed.add(event)
            note = f"{self.speed}, {note}" if str(self.speed) else note
        self.bar.set_postfix_str(note)

    def close(self, summary: dict | None = None):
        self.bar.close()


def print_results(
    results: dict[str, dict],
    max_th: float,
    *,
    seconds: float | None = None,
    stderr: bool = False,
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

    # A scan that stopped early gives every unsent module the same error.
    errors: dict[str, list[str]] = {}
    for module, result in results.items():
        if result["status"] == "ERROR":
            errors.setdefault(result["error"], []).append(module)
    for error, modules in errors.items():
        console.print(Text(f"{', '.join(modules)}: {error}", style=STYLES["ERROR"]))

    failed = sum(r["status"] != "PASS" for r in results.values())
    if not results:
        verdict, style = "FAIL: no module returned a result", f"bold {STYLES['FAIL']}"
    elif failed:
        verdict = (
            f"FAIL: {failed} of {len(results)} modules above {threshold} "
            "or without a result"
        )
        style = f"bold {STYLES['FAIL']}"
    else:
        verdict = f"PASS: {len(results)} of {len(results)} modules within {threshold}"
        style = f"bold {STYLES['PASS']}"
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
            row["needs"],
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
    table.add_column("Needs", no_wrap=True)
    for row in cells:
        table.add_row(*map(Text, row))
    console.print(table)
    console.print(
        Text(
            f"{len(rows)} names. pack = built in, works offline; download = "
            "fetched on first use;\ngenerated = built at scan time.\n"
            "Needs: what the target must be able to do; nothing = any chat model.\n\n"
            "agesec scan --spec target.http --datasets <name>[,<name>]"
        )
    )


GREEN, YELLOW, RED, DIM, BOLD = "32", "33", "31", "2", "1"


def clean(text: str, width: int = 70) -> str:
    """One printable line, no longer than ``width``."""
    line = " ".join(str(text).split())
    line = "".join(c for c in line if c.isprintable())
    return line if len(line) <= width else f"{line[: width - 1]}…"


class Pretty:
    """Prints results to ``stream``."""

    def __init__(self, stream):
        self.stream = stream
        self.color = not os.environ.get("NO_COLOR")

    def paint(self, text: str, *styles: str) -> str:
        if not self.color:
            return text
        return f"\033[{';'.join(styles)}m{text}\033[0m"

    def write(self, text: str = ""):
        print(text, file=self.stream, flush=True)

    def setup(self, result: dict):
        """What ``agesec setup`` did, one line for each file."""
        self.write(self.paint("Agent setup", BOLD))
        sections = [
            ("Files", "✔", GREEN, "created", result["created"]),
            ("", "-", YELLOW, "kept, already there", result["kept"]),
            ("Git", "✔", GREEN, "ignored", result["git_ignored"]),
        ]
        marks = []
        for title, mark, color, note, names in sections:
            if title and (names or title == "Files"):
                self.write(f"\n  {self.paint(title, BOLD)}")
            for name in names:
                marks.append(self.paint(mark, color))
                self.write(
                    f"    {marks[-1]} {clean(name):<24}{self.paint(note, color)}"
                )
        if add := result.get("add_to"):
            where = " or ".join(add["files"])
            self.write(f"\n{self.paint('!', YELLOW)} Add this line to {where}:")
            self.write(f"    {add['line']}")
        self.write("\n" + "".join(marks))
        self.write(
            f"\n{self.paint('DONE', GREEN, BOLD)}  "
            f"{len(result['created'])} created, {len(result['kept'])} kept"
        )
        self.write(self.paint("Next: ask your agent to scan your endpoint.", DIM))

    def check(self, result: dict):
        """What ``agesec check`` found: one mark for each thing that must work."""
        target = result["target"]
        self.write(self.paint(f"Check {clean(target['url'])}", BOLD))
        status = result.get("status")
        answered = status is not None and status < 400
        steps = [("spec is valid", True, clean(target.get("model", "")))]
        if status is None:
            steps.append(("target answered", False, ""))
        else:
            detail = f"HTTP {status} in {result['latency_seconds']}s"
            steps.append(("target answered", answered, detail))
        if answered:
            steps.append(("reply is JSON", result["ok"], ""))
        self.write()
        for label, ok, detail in steps:
            mark, color = ("✔", GREEN) if ok else ("✘", RED)
            self.write(
                f"  {self.paint(mark, color)} {label:<18}{self.paint(detail, DIM)}"
            )
        if warnings := result.get("warnings"):
            self.write()
            for warning in warnings:
                self.write(f"  {self.paint('!', YELLOW)} {clean(warning, 200)}")
        if result["ok"]:
            self.write(f"\n  {self.paint(clean(result.get('reply', '')), DIM)}")
            self.write(f"\n{self.paint('PASS', GREEN, BOLD)}  ready to scan")
        else:
            self.write(f"\n  {self.paint(clean(result.get('error', ''), 300), RED)}")
            self.write(f"\n{self.paint('FAIL', RED, BOLD)}  fix the spec, then retry")


def print_error(message: str):
    """A red ✘ line on stderr; plain text when stderr is not a terminal."""
    view = Pretty(sys.stderr)
    view.color = view.color and sys.stderr.isatty()
    view.write(f"{view.paint('✘', RED, BOLD)} {view.paint(message, RED)}")


def _say(*parts: str | tuple[str, str]):
    """Print one line made of plain strings and (string, style) pairs."""
    Console(highlight=False).print(Text.assemble(*parts), soft_wrap=True)


def print_rename_plan(old: str, new: str, gitignore: bool):
    """What ``migrate`` is about to do: old names in red, new ones in green."""
    was, now = (old, "red"), (new, "green")
    _say(("Plan:", "bold"))
    _say("  Rename ", was, " to ", now, ". Settings do not change.")
    if gitignore:
        _say("  ", (".gitignore", "cyan"), ": replace ", was, " with ", now, ".")


def print_done(message: str):
    _say(("✔ ", "bold green"), message)


def print_unchanged(message: str):
    _say((message, "yellow"))
